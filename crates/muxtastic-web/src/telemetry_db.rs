//! Telemetry: what nodes report about themselves.
//!
//! Two streams end up in the `telemetry` table:
//! - TELEMETRY_APP packets: device metrics, LocalStats (heap, noise floor,
//!   packet counters), environment, power, air quality, health, host and
//!   traffic-management stats. A gateway sends its own to its app (`local`);
//!   every other node's arrive over the mesh or MQTT. A packet heard by
//!   several gateways is stored once.
//! - What a gateway tells its app about itself outside packets: the TX
//!   queue (`QueueStatus`), `MyInfo` (reboot count, node DB size) and
//!   `DeviceMetadata` (firmware, role).
//!
//! Each sample keeps exactly the fields the node sent, as JSON. Values that
//! cannot be right (channel use over 100 %, more heap free than there is…)
//! are stored as sent and flagged when read, never dropped.

use std::collections::{BTreeMap, HashMap};

use anyhow::Result;
use meshtastic::protobufs as pb;
use meshtastic::Message;
use rusqlite::{params, Connection};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::db::BreakdownWindow;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS telemetry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at INTEGER NOT NULL,
    node_num INTEGER NOT NULL,
    packet_id INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL,
    gateway TEXT,
    source TEXT NOT NULL,
    local INTEGER NOT NULL DEFAULT 0,
    metrics TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_telemetry_packet
    ON telemetry(node_num, packet_id, kind) WHERE packet_id <> 0;
CREATE INDEX IF NOT EXISTS idx_telemetry_node_time ON telemetry(node_num, received_at);
CREATE INDEX IF NOT EXISTS idx_telemetry_time ON telemetry(received_at);
CREATE INDEX IF NOT EXISTS idx_telemetry_kind_node ON telemetry(kind, node_num);
"#;

/// Kinds a gateway reports to its app outside telemetry packets.
const STATUS_KINDS: [&str; 3] = ["queue", "myinfo", "metadata"];

/// Counters that only grow until a reboot; charts show how much they grew
/// per bucket instead of their running total.
const COUNTERS: [(&str, &str); 14] = [
    ("local", "num_packets_tx"),
    ("local", "num_packets_rx"),
    ("local", "num_packets_rx_bad"),
    ("local", "num_rx_dupe"),
    ("local", "num_tx_relay"),
    ("local", "num_tx_relay_canceled"),
    ("local", "num_tx_dropped"),
    ("traffic", "packets_inspected"),
    ("traffic", "position_dedup_drops"),
    ("traffic", "nodeinfo_cache_hits"),
    ("traffic", "rate_limit_drops"),
    ("traffic", "unknown_packet_drops"),
    ("traffic", "hop_exhausted_packets"),
    ("traffic", "router_hops_preserved"),
];

/// An uptime may lag a little between two reports of one boot (they can
/// arrive out of order through different gateways); a bigger drop is a
/// reboot.
const REBOOT_SLACK_SECS: i64 = 120;
/// Flagged samples listed with a series, newest kept.
const MAX_SERIES_FLAGS: usize = 200;
/// Samples read for one series at most (30 days of one report a minute for
/// three kinds is ~130k).
const MAX_SERIES_ROWS: usize = 200_000;

/// A protobuf field as JSON. `None` for fields the node did not send.
trait Field {
    fn json(&self) -> Option<Value>;
}

impl Field for u32 {
    fn json(&self) -> Option<Value> {
        Some(Value::from(*self))
    }
}

impl Field for i32 {
    fn json(&self) -> Option<Value> {
        Some(Value::from(*self))
    }
}

impl Field for u64 {
    fn json(&self) -> Option<Value> {
        Some(Value::from(*self))
    }
}

impl Field for bool {
    fn json(&self) -> Option<Value> {
        Some(Value::from(*self))
    }
}

impl Field for String {
    fn json(&self) -> Option<Value> {
        Some(Value::from(self.as_str()))
    }
}

impl Field for f32 {
    fn json(&self) -> Option<Value> {
        // Through the shortest decimal form, so 4.408 stays 4.408 and does
        // not become 4.4079999923706055. NaN and infinities are kept as text
        // so they show up flagged instead of vanishing.
        if !self.is_finite() {
            return Some(Value::from(self.to_string()));
        }
        let shortest: f64 = self.to_string().parse().ok()?;
        serde_json::Number::from_f64(shortest).map(Value::Number)
    }
}

impl<T: Field> Field for Option<T> {
    fn json(&self) -> Option<Value> {
        self.as_ref().and_then(Field::json)
    }
}

macro_rules! object {
    ($source:expr; $($field:ident),* $(,)?) => {{
        let source = $source;
        let mut map = Map::new();
        $(
            if let Some(value) = Field::json(&source.$field) {
                map.insert(stringify!($field).to_owned(), value);
            }
        )*
        map
    }};
}

/// The kind and fields of one telemetry payload.
pub fn telemetry_metrics(telemetry: &pb::Telemetry) -> (&'static str, Map<String, Value>) {
    use pb::telemetry::Variant;
    let Some(variant) = &telemetry.variant else {
        return ("empty", Map::new());
    };
    match variant {
        Variant::DeviceMetrics(m) => (
            "device",
            object!(m; battery_level, voltage, channel_utilization, air_util_tx, uptime_seconds),
        ),
        Variant::LocalStats(m) => (
            "local",
            object!(m;
                uptime_seconds, channel_utilization, air_util_tx, num_packets_tx,
                num_packets_rx, num_packets_rx_bad, num_online_nodes, num_total_nodes,
                num_rx_dupe, num_tx_relay, num_tx_relay_canceled, heap_total_bytes,
                heap_free_bytes, num_tx_dropped, noise_floor,
            ),
        ),
        Variant::EnvironmentMetrics(m) => (
            "environment",
            object!(m;
                temperature, relative_humidity, barometric_pressure, gas_resistance,
                voltage, current, iaq, distance, lux, white_lux, ir_lux, uv_lux,
                wind_direction, wind_speed, weight, wind_gust, wind_lull, radiation,
                rainfall_1h, rainfall_24h, soil_moisture, soil_temperature,
            ),
        ),
        Variant::PowerMetrics(m) => (
            "power",
            object!(m;
                ch1_voltage, ch1_current, ch2_voltage, ch2_current, ch3_voltage,
                ch3_current, ch4_voltage, ch4_current, ch5_voltage, ch5_current,
                ch6_voltage, ch6_current, ch7_voltage, ch7_current, ch8_voltage,
                ch8_current,
            ),
        ),
        Variant::AirQualityMetrics(m) => (
            "air_quality",
            object!(m;
                pm10_standard, pm25_standard, pm100_standard, pm10_environmental,
                pm25_environmental, pm100_environmental, particles_03um, particles_05um,
                particles_10um, particles_25um, particles_50um, particles_100um, co2,
                co2_temperature, co2_humidity, form_formaldehyde, form_humidity,
                form_temperature, pm40_standard, particles_40um, pm_temperature,
                pm_humidity, pm_voc_idx, pm_nox_idx, particles_tps,
            ),
        ),
        Variant::HealthMetrics(m) => ("health", object!(m; heart_bpm, sp_o2, temperature)),
        Variant::HostMetrics(m) => (
            "host",
            object!(m;
                uptime_seconds, freemem_bytes, diskfree1_bytes, diskfree2_bytes,
                diskfree3_bytes, load1, load5, load15, user_string,
            ),
        ),
        Variant::TrafficManagementStats(m) => (
            "traffic",
            object!(m;
                packets_inspected, position_dedup_drops, nodeinfo_cache_hits,
                rate_limit_drops, unknown_packet_drops, hop_exhausted_packets,
                router_hops_preserved,
            ),
        ),
    }
}

/// `!1234abcd` → 0x1234abcd.
fn gateway_num(gateway: &str) -> Option<u32> {
    u32::from_str_radix(gateway.strip_prefix('!')?, 16).ok()
}

#[allow(clippy::too_many_arguments)]
fn insert(
    connection: &Connection,
    node_num: u32,
    packet_id: u32,
    kind: &str,
    gateway: Option<&str>,
    source: &str,
    local: bool,
    metrics: &Map<String, Value>,
    now: i64,
) -> Result<()> {
    connection
        .prepare_cached(
            "INSERT OR IGNORE INTO telemetry
             (received_at, node_num, packet_id, kind, gateway, source, local, metrics)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?
        .execute(params![
            now,
            i64::from(node_num),
            i64::from(packet_id),
            kind,
            gateway,
            source,
            local,
            Value::Object(metrics.clone()).to_string(),
        ])?;
    Ok(())
}

/// Store a TELEMETRY_APP packet. One that does not decode is stored too, as
/// kind `invalid` with its bytes, so a broken sender is visible.
pub(crate) fn record_packet(
    connection: &Connection,
    packet: &pb::MeshPacket,
    data: &pb::Data,
    source: &str,
    receiver: Option<&str>,
    now: i64,
) -> Result<()> {
    let (kind, metrics) = match pb::Telemetry::decode(data.payload.as_slice()) {
        Ok(telemetry) => telemetry_metrics(&telemetry),
        Err(_) => {
            let hex: String = data
                .payload
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let mut map = Map::new();
            map.insert("payload_hex".to_owned(), Value::from(hex));
            ("invalid", map)
        }
    };
    let local = receiver.and_then(gateway_num) == Some(packet.from);
    insert(
        connection,
        packet.from,
        packet.id,
        kind,
        receiver,
        source,
        local,
        &metrics,
        now,
    )
}

/// Store what a gateway reports to its app about itself: the TX queue,
/// MyInfo and DeviceMetadata. Other frames are ignored.
pub(crate) fn record_status(
    connection: &Connection,
    frame: &pb::from_radio::PayloadVariant,
    receiver: Option<&str>,
    now: i64,
) -> Result<()> {
    use pb::from_radio::PayloadVariant;
    let gateway = receiver.and_then(gateway_num).filter(|num| *num != 0);
    let (node_num, kind, metrics) = match frame {
        // Queue reports answering a sent packet are not the periodic status.
        PayloadVariant::QueueStatus(queue) if queue.mesh_packet_id == 0 => {
            let Some(node_num) = gateway else {
                return Ok(());
            };
            (node_num, "queue", object!(queue; res, free, maxlen))
        }
        PayloadVariant::MyInfo(info) if info.my_node_num != 0 => (
            info.my_node_num,
            "myinfo",
            object!(info; reboot_count, min_app_version, pio_env, nodedb_count),
        ),
        PayloadVariant::Metadata(metadata) => {
            let Some(node_num) = gateway else {
                return Ok(());
            };
            let mut map = object!(metadata;
                firmware_version, device_state_version, can_shutdown, has_wifi,
                has_bluetooth, has_ethernet, position_flags, has_remote_hardware,
                has_pkc, excluded_modules,
            );
            map.insert(
                "role".to_owned(),
                Value::from(metadata.role().as_str_name()),
            );
            map.insert(
                "hw_model".to_owned(),
                Value::from(metadata.hw_model().as_str_name()),
            );
            (node_num, "metadata", map)
        }
        _ => return Ok(()),
    };
    insert(
        connection, node_num, 0, kind, receiver, "physical", true, &metrics, now,
    )
}

/// A value that cannot be right, kept and pointed out.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TelemetryFlag {
    pub at: i64,
    pub kind: String,
    pub field: String,
    pub value: Value,
    pub why: &'static str,
}

/// Why `value` of `kind.field` cannot be right, if it cannot.
fn implausible(kind: &str, field: &str, value: &Value) -> Option<&'static str> {
    if value.is_string() && field != "pio_env" && field != "user_string" {
        if matches!(value.as_str(), Some("NaN" | "inf" | "-inf")) {
            return Some("not a number");
        }
        return None;
    }
    let number = value.as_f64()?;
    match field {
        "channel_utilization" | "air_util_tx" if !(0.0..=100.0).contains(&number) => {
            Some("outside 0–100 %")
        }
        "battery_level" if number > 101.0 => Some("above 101 (101 means external power)"),
        "voltage" if kind == "device" && !(0.0..=30.0).contains(&number) => {
            Some("not a battery voltage")
        }
        "relative_humidity" | "co2_humidity" | "form_humidity" | "pm_humidity"
            if !(0.0..=100.0).contains(&number) =>
        {
            Some("outside 0–100 %")
        }
        "noise_floor" if !(-160.0..=0.0).contains(&number) => Some("not a noise floor in dBm"),
        "temperature" | "soil_temperature" | "co2_temperature" | "form_temperature"
        | "pm_temperature"
            if !(-60.0..=125.0).contains(&number) =>
        {
            Some("outside -60–125 °C")
        }
        "barometric_pressure" if number != 0.0 && !(300.0..=1_100.0).contains(&number) => {
            Some("outside 300–1100 hPa")
        }
        "sp_o2" if number > 100.0 => Some("above 100 %"),
        _ => None,
    }
}

/// Every implausible value of one sample, including the heap pair.
fn flags_of(at: i64, kind: &str, metrics: &Map<String, Value>) -> Vec<TelemetryFlag> {
    let mut flags: Vec<TelemetryFlag> = metrics
        .iter()
        .filter_map(|(field, value)| {
            implausible(kind, field, value).map(|why| TelemetryFlag {
                at,
                kind: kind.to_owned(),
                field: field.clone(),
                value: value.clone(),
                why,
            })
        })
        .collect();
    if let (Some(free), Some(total)) = (
        metrics.get("heap_free_bytes").and_then(Value::as_f64),
        metrics.get("heap_total_bytes").and_then(Value::as_f64),
    ) {
        if free > total {
            flags.push(TelemetryFlag {
                at,
                kind: kind.to_owned(),
                field: "heap_free_bytes".to_owned(),
                value: metrics["heap_free_bytes"].clone(),
                why: "more heap free than in total",
            });
        }
    }
    flags
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySample {
    pub at: i64,
    pub gateway: Option<String>,
    pub source: String,
    /// Sent by the gateway node to its own app.
    pub local: bool,
    pub metrics: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryNode {
    pub node_num: u32,
    pub node_id: String,
    pub long_name: Option<String>,
    pub short_name: Option<String>,
    /// One of the mux's own nodes (it reported to the mux as its app).
    pub gateway: bool,
    /// Device role from the node's NodeInfo, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<i64>,
    /// The sources (`!xxxxxxxx`) whose node DB marks this node as favorite.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub favorite_of: Vec<String>,
    pub last_at: i64,
    /// Newest sample of each kind.
    pub kinds: BTreeMap<String, TelemetrySample>,
    pub flags: Vec<TelemetryFlag>,
}

/// Newest sample of every kind for every node heard since `since`, gateways
/// first, then by most recent report.
///
/// Firmware and node info arrive once per connect, so a gateway connected
/// for longer than the window still shows its newest ones, however old.
pub(crate) fn latest(connection: &Connection, since: i64) -> Result<Vec<TelemetryNode>> {
    let mut statement = connection.prepare_cached(
        "SELECT t.node_num, t.kind, t.received_at, t.gateway, t.source, t.local, t.metrics,
                n.long_name, n.short_name, n.role
         FROM telemetry t
         JOIN (SELECT MAX(id) AS id FROM telemetry WHERE received_at >= ?1
               GROUP BY node_num, kind
               UNION
               SELECT MAX(id) FROM telemetry WHERE kind IN ('metadata', 'myinfo')
               GROUP BY kind, node_num) newest ON newest.id = t.id
         LEFT JOIN nodes n ON n.num = t.node_num",
    )?;
    let mut rows = statement.query(params![since])?;
    let mut nodes: HashMap<u32, TelemetryNode> = HashMap::new();
    while let Some(row) = rows.next()? {
        let node_num = row.get::<_, i64>(0)? as u32;
        let kind: String = row.get(1)?;
        let at: i64 = row.get(2)?;
        let local: bool = row.get(5)?;
        let metrics: Value = serde_json::from_str(&row.get::<_, String>(6)?).unwrap_or_default();
        let node = nodes.entry(node_num).or_insert_with(|| TelemetryNode {
            node_num,
            node_id: format!("!{node_num:08x}"),
            long_name: None,
            short_name: None,
            gateway: false,
            role: None,
            favorite_of: Vec::new(),
            last_at: 0,
            kinds: BTreeMap::new(),
            flags: Vec::new(),
        });
        node.long_name = row.get(7)?;
        node.short_name = row.get(8)?;
        node.role = row.get(9)?;
        node.gateway |= local || STATUS_KINDS.contains(&kind.as_str());
        node.last_at = node.last_at.max(at);
        if let Some(map) = metrics.as_object() {
            node.flags.extend(flags_of(at, &kind, map));
        }
        node.kinds.insert(
            kind,
            TelemetrySample {
                at,
                gateway: row.get(3)?,
                source: row.get(4)?,
                local,
                metrics,
            },
        );
    }
    // Favorites a source still has: set since its newest node DB began.
    let mut favorites = connection.prepare_cached(
        "SELECT f.node_num, f.source_num FROM source_favorites f
         LEFT JOIN source_node_dumps d ON d.source_num = f.source_num
         WHERE f.favorite = 1 AND f.updated_at >= COALESCE(d.dump_at, 0)
         ORDER BY f.node_num, f.source_num",
    )?;
    let mut rows = favorites.query([])?;
    while let Some(row) = rows.next()? {
        let node_num = row.get::<_, i64>(0)? as u32;
        let source_num = row.get::<_, i64>(1)? as u32;
        if let Some(node) = nodes.get_mut(&node_num) {
            node.favorite_of.push(format!("!{source_num:08x}"));
        }
    }
    // Only nodes heard in the window; old identity facts alone do not count.
    let mut nodes: Vec<TelemetryNode> = nodes
        .into_values()
        .filter(|node| node.last_at >= since)
        .collect();
    nodes.sort_by(|a, b| {
        b.gateway
            .cmp(&a.gateway)
            .then(b.last_at.cmp(&a.last_at))
            .then(a.node_num.cmp(&b.node_num))
    });
    Ok(nodes)
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySeries {
    pub node_num: u32,
    pub start: i64,
    pub end: i64,
    pub step: i64,
    pub slots: Vec<i64>,
    /// `kind.field` → mean per bucket (null where nothing was reported).
    pub series: BTreeMap<String, Vec<Option<f64>>>,
    /// `kind.field` of a counter → how much it grew per bucket.
    pub increases: BTreeMap<String, Vec<Option<f64>>>,
    /// When the node restarted, worked out from its uptime going back.
    pub reboots: Vec<i64>,
    pub samples: usize,
    /// More samples than [`MAX_SERIES_ROWS`]: the oldest were left out.
    pub truncated: bool,
    pub flags: Vec<TelemetryFlag>,
}

/// One node's telemetry over `window`.
pub(crate) fn series(
    connection: &Connection,
    node_num: u32,
    window: BreakdownWindow,
) -> Result<TelemetrySeries> {
    let start = window.start;
    let end = window.end();

    // Newest first so a cap keeps the recent end, then put back in order.
    let mut statement = connection.prepare_cached(
        "SELECT received_at, kind, metrics FROM telemetry
         WHERE node_num = ?1 AND received_at >= ?2 AND received_at < ?3
         ORDER BY received_at DESC, id DESC LIMIT ?4",
    )?;
    let mut rows: Vec<(i64, String, String)> = statement
        .query_map(
            params![
                i64::from(node_num),
                start,
                end,
                (MAX_SERIES_ROWS + 1) as i64
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?
        .collect::<rusqlite::Result<_>>()?;
    let truncated = rows.len() > MAX_SERIES_ROWS;
    rows.truncate(MAX_SERIES_ROWS);
    rows.reverse();
    let rows: Vec<(i64, String, Map<String, Value>)> = rows
        .into_iter()
        .filter_map(
            |(at, kind, metrics)| match serde_json::from_str::<Value>(&metrics) {
                Ok(Value::Object(map)) => Some((at, kind, map)),
                _ => None,
            },
        )
        .collect();
    Ok(bucket_series(node_num, window, &rows, truncated, flags_of))
}

/// Bucket `(at, kind, fields)` rows, oldest first, into a series: means for
/// gauges, growth for counters, reboots where the uptime of a kind goes back.
/// `flags` names the implausible values of one row.
pub(crate) fn bucket_series(
    node_num: u32,
    window: BreakdownWindow,
    rows: &[(i64, String, Map<String, Value>)],
    truncated: bool,
    flags_fn: impl Fn(i64, &str, &Map<String, Value>) -> Vec<TelemetryFlag>,
) -> TelemetrySeries {
    let count = window.count;
    let start = window.start;
    let end = window.end();
    let slot_of = |at: i64| -> Option<usize> {
        let slot = usize::try_from((at - start).div_euclid(window.step)).ok()?;
        (slot < count).then_some(slot)
    };
    let mut sums: BTreeMap<String, Vec<(f64, u32)>> = BTreeMap::new();
    let mut increases: BTreeMap<String, Vec<Option<f64>>> = BTreeMap::new();
    let mut previous: HashMap<String, f64> = HashMap::new();
    let mut last_uptime: HashMap<String, i64> = HashMap::new();
    let mut reboots: Vec<i64> = Vec::new();
    let mut flags: Vec<TelemetryFlag> = Vec::new();

    for (at, kind, map) in rows {
        flags.extend(flags_fn(*at, kind, map));
        let Some(slot) = slot_of(*at) else {
            continue;
        };

        // A boot is where the uptime went back; counters restart with it.
        if let Some(uptime) = map.get("uptime_seconds").and_then(Value::as_i64) {
            if let Some(&seen_uptime) = last_uptime.get(kind) {
                if uptime + REBOOT_SLACK_SECS < seen_uptime {
                    let boot = at - uptime;
                    if !reboots
                        .iter()
                        .any(|known| (known - boot).abs() <= REBOOT_SLACK_SECS)
                    {
                        reboots.push(boot);
                    }
                    previous.retain(|key, _| !key.starts_with(&format!("{kind}.")));
                }
            }
            last_uptime.insert(kind.clone(), uptime);
        }

        for (field, value) in map {
            let Some(number) = value.as_f64() else {
                continue;
            };
            let key = format!("{kind}.{field}");
            if COUNTERS.contains(&(kind.as_str(), field.as_str())) {
                let grown = previous
                    .insert(key.clone(), number)
                    .map(|before| number - before)
                    .filter(|grown| *grown >= 0.0);
                let bucket = increases.entry(key).or_insert_with(|| vec![None; count]);
                if let Some(grown) = grown {
                    *bucket[slot].get_or_insert(0.0) += grown;
                }
            } else {
                let bucket = sums.entry(key).or_insert_with(|| vec![(0.0, 0); count]);
                bucket[slot].0 += number;
                bucket[slot].1 += 1;
            }
        }
    }

    reboots.sort_unstable();
    if flags.len() > MAX_SERIES_FLAGS {
        flags.drain(..flags.len() - MAX_SERIES_FLAGS);
    }
    TelemetrySeries {
        node_num,
        start,
        end,
        step: window.step,
        slots: window.slots(),
        series: sums
            .into_iter()
            .map(|(key, buckets)| {
                let means = buckets
                    .into_iter()
                    .map(|(sum, n)| (n > 0).then(|| sum / f64::from(n)))
                    .collect();
                (key, means)
            })
            .collect(),
        increases,
        reboots,
        samples: rows.len(),
        truncated,
        flags,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_keep_their_short_form_and_bad_ones_stay_visible() {
        assert_eq!(4.408_f32.json(), Some(serde_json::json!(4.408)));
        assert_eq!(f32::NAN.json(), Some(Value::from("NaN")));
        assert_eq!(None::<f32>.json(), None);
        let (kind, map) = telemetry_metrics(&pb::Telemetry {
            variant: Some(pb::telemetry::Variant::DeviceMetrics(pb::DeviceMetrics {
                battery_level: Some(101),
                voltage: Some(4.408),
                ..Default::default()
            })),
            ..Default::default()
        });
        assert_eq!(kind, "device");
        // Fields the node did not send are absent, not zero.
        assert_eq!(
            Value::Object(map),
            serde_json::json!({"battery_level": 101, "voltage": 4.408})
        );
    }

    #[test]
    fn implausible_values_are_flagged() {
        let map = serde_json::json!({
            "channel_utilization": 140.0,
            "air_util_tx": 3.5,
            "heap_free_bytes": 300,
            "heap_total_bytes": 200,
            "noise_floor": 12,
        });
        let flags = flags_of(5, "local", map.as_object().unwrap());
        let mut fields: Vec<_> = flags.iter().map(|flag| flag.field.as_str()).collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            ["channel_utilization", "heap_free_bytes", "noise_floor"]
        );
        // 101 % is the firmware's "on external power", not an error.
        let map = serde_json::json!({"battery_level": 101});
        assert!(flags_of(5, "device", map.as_object().unwrap()).is_empty());
    }

    #[test]
    fn latest_keeps_the_firmware_of_a_long_connection() {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE nodes (num INTEGER, long_name TEXT, short_name TEXT, role INTEGER)",
            )
            .unwrap();
        connection
            .execute_batch(crate::db::SOURCE_FAVORITES_SCHEMA)
            .unwrap();
        let add = |node: u32, kind: &str, at: i64, metrics: serde_json::Value| {
            insert(
                &connection,
                node,
                0,
                kind,
                Some("!00000007"),
                "physical",
                true,
                metrics.as_object().unwrap(),
                at,
            )
            .unwrap();
        };
        // Node 7 connected long ago and still reports; node 8 went quiet.
        add(
            7,
            "metadata",
            100,
            serde_json::json!({"firmware_version": "2.7.0"}),
        );
        add(
            7,
            "metadata",
            200,
            serde_json::json!({"firmware_version": "2.8.301"}),
        );
        add(7, "myinfo", 200, serde_json::json!({"reboot_count": 3}));
        add(7, "queue", 10_000, serde_json::json!({"free": 16}));
        add(
            8,
            "metadata",
            200,
            serde_json::json!({"firmware_version": "2.6.0"}),
        );

        let nodes = latest(&connection, 5_000).unwrap();
        assert_eq!(nodes.len(), 1, "a node with only old facts is not listed");
        let node = &nodes[0];
        assert_eq!(node.node_num, 7);
        assert_eq!(node.last_at, 10_000);
        assert_eq!(
            node.kinds["metadata"].metrics["firmware_version"],
            "2.8.301"
        );
        assert_eq!(node.kinds["metadata"].at, 200);
        assert_eq!(node.kinds["myinfo"].metrics["reboot_count"], 3);
    }

    #[test]
    fn series_averages_gauges_and_counts_growth_across_a_reboot() {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        // One LocalStats every 15 minutes; the node restarts before the last.
        let samples = [
            (0, 1_000, 100, -90),
            (900, 1_900, 250, -92),
            (1_800, 2_800, 400, -94),
            (2_700, 100, 30, -96),
        ];
        for (index, (at, uptime, rx, noise)) in samples.into_iter().enumerate() {
            let metrics = serde_json::json!({
                "uptime_seconds": uptime,
                "num_packets_rx": rx,
                "noise_floor": noise,
            });
            insert(
                &connection,
                7,
                index as u32 + 1,
                "local",
                Some("!00000007"),
                "physical",
                true,
                metrics.as_object().unwrap(),
                at,
            )
            .unwrap();
        }
        let window = BreakdownWindow {
            start: 0,
            step: 900,
            count: 4,
            offset: 0,
        };
        let series = series(&connection, 7, window).unwrap();
        assert_eq!(series.samples, 4);
        assert_eq!(
            series.series["local.noise_floor"],
            [Some(-90.0), Some(-92.0), Some(-94.0), Some(-96.0)]
        );
        // Growth per bucket; none is invented across the reboot.
        assert_eq!(
            series.increases["local.num_packets_rx"],
            [None, Some(150.0), Some(150.0), None]
        );
        assert_eq!(series.reboots, [2_600]);
        assert!(!series.series.contains_key("local.num_packets_rx"));
        // Another node's samples stay out.
        assert_eq!(super::series(&connection, 8, window).unwrap().samples, 0);
    }
}
