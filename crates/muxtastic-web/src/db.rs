//! SQLite history for mesh packets, messages, nodes and Nexus raw frames.
//!
//! Writes arrive on a bounded channel and are applied by a single writer task;
//! HTTP handlers query the same connection through short blocking tasks. The
//! database is a normal SQLite file, so it can be opened with any SQLite client
//! while the daemon is running.

use crate::util::{now_unix, now_unix_ms};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use anyhow::{Context, Result};
use meshtastic::protobufs::{self as pb, from_radio};
use meshtastic::Message as ProstMessage;
use muxtastic_core::channel_crypto::{self, ExtraChannel};
use muxtastic_core::meshcore::MeshCoreKeys;
use muxtastic_core::nexus::NexusDiagnostics;
use muxtastic_core::raw_tunnel::{
    meshcore_payload_name, meshcore_route_name, parse_chunk, parse_meshcore_frame,
    parse_reticulum_frame, reticulum_context_name, reticulum_packet_hash,
    reticulum_packet_type_name, FirmwareTag, LastHop, MeshCoreInfo, RawTunnelFrame, RawTunnelKind,
    ReticulumInfo, MESHCORE_ADVERT_DATA_MAX,
};
use muxtastic_core::reticulum_announce::{destination_label, ReticulumAnnounce};
use muxtastic_core::util::{hex, meshtastic_key_node_num};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use tokio::sync::mpsc;
use tracing::{info, warn};

/// Where a frame entered the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbSource {
    /// Read from the physical node's PhoneAPI stream.
    Physical,
    /// Read from a broker by the read-only web source.
    Mqtt,
    /// Echoed locally from a connected client.
    Client,
    /// Multicast on the LAN by a node with "Mesh via UDP" on.
    Udp,
}

impl DbSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Physical => "physical",
            Self::Mqtt => "mqtt",
            Self::Client => "client",
            Self::Udp => "udp",
        }
    }
}

pub enum DbWrite {
    Frame {
        frame: Box<pb::FromRadio>,
        diagnostics: Option<NexusDiagnostics>,
        source: DbSource,
        receiver: Option<String>,
        /// Channel name known from outside the packet (an MQTT topic or
        /// envelope). Takes precedence over the per-receiver index lookup.
        channel_name: Option<String>,
    },
    Raw(Box<RawTunnelFrame>),
    Udp(Box<crate::udp_db::UdpPacket>),
}

pub type DbReceiver = mpsc::Receiver<DbWrite>;

const QUEUE_CAPACITY: usize = 4096;
const BATCH_SIZE: usize = 1024;
/// Read-only connections for HTTP queries. WAL lets them run while the
/// writer holds its own connection, so slow queries never stall ingestion.
const READER_CONNECTIONS: usize = 4;
/// Rows deleted per transaction by the retention cleanup.
const CLEANUP_CHUNK: usize = 5_000;
const STATEMENT_CACHE: usize = 128;
/// Candidate names reported for one ambiguous MeshCore hash.
const MAX_HASH_NAMES: usize = 4;
/// MeshCore ("JenCore") channels are labelled `JC:<name>` next to Meshtastic ones.
const MESHCORE_CHANNEL_PREFIX: &str = "JC:";
/// Newest MeshCore group frames scanned for the chat log.
const MESHCORE_CHAT_SCAN: i64 = 5_000;
/// A bridged Meshtastic copy of a MeshCore message arrives within this time.
const MESHCORE_TWIN_SECS: i64 = 120;
/// Newest frames of one raw feed parsed for the per-feed statistics.
const JRAW_STATS_SCAN: i64 = 50_000;
/// Windows longer than this read `packets` in full instead of through the
/// `received_at` index: on a week of history the scan is faster (measured
/// 2026-12-03 on 126k packets: 7 days 693 ms by index, 424 ms by scan; one
/// day 64 ms by index, 155 ms by scan).
const BREAKDOWN_SCAN_SECS: i64 = 2 * 86_400;
/// Breakdown kind for ADS-B frames. Not 3: in `raw_frames` and `/api/raw`
/// kind 3 is the Meshtastic raw feed (ADS-B is JRAW type 3 on the wire, but
/// lives in its own tables).
pub const BREAKDOWN_ADSB: i64 = 4;
/// Newest raw frames examined when a filter needs the parsed frame.
const RAW_FILTER_SCAN: i64 = 50_000;
// The `(from_num, packet_id)` unique indexes on `packets` and `messages` are
// partial (`WHERE packet_id > 0`). SQLite only uses a partial index when the
// query itself says `packet_id > 0`, so every lookup or join on that pair
// repeats the condition; without it the planner walks all packets of the
// sender, or the whole `messages` table, per row.

/// Copies of one MeshCore packet listed with it (a flood is rarely heard
/// more than ten times).
const MAX_PACKET_COPIES: i64 = 64;
/// Newest MeshCore TRACE and CONTROL frames read for the traces view.
const MESHCORE_TRACE_SCAN: i64 = 5_000;
/// Newest frames of one gateway read for its last-hop statistics.
const MESHCORE_RELAY_SCAN: i64 = 20_000;
/// Samples per last hop kept for the signal timelines.
const MESHCORE_RELAY_SAMPLES: usize = 150;
/// Last hops, busiest first, that get a signal timeline.
const MESHCORE_RELAY_TIMELINES: usize = 20;

pub struct Database {
    conn: Arc<Mutex<Connection>>,
    /// Empty for in-memory databases, which only exist on one connection.
    readers: Vec<Mutex<Connection>>,
    next_reader: AtomicUsize,
    tx: mpsc::Sender<DbWrite>,
    extra_channels: Vec<ExtraChannel>,
    meshcore: MeshCoreKeys,
    dropped_frames: AtomicU64,
    dropped_raw_frames: AtomicU64,
    /// ADS-B tracker state, used by the writer only.
    adsb: Mutex<crate::adsb_db::AdsbState>,
    /// Every stored ADS-B frame, for the AVR feed.
    adsb_feed: tokio::sync::broadcast::Sender<crate::adsb_db::AdsbFeedFrame>,
}

impl Database {
    /// Open (or create) the database and its schema.
    pub fn open(path: &str) -> Result<(Arc<Self>, DbReceiver)> {
        Self::open_with_channels(path, Vec::new())
    }

    /// Open the database with extra channel keys for opaque packet decryption.
    pub fn open_with_channels(
        path: &str,
        extra_channels: Vec<ExtraChannel>,
    ) -> Result<(Arc<Self>, DbReceiver)> {
        Self::open_with_keys(path, extra_channels, MeshCoreKeys::default())
    }

    /// Open the database with Meshtastic extra channels and MeshCore keys.
    pub fn open_with_keys(
        path: &str,
        extra_channels: Vec<ExtraChannel>,
        meshcore: MeshCoreKeys,
    ) -> Result<(Arc<Self>, DbReceiver)> {
        let path = path.trim();
        let path = if path.is_empty() { ":memory:" } else { path };
        if path != ":memory:" {
            if let Some(parent) = Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).with_context(|| {
                        format!("failed to create database directory {}", parent.display())
                    })?;
                }
            }
        }

        let connection = Connection::open(path)
            .with_context(|| format!("failed to open SQLite database {path}"))?;
        init_schema(&connection)?;
        connection.set_prepared_statement_cache_capacity(STATEMENT_CACHE);
        // Index statistics let the planner pick the right index. Without
        // them (`sqlite_stat1` absent) it guesses. Runs before the readers
        // open so they start with the statistics.
        optimize(&connection, true);

        let mut readers = Vec::new();
        if path != ":memory:" {
            for _ in 0..READER_CONNECTIONS {
                let reader = Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .with_context(|| format!("failed to open SQLite database {path} for reading"))?;
                reader.execute_batch("PRAGMA busy_timeout=5000; PRAGMA query_only=ON;")?;
                reader.set_prepared_statement_cache_capacity(STATEMENT_CACHE);
                readers.push(Mutex::new(reader));
            }
        }

        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        Ok((
            Arc::new(Self {
                conn: Arc::new(Mutex::new(connection)),
                readers,
                next_reader: AtomicUsize::new(0),
                tx,
                extra_channels,
                meshcore,
                dropped_frames: AtomicU64::new(0),
                dropped_raw_frames: AtomicU64::new(0),
                adsb: Mutex::new(crate::adsb_db::AdsbState::default()),
                adsb_feed: tokio::sync::broadcast::channel(1024).0,
            }),
            rx,
        ))
    }

    pub fn record_frame(
        &self,
        frame: pb::FromRadio,
        diagnostics: Option<NexusDiagnostics>,
        source: DbSource,
        receiver: Option<String>,
    ) {
        self.record_frame_on_channel(frame, diagnostics, source, receiver, None);
    }

    /// Like [`Self::record_frame`], for callers that already know the channel
    /// name (the MQTT source reads it from the topic or envelope).
    pub fn record_frame_on_channel(
        &self,
        frame: pb::FromRadio,
        diagnostics: Option<NexusDiagnostics>,
        source: DbSource,
        receiver: Option<String>,
        channel_name: Option<String>,
    ) {
        if self
            .tx
            .try_send(DbWrite::Frame {
                frame: Box::new(frame),
                diagnostics,
                source,
                receiver,
                channel_name,
            })
            .is_err()
        {
            self.note_drop(&self.dropped_frames, "frame");
        }
    }

    pub fn record_raw_frame(&self, frame: RawTunnelFrame) {
        if self.tx.try_send(DbWrite::Raw(Box::new(frame))).is_err() {
            self.note_drop(&self.dropped_raw_frames, "raw frame");
        }
    }

    pub fn record_udp(&self, packet: crate::udp_db::UdpPacket) {
        if self.tx.try_send(DbWrite::Udp(Box::new(packet))).is_err() {
            self.note_drop(&self.dropped_frames, "UDP packet");
        }
    }

    /// The node last identified at each UDP sender address.
    pub(crate) fn known_udp_senders(&self) -> Result<Vec<(String, u32)>> {
        let connection = self.reader();
        crate::udp_db::known_senders(&connection)
    }

    /// Newest transmissions seen over UDP, and who sent how many.
    pub fn query_udp(&self, limit: usize) -> Result<crate::udp_db::UdpOverview> {
        let connection = self.reader();
        crate::udp_db::overview(&connection, limit, now_unix())
    }

    fn note_drop(&self, counter: &AtomicU64, kind: &str) {
        let dropped = counter.fetch_add(1, Ordering::Relaxed) + 1;
        if dropped == 1 || dropped.is_multiple_of(1000) {
            warn!(dropped, kind, "web database queue full; dropping writes");
        }
    }

    /// A connection for read queries: an idle reader when there is one,
    /// otherwise wait for the next in round-robin order.
    fn reader(&self) -> MutexGuard<'_, Connection> {
        if self.readers.is_empty() {
            return self.conn.lock().unwrap_or_else(|error| error.into_inner());
        }
        for reader in &self.readers {
            match reader.try_lock() {
                Ok(guard) => return guard,
                Err(std::sync::TryLockError::Poisoned(error)) => return error.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {}
            }
        }
        let index = self.next_reader.fetch_add(1, Ordering::Relaxed) % self.readers.len();
        self.readers[index]
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    #[cfg(test)]
    fn apply(&self, write: DbWrite) -> Result<()> {
        if matches!(&write, DbWrite::Raw(frame) if frame.kind == RawTunnelKind::Adsb) {
            return self.apply_batch(vec![write]);
        }
        let connection = self.conn.lock().unwrap_or_else(|error| error.into_inner());
        apply_write(&connection, write, &self.extra_channels, now_unix())
    }

    fn apply_batch(&self, writes: Vec<DbWrite>) -> Result<()> {
        let mut connection = self.conn.lock().unwrap_or_else(|error| error.into_inner());
        let transaction = connection.transaction()?;
        let mut feed = Vec::new();
        for write in writes {
            let result = match write {
                // ADS-B batches go to their own tables, never `raw_frames`:
                // there kind 3 is the Meshtastic raw feed.
                DbWrite::Raw(frame) if frame.kind == RawTunnelKind::Adsb => {
                    let mut adsb = self.adsb.lock().unwrap_or_else(|error| error.into_inner());
                    crate::adsb_db::apply_batch(&transaction, &mut adsb, &frame, now_unix_ms())
                        .map(|frames| feed.extend(frames))
                }
                write => apply_write(&transaction, write, &self.extra_channels, now_unix()),
            };
            if let Err(error) = result {
                warn!(%error, "web database write failed");
            }
        }
        transaction.commit()?;
        drop(connection);
        for frame in feed {
            // No receiver (AVR off, nobody connected) is fine.
            let _ = self.adsb_feed.send(frame);
        }
        Ok(())
    }

    /// Where ADS-B positions are decoded from when the receiving node has
    /// no position of its own (`[adsb] reference_latitude/longitude`).
    pub fn set_adsb_reference(&self, reference: Option<(f64, f64)>) {
        self.adsb
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .reference = reference;
    }

    /// Every ADS-B frame as it is stored.
    pub fn subscribe_adsb(
        &self,
    ) -> tokio::sync::broadcast::Receiver<crate::adsb_db::AdsbFeedFrame> {
        self.adsb_feed.subscribe()
    }

    /// Aircraft heard within `max_age` seconds, newest first, with trails.
    pub fn query_adsb_aircraft(&self, max_age: i64) -> Result<Vec<crate::adsb_db::AdsbAircraft>> {
        let connection = self.reader();
        crate::adsb_db::query_aircraft(&connection, now_unix() - max_age)
    }

    /// Newest ADS-B frames, of one aircraft or all.
    pub fn query_adsb_frames(
        &self,
        icao: Option<u32>,
        limit: usize,
    ) -> Result<Vec<crate::adsb_db::AdsbFrameRow>> {
        let connection = self.reader();
        crate::adsb_db::query_frames(&connection, icao, limit)
    }

    pub fn query_adsb_stats(&self) -> Result<crate::adsb_db::AdsbStats> {
        let connection = self.reader();
        crate::adsb_db::query_stats(&connection, now_unix())
    }

    /// Delete ADS-B frames and tracks older than `hours`, and aircraft not
    /// heard for `days`. 0 keeps them.
    pub fn cleanup_adsb(&self, hours: u64, days: u64) -> Result<usize> {
        let mut removed = 0;
        loop {
            let deleted = {
                let connection = self.conn.lock().unwrap_or_else(|error| error.into_inner());
                crate::adsb_db::cleanup(&connection, now_unix(), hours, days, CLEANUP_CHUNK)?
            };
            removed += deleted;
            // Each call deletes at most one chunk per table.
            if deleted < CLEANUP_CHUNK {
                break;
            }
        }
        Ok(removed)
    }

    /// Newest telemetry of every node heard in the last `max_age` seconds.
    pub fn query_telemetry_latest(
        &self,
        max_age: i64,
    ) -> Result<Vec<crate::telemetry_db::TelemetryNode>> {
        let connection = self.reader();
        crate::telemetry_db::latest(&connection, now_unix() - max_age)
    }

    /// One node's telemetry in buckets over `window`.
    pub fn query_telemetry_series(
        &self,
        node_num: u32,
        window: BreakdownWindow,
    ) -> Result<crate::telemetry_db::TelemetrySeries> {
        let connection = self.reader();
        crate::telemetry_db::series(&connection, node_num, window)
    }

    /// Nexus commands and replies heard in the last `max_age` seconds.
    pub fn query_nexus_overview(&self, max_age: i64) -> Result<crate::nexus_db::NexusOverview> {
        let connection = self.reader();
        let now = now_unix();
        crate::nexus_db::overview(&connection, now - max_age, now)
    }

    /// One node's Nexus reply values over `window`.
    pub fn query_nexus_series(
        &self,
        node_num: u32,
        window: BreakdownWindow,
    ) -> Result<crate::telemetry_db::TelemetrySeries> {
        let connection = self.reader();
        crate::nexus_db::series(&connection, node_num, window)
    }

    /// Mesh-wide statistics. They scan the whole packet history (~0.7 s on a
    /// week); the server caches the answer (see `swr`).
    pub fn query_stats(&self) -> Result<Stats> {
        let connection = self.reader();
        stats(&connection)
    }

    /// Senders on one channel of the Channels tab, busiest first.
    pub fn query_channel_nodes(&self, key: &str) -> Result<Vec<ChannelNodeCount>> {
        let connection = self.reader();
        channel_nodes(&connection, key)
    }

    /// Text messages, newest first. Meshtastic messages come from the
    /// `messages` table; MeshCore group messages are decrypted from the stored
    /// frames and appear on `JC:<channel>` channels.
    ///
    /// A node may also bridge MeshCore chat into Meshtastic channels of the
    /// same `JC:` name. A decrypted message with such a twin (same channel and
    /// text, received within [`MESHCORE_TWIN_SECS`]) is not listed again.
    pub fn query_messages(&self, channel: Option<&str>, limit: usize) -> Result<Vec<Message>> {
        self.query_messages_on(channel, None, limit)
    }

    /// [`Self::query_messages`] limited to one network: `meshtastic` lists
    /// the Meshtastic messages (bridged `JC:` copies included), `meshcore`
    /// only what was decrypted from MeshCore frames.
    pub fn query_messages_on(
        &self,
        channel: Option<&str>,
        network: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Message>> {
        let connection = self.reader();
        let network = network.filter(|name| !name.is_empty());
        if network == Some("meshcore") {
            let mut out = meshcore_messages(&connection, &self.meshcore, channel)?;
            out.sort_by_key(|message| std::cmp::Reverse(message.received_at));
            out.truncate(limit.clamp(1, 1000));
            return Ok(out);
        }
        let mut out = messages(&connection, channel, limit)?;
        if network.is_none() && channel.is_none_or(|name| name.starts_with(MESHCORE_CHANNEL_PREFIX))
        {
            // (channel, text) -> indexes of the bridged Meshtastic messages.
            let mut bridged: HashMap<(String, String), Vec<usize>> = HashMap::new();
            for (index, message) in out.iter().enumerate() {
                if message.channel_name.starts_with(MESHCORE_CHANNEL_PREFIX) {
                    bridged
                        .entry((message.channel_name.clone(), message.text.clone()))
                        .or_default()
                        .push(index);
                }
            }
            for mut message in meshcore_messages(&connection, &self.meshcore, channel)? {
                let twin = bridged
                    .get(&(message.channel_name.clone(), message.text.clone()))
                    .and_then(|indexes| {
                        indexes.iter().copied().find(|index| {
                            (out[*index].received_at - message.received_at).abs()
                                <= MESHCORE_TWIN_SECS
                        })
                    });
                match twin {
                    // The bridged copy stays; it gains the paths and region
                    // of the MeshCore frames, which the bridge does not carry.
                    Some(index) => {
                        let bridged = &mut out[index];
                        bridged
                            .meshcore_receptions
                            .append(&mut message.meshcore_receptions);
                        bridged.region_code = bridged.region_code.or(message.region_code);
                        bridged.region = bridged.region.take().or(message.region);
                    }
                    None => out.push(message),
                }
            }
            out.sort_by_key(|message| std::cmp::Reverse(message.received_at));
            out.truncate(limit.clamp(1, 1000));
        }
        Ok(out)
    }

    /// Activity summary of one raw feed: 1 = MeshCore, 2 = Reticulum.
    /// `kind` 0 is Meshtastic packets, 1 MeshCore and 2 Reticulum frames,
    /// over the last 24 hours in hour buckets.
    pub fn query_hourly_breakdown(&self, kind: i64) -> Result<HourlyBreakdown> {
        self.query_breakdown(kind, BreakdownWindow::last_day(now_unix()))
    }

    /// [`Self::query_hourly_breakdown`] over any window (see
    /// [`BreakdownWindow::new`]).
    pub fn query_breakdown(&self, kind: i64, window: BreakdownWindow) -> Result<HourlyBreakdown> {
        let connection = self.reader();
        hourly_breakdown(&connection, kind, &self.meshcore, window)
    }

    pub fn query_jraw_stats(&self, kind: i64) -> Result<JrawStats> {
        let connection = self.reader();
        jraw_stats(&connection, kind, &self.meshcore, now_unix())
    }

    pub fn query_nodes(&self) -> Result<Vec<Node>> {
        let connection = self.reader();
        nodes(&connection)
    }

    pub fn query_node_names(&self) -> Result<Vec<NodeName>> {
        let connection = self.reader();
        node_names(&connection)
    }

    pub fn query_raw_frames(&self, kind: Option<i64>, limit: usize) -> Result<Vec<RawFrame>> {
        let filter = RawFilter {
            kind,
            ..RawFilter::default()
        };
        self.query_raw_frames_filtered(&filter, limit)
    }

    pub fn query_raw_frames_filtered(
        &self,
        filter: &RawFilter,
        limit: usize,
    ) -> Result<Vec<RawFrame>> {
        let connection = self.reader();
        raw_frames(&connection, filter, limit, &self.meshcore)
    }

    /// What the raw frames of one feed can be filtered by, with frame counts.
    pub fn query_raw_filters(&self, kind: i64) -> Result<RawFilterOptions> {
        let connection = self.reader();
        raw_filter_options(&connection, kind, &self.meshcore)
    }

    /// Names (never keys) of the MeshCore channels and regions in use.
    pub fn meshcore_keys(&self) -> &MeshCoreKeys {
        &self.meshcore
    }

    pub fn query_channels(&self) -> Result<Vec<ChannelInfo>> {
        let connection = self.reader();
        let mut out = channels(&connection)?;
        // MeshCore channels we hold a key for, unless a Meshtastic channel of
        // that name is already listed; -1 marks them as not Meshtastic.
        for channel in self.meshcore.channels() {
            let name = meshcore_channel_label(&channel.name);
            if !out
                .iter()
                .any(|known| known.key == name || known.name == name)
            {
                out.push(ChannelInfo {
                    channel: -1,
                    name: name.clone(),
                    role: 0,
                    key: name,
                });
            }
        }
        Ok(out)
    }

    pub fn query_node(&self, num: i64) -> Result<Option<Node>> {
        let connection = self.reader();
        node(&connection, num)
    }

    pub fn query_node_packets(&self, num: i64, limit: usize) -> Result<Vec<PacketRow>> {
        let connection = self.reader();
        node_packets(&connection, num, limit)
    }

    pub fn query_direct_nodes(&self, receiver: &str, limit: usize) -> Result<Vec<DirectNode>> {
        let connection = self.reader();
        direct_nodes(&connection, receiver, limit)
    }

    pub fn query_mqtt_gateways(&self, limit: usize) -> Result<Vec<MqttGateway>> {
        let connection = self.reader();
        mqtt_gateways(&connection, limit)
    }

    pub fn query_packets(&self, filter: &PacketFilter) -> Result<Vec<PacketListEntry>> {
        let connection = self.reader();
        packet_list(&connection, filter)
    }

    pub fn query_packet_filters(&self) -> Result<PacketFilterOptions> {
        let connection = self.reader();
        packet_filters(&connection)
    }

    pub fn query_jraw_nodes(&self, kind: Option<i64>, limit: usize) -> Result<Vec<JrawNode>> {
        let connection = self.reader();
        jraw_nodes(&connection, kind, limit, &self.meshcore)
    }

    /// Refresh the query planner's index statistics for tables that changed
    /// a lot since the last run. Cheap; meant to run every hour or so.
    pub fn refresh_statistics(&self) {
        let connection = self.conn.lock().unwrap_or_else(|error| error.into_inner());
        optimize(&connection, false);
    }

    /// Delete packet-derived history older than `days`; nodes/channels are kept.
    ///
    /// Rows go in small transactions so the writer and the HTTP queries are
    /// never blocked for long, even when a lot of history expires at once.
    pub fn cleanup_older_than(&self, days: u64) -> Result<usize> {
        if days == 0 {
            return Ok(0);
        }
        let seconds = days.saturating_mul(86_400).min(i64::MAX as u64) as i64;
        let cutoff = now_unix().saturating_sub(seconds);
        let mut removed = 0;
        let mut receptions_removed = false;
        for table in [
            "messages",
            "packet_receptions",
            "traceroutes",
            "raw_frames",
            "telemetry",
            "udp_transmissions",
            "packets",
        ] {
            let sql = format!(
                "DELETE FROM {table} WHERE id IN
                 (SELECT id FROM {table} WHERE received_at < ?1 LIMIT ?2)"
            );
            loop {
                let deleted = {
                    let connection = self.conn.lock().unwrap_or_else(|error| error.into_inner());
                    execute_cached(&connection, &sql, params![cutoff, CLEANUP_CHUNK as i64])?
                };
                removed += deleted;
                receptions_removed |= deleted > 0 && table == "packet_receptions";
                if deleted < CLEANUP_CHUNK {
                    break;
                }
            }
        }
        if removed > 0 {
            let mut connection = self.conn.lock().unwrap_or_else(|error| error.into_inner());
            if receptions_removed {
                let transaction = connection.transaction()?;
                rebuild_reception_summary(&transaction)?;
                transaction.commit()?;
            }
            // Only effective on files in incremental auto-vacuum mode.
            if let Err(error) = connection.execute_batch("PRAGMA incremental_vacuum;") {
                warn!(%error, "could not release free database pages");
            }
        }
        Ok(removed)
    }

    /// MeshCore TRACE packets and node discovery rounds, newest first.
    pub fn query_meshcore_traces(&self, limit: usize) -> Result<Vec<MeshCoreTraceEntry>> {
        let connection = self.reader();
        meshcore_traces(&connection, limit)
    }

    /// Gateways (`!xxxxxxxx`) that have stored MeshCore frames.
    pub fn query_meshcore_gateways(&self) -> Result<Vec<String>> {
        let connection = self.reader();
        let mut statement = connection
            .prepare_cached("SELECT DISTINCT gateway FROM raw_frames WHERE kind = 1 ORDER BY 1")?;
        let rows = statement.query_map([], |row| row.get::<_, i64>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(format!("!{:08x}", row? as u32));
        }
        Ok(out)
    }

    /// Who one gateway hears MeshCore frames from: the last hop of each copy.
    pub fn query_meshcore_relays(&self, gateway: i64, limit: usize) -> Result<MeshCoreRelayStats> {
        let connection = self.reader();
        meshcore_relays(&connection, gateway, limit)
    }

    pub fn query_traceroutes(&self, limit: usize) -> Result<Vec<Traceroute>> {
        let connection = self.reader();
        traceroutes(&connection, limit)
    }

    pub fn query_receptions(&self, from_num: i64, packet_id: i64) -> Result<Vec<Reception>> {
        let connection = self.reader();
        receptions(&connection, from_num, packet_id)
    }

    pub fn query_recent_receptions(&self, limit: usize) -> Result<Vec<Reception>> {
        let connection = self.reader();
        recent_receptions(&connection, limit)
    }

    pub fn query_reception_matrix(
        &self,
        networks: MatrixNetworks,
        limit: usize,
    ) -> Result<ReceptionMatrix> {
        let connection = self.reader();
        reception_matrix_for(&connection, networks, limit, &self.meshcore)
    }

    pub fn query_node_receptions(&self, from_num: i64, limit: usize) -> Result<Vec<Reception>> {
        let connection = self.reader();
        node_receptions(&connection, from_num, limit)
    }

    pub fn query_relay_stats(&self, receiver: &str, limit: usize) -> Result<Vec<RelayStats>> {
        let connection = self.reader();
        relay_stats(&connection, receiver, limit)
    }

    pub fn query_relay_series(&self, receiver: &str, limit: usize) -> Result<Vec<RelaySample>> {
        let connection = self.reader();
        relay_series(&connection, receiver, limit)
    }
}

/// Single blocking writer; keeps SQLite work off the async runtime threads.
pub async fn run_writer(db: Weak<Database>, mut rx: DbReceiver) {
    let result = tokio::task::spawn_blocking(move || {
        while let Some(write) = rx.blocking_recv() {
            let Some(db) = db.upgrade() else {
                break;
            };
            let mut writes = Vec::with_capacity(BATCH_SIZE);
            writes.push(write);
            while writes.len() < BATCH_SIZE {
                match rx.try_recv() {
                    Ok(write) => writes.push(write),
                    Err(_) => break,
                }
            }
            if let Err(error) = db.apply_batch(writes) {
                warn!(%error, "web database batch failed");
            }
        }
    })
    .await;
    if let Err(error) = result {
        warn!(%error, "web database writer task failed");
    }
}

fn apply_write(
    connection: &Connection,
    write: DbWrite,
    extra_channels: &[ExtraChannel],
    now: i64,
) -> Result<()> {
    match write {
        DbWrite::Frame {
            frame,
            diagnostics,
            source,
            receiver,
            channel_name,
        } => apply_frame(
            connection,
            &frame,
            diagnostics,
            source,
            receiver.as_deref(),
            channel_name.as_deref().filter(|name| !name.is_empty()),
            extra_channels,
            now,
        ),
        DbWrite::Raw(frame) => apply_raw(connection, &frame, now),
        DbWrite::Udp(udp) => {
            crate::udp_db::record(connection, &udp, now)?;
            // The node's own connection already delivers what it hears;
            // storing this copy too would count that reception twice.
            if udp.local {
                return Ok(());
            }
            let (packet, receiver) = udp.reception();
            apply_frame(
                connection,
                &pb::FromRadio {
                    id: 0,
                    payload_variant: Some(from_radio::PayloadVariant::Packet(packet)),
                },
                udp.diagnostics,
                DbSource::Udp,
                receiver.as_deref(),
                None,
                extra_channels,
                now,
            )
        }
    }
}

fn init_schema(connection: &Connection) -> Result<()> {
    connection
        .execute_batch(
            r#"
PRAGMA auto_vacuum=INCREMENTAL;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
PRAGMA journal_size_limit=67108864;

CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_id INTEGER NOT NULL,
    from_num INTEGER NOT NULL,
    to_num INTEGER NOT NULL,
    relay_node INTEGER NOT NULL DEFAULT 0,
    channel INTEGER NOT NULL,
    channel_name TEXT NOT NULL DEFAULT '',
    decrypted INTEGER NOT NULL DEFAULT 0,
    portnum INTEGER,
    bytes INTEGER NOT NULL DEFAULT 0,
    transport INTEGER NOT NULL,
    via_mqtt INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'physical',
    reception_count INTEGER NOT NULL DEFAULT 0,
    gateway_count INTEGER NOT NULL DEFAULT 0,
    best_snr REAL,
    best_rssi INTEGER,
    rx_time INTEGER NOT NULL,
    rx_snr REAL,
    rx_rssi INTEGER,
    rx_frequency_error REAL,
    rx_coding_rate INTEGER,
    rx_sf_tier INTEGER,
    hop_limit INTEGER,
    hop_start INTEGER,
    received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_packets_received_at ON packets(received_at);
CREATE INDEX IF NOT EXISTS idx_packets_channel ON packets(channel);
CREATE INDEX IF NOT EXISTS idx_packets_from ON packets(from_num);
CREATE INDEX IF NOT EXISTS idx_packets_channel_from ON packets(channel, from_num);

CREATE TABLE IF NOT EXISTS packet_receptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_id INTEGER NOT NULL,
    from_num INTEGER NOT NULL,
    to_num INTEGER NOT NULL,
    relay_node INTEGER NOT NULL DEFAULT 0,
    channel INTEGER NOT NULL,
    channel_name TEXT NOT NULL DEFAULT '',
    decrypted INTEGER NOT NULL DEFAULT 0,
    receiver TEXT NOT NULL,
    source TEXT NOT NULL,
    via_mqtt INTEGER NOT NULL,
    rx_time INTEGER NOT NULL,
    rx_snr REAL,
    rx_rssi INTEGER,
    rx_frequency_error REAL,
    rx_coding_rate INTEGER,
    rx_sf_tier INTEGER,
    hop_limit INTEGER,
    hop_start INTEGER,
    received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_receptions_packet_receiver
    ON packet_receptions(from_num, packet_id, receiver) WHERE packet_id > 0;
CREATE INDEX IF NOT EXISTS idx_receptions_packet
    ON packet_receptions(from_num, packet_id);
CREATE INDEX IF NOT EXISTS idx_receptions_received_at
    ON packet_receptions(received_at);
CREATE INDEX IF NOT EXISTS idx_receptions_receiver
    ON packet_receptions(receiver);
CREATE INDEX IF NOT EXISTS idx_receptions_receiver_time
    ON packet_receptions(receiver, received_at, id);

-- One row per (sender, receiver, source): keeps gateway lists and per-gateway
-- totals cheap without scanning packet_receptions.
CREATE TABLE IF NOT EXISTS reception_summary (
    from_num INTEGER NOT NULL,
    receiver TEXT NOT NULL,
    source TEXT NOT NULL,
    receptions INTEGER NOT NULL DEFAULT 0,
    last_heard INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (from_num, receiver, source)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_reception_summary_receiver
    ON reception_summary(receiver, source);

CREATE TABLE IF NOT EXISTS traceroutes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_id INTEGER NOT NULL,
    from_num INTEGER NOT NULL,
    to_num INTEGER NOT NULL,
    channel INTEGER NOT NULL,
    request_id INTEGER NOT NULL DEFAULT 0,
    rx_time INTEGER NOT NULL,
    route TEXT NOT NULL,
    snr_towards TEXT NOT NULL,
    route_back TEXT NOT NULL,
    snr_back TEXT NOT NULL,
    source TEXT NOT NULL,
    receiver TEXT,
    decrypted INTEGER NOT NULL DEFAULT 0,
    received_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_traceroutes_packet
    ON traceroutes(from_num, packet_id) WHERE packet_id > 0;
CREATE INDEX IF NOT EXISTS idx_traceroutes_received_at
    ON traceroutes(received_at);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_id INTEGER NOT NULL,
    from_num INTEGER NOT NULL,
    to_num INTEGER NOT NULL,
    channel INTEGER NOT NULL,
    channel_name TEXT NOT NULL DEFAULT '',
    decrypted INTEGER NOT NULL DEFAULT 0,
    text TEXT NOT NULL,
    rx_time INTEGER NOT NULL,
    rx_snr REAL,
    rx_rssi INTEGER,
    rx_frequency_error REAL,
    rx_coding_rate INTEGER,
    rx_sf_tier INTEGER,
    hop_limit INTEGER,
    hop_start INTEGER,
    via_mqtt INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'physical',
    received_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_packet
    ON messages(from_num, packet_id) WHERE packet_id > 0;
CREATE INDEX IF NOT EXISTS idx_messages_channel ON messages(channel);
CREATE INDEX IF NOT EXISTS idx_messages_received_at ON messages(received_at);

CREATE TABLE IF NOT EXISTS nodes (
    num INTEGER PRIMARY KEY,
    node_id TEXT,
    long_name TEXT,
    short_name TEXT,
    hw_model INTEGER,
    role INTEGER,
    last_heard INTEGER NOT NULL DEFAULT 0,
    snr REAL,
    hops_away INTEGER,
    via_mqtt INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'physical',
    battery_level INTEGER,
    voltage REAL,
    channel_utilization REAL,
    air_util_tx REAL,
    latitude_i INTEGER,
    longitude_i INTEGER,
    altitude INTEGER,
    public_key BLOB,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_last_heard ON nodes(last_heard);
CREATE INDEX IF NOT EXISTS idx_nodes_node_id ON nodes(node_id);

CREATE TABLE IF NOT EXISTS channels (
    idx INTEGER PRIMARY KEY,
    name TEXT,
    role INTEGER,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS node_channels (
    receiver TEXT NOT NULL,
    idx INTEGER NOT NULL,
    name TEXT,
    role INTEGER,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (receiver, idx)
);
CREATE INDEX IF NOT EXISTS idx_node_channels_receiver ON node_channels(receiver);

CREATE TABLE IF NOT EXISTS raw_frames (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'physical',
    decrypted INTEGER NOT NULL DEFAULT 0,
    gateway INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    channel INTEGER NOT NULL,
    rx_time INTEGER NOT NULL,
    rx_rssi INTEGER,
    rx_snr REAL,
    frequency_error REAL,
    coding_rate INTEGER,
    sf_tier INTEGER,
    frame BLOB NOT NULL,
    frame_len INTEGER NOT NULL,
    route_type INTEGER,
    payload_type INTEGER,
    route_name TEXT,
    payload_name TEXT,
    path_hex TEXT,
    sender_hash TEXT,
    destination_hash TEXT,
    channel_hash INTEGER,
    node_name TEXT,
    public_key BLOB,
    received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_raw_received_at ON raw_frames(received_at);
CREATE INDEX IF NOT EXISTS idx_raw_kind ON raw_frames(kind);
CREATE INDEX IF NOT EXISTS idx_raw_kind_sender ON raw_frames(kind, sender_hash, received_at);
CREATE INDEX IF NOT EXISTS idx_raw_kind_destination ON raw_frames(kind, destination_hash, received_at);

CREATE TABLE IF NOT EXISTS jraw_nodes (
    kind INTEGER NOT NULL,
    node_hash TEXT NOT NULL,
    name TEXT,
    public_key BLOB,
    node_type INTEGER,
    first_heard INTEGER NOT NULL,
    last_heard INTEGER NOT NULL,
    frames INTEGER NOT NULL DEFAULT 0,
    last_gateway INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (kind, node_hash)
);
CREATE INDEX IF NOT EXISTS idx_jraw_nodes_last_heard ON jraw_nodes(last_heard);

-- Spreading factor and TIER detector of the last packet heard directly
-- (zero hops) from each Meshtastic node. A relayed copy carries the relay's
-- SF, not the sender's, so only direct receptions count.
CREATE TABLE IF NOT EXISTS node_sf (
    num INTEGER PRIMARY KEY,
    sf_tier INTEGER NOT NULL,
    heard_at INTEGER NOT NULL
);
"#,
        )
        .context("failed to initialise the SQLite schema")?;
    connection
        .execute_batch(crate::adsb_db::SCHEMA)
        .context("failed to initialise the ADS-B tables")?;
    connection
        .execute_batch(crate::telemetry_db::SCHEMA)
        .context("failed to initialise the telemetry table")?;

    // Version 1 databases predate the Nexus diagnostics columns.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 2 {
        ensure_column(connection, "packets", "rx_frequency_error", "REAL")?;
        ensure_column(connection, "packets", "rx_coding_rate", "INTEGER")?;
        ensure_column(connection, "messages", "rx_frequency_error", "REAL")?;
        ensure_column(connection, "messages", "rx_coding_rate", "INTEGER")?;
        ensure_column(connection, "raw_frames", "frequency_error", "REAL")?;
        ensure_column(connection, "raw_frames", "coding_rate", "INTEGER")?;
        connection.execute_batch("PRAGMA user_version = 2;")?;
    }

    // Version 3 records where each row came from and deduplicates packets.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 3 {
        ensure_column(
            connection,
            "packets",
            "source",
            "TEXT NOT NULL DEFAULT 'physical'",
        )?;
        ensure_column(
            connection,
            "messages",
            "source",
            "TEXT NOT NULL DEFAULT 'physical'",
        )?;
        ensure_column(
            connection,
            "nodes",
            "source",
            "TEXT NOT NULL DEFAULT 'physical'",
        )?;
        ensure_column(
            connection,
            "raw_frames",
            "source",
            "TEXT NOT NULL DEFAULT 'physical'",
        )?;
        connection.execute_batch(
            r#"
DELETE FROM packets
WHERE packet_id > 0
  AND id NOT IN (
      SELECT MIN(id) FROM packets WHERE packet_id > 0
      GROUP BY from_num, packet_id
  );
CREATE UNIQUE INDEX IF NOT EXISTS idx_packets_packet
    ON packets(from_num, packet_id) WHERE packet_id > 0;
PRAGMA user_version = 3;
"#,
        )?;
    }

    // Version 4 keeps one row per receiver/gateway that heard a packet.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 4 {
        ensure_column(
            connection,
            "packets",
            "reception_count",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            connection,
            "packets",
            "gateway_count",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(connection, "packets", "best_snr", "REAL")?;
        ensure_column(connection, "packets", "best_rssi", "INTEGER")?;
        connection.execute_batch("PRAGMA user_version = 4;")?;
    }

    // Version 5 records payload bytes for channel/rate statistics.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 5 {
        ensure_column(connection, "packets", "bytes", "INTEGER NOT NULL DEFAULT 0")?;
        connection.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_packets_channel_from
                 ON packets(channel, from_num);
             PRAGMA user_version = 5;",
        )?;
    }

    // Version 6 records the relay node from the packet header.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 6 {
        ensure_column(
            connection,
            "packets",
            "relay_node",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            connection,
            "packet_receptions",
            "relay_node",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        connection.execute_batch("PRAGMA user_version = 6;")?;
    }

    // Version 7 stores traceroute responses, including the back route.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 7 {
        connection.execute_batch(
            r#"
CREATE TABLE IF NOT EXISTS traceroutes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_id INTEGER NOT NULL,
    from_num INTEGER NOT NULL,
    to_num INTEGER NOT NULL,
    channel INTEGER NOT NULL,
    request_id INTEGER NOT NULL DEFAULT 0,
    rx_time INTEGER NOT NULL,
    route TEXT NOT NULL,
    snr_towards TEXT NOT NULL,
    route_back TEXT NOT NULL,
    snr_back TEXT NOT NULL,
    source TEXT NOT NULL,
    receiver TEXT,
    received_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_traceroutes_packet
    ON traceroutes(from_num, packet_id) WHERE packet_id > 0;
CREATE INDEX IF NOT EXISTS idx_traceroutes_received_at
    ON traceroutes(received_at);
PRAGMA user_version = 7;
"#,
        )?;
    }

    // Version 8 separates configured channel indexes from opaque channel hashes.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 8 {
        connection.execute_batch(
            r#"
UPDATE packets SET channel = 512
WHERE portnum IS NULL AND channel = 0 AND to_num <> 4294967295;
UPDATE packets SET channel = channel + 256
WHERE portnum IS NULL AND channel < 256;
UPDATE packet_receptions SET channel = 512
WHERE EXISTS (
    SELECT 1 FROM packets p
    WHERE p.from_num = packet_receptions.from_num
      AND p.packet_id = packet_receptions.packet_id
      AND p.channel = 512
);
UPDATE packet_receptions SET channel = channel + 256
WHERE channel < 256 AND EXISTS (
    SELECT 1 FROM packets p
    WHERE p.from_num = packet_receptions.from_num
      AND p.packet_id = packet_receptions.packet_id
      AND p.channel >= 256 AND p.channel < 512
);
PRAGMA user_version = 8;
"#,
        )?;
    }

    // Version 9 keeps channel indexes scoped to the receiving node.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 9 {
        connection.execute_batch("PRAGMA user_version = 9;")?;
    }

    // Version 10 stores the resolved channel name on each packet/message/reception.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 10 {
        ensure_column(
            connection,
            "packets",
            "channel_name",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        ensure_column(
            connection,
            "messages",
            "channel_name",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        ensure_column(
            connection,
            "packet_receptions",
            "channel_name",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        connection.execute_batch(
            r#"
UPDATE packet_receptions
SET channel_name = COALESCE(
    (SELECT NULLIF(nc.name, '') FROM node_channels nc
     WHERE nc.receiver = packet_receptions.receiver
       AND nc.idx = packet_receptions.channel),
    '')
WHERE channel_name = '';

UPDATE packets
SET channel_name = COALESCE(
    (SELECT nc.name FROM packet_receptions r
     JOIN node_channels nc
       ON nc.receiver = r.receiver AND nc.idx = r.channel
     WHERE r.from_num = packets.from_num
       AND r.packet_id = packets.packet_id
       AND r.channel = packets.channel
       AND nc.name IS NOT NULL AND nc.name <> ''
     ORDER BY COALESCE(r.rx_snr, -9999) DESC, r.id LIMIT 1),
    '')
WHERE channel_name = '';

UPDATE messages
SET channel_name = COALESCE(
    (SELECT nc.name FROM packet_receptions r
     JOIN node_channels nc
       ON nc.receiver = r.receiver AND nc.idx = r.channel
     WHERE r.from_num = messages.from_num
       AND r.packet_id = messages.packet_id
       AND r.channel = messages.channel
       AND nc.name IS NOT NULL AND nc.name <> ''
     ORDER BY COALESCE(r.rx_snr, -9999) DESC, r.id LIMIT 1),
    '')
WHERE channel_name = '';
CREATE INDEX IF NOT EXISTS idx_packets_channel_name ON packets(channel_name);
CREATE INDEX IF NOT EXISTS idx_packets_from_received ON packets(from_num, received_at, id);
CREATE INDEX IF NOT EXISTS idx_packets_channel_name_from ON packets(channel_name, from_num);
PRAGMA user_version = 10;
"#,
        )?;
    }

    // Version 11 marks packets decoded with an extra channel key.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 11 {
        ensure_column(
            connection,
            "packets",
            "decrypted",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            connection,
            "messages",
            "decrypted",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            connection,
            "packet_receptions",
            "decrypted",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            connection,
            "traceroutes",
            "decrypted",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            connection,
            "raw_frames",
            "decrypted",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        connection.execute_batch("PRAGMA user_version = 11;")?;
    }

    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 12 {
        connection.execute_batch(
            r#"
CREATE INDEX IF NOT EXISTS idx_raw_kind_sender
    ON raw_frames(kind, sender_hash, received_at);
CREATE INDEX IF NOT EXISTS idx_raw_kind_destination
    ON raw_frames(kind, destination_hash, received_at);
DROP INDEX IF EXISTS idx_receptions_packet_receiver;
CREATE INDEX IF NOT EXISTS idx_receptions_packet_receiver
    ON packet_receptions(from_num, packet_id, receiver) WHERE packet_id > 0;

CREATE TABLE IF NOT EXISTS jraw_nodes (
    kind INTEGER NOT NULL,
    node_hash TEXT NOT NULL,
    name TEXT,
    public_key BLOB,
    node_type INTEGER,
    first_heard INTEGER NOT NULL,
    last_heard INTEGER NOT NULL,
    frames INTEGER NOT NULL DEFAULT 0,
    last_gateway INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (kind, node_hash)
);
CREATE INDEX IF NOT EXISTS idx_jraw_nodes_last_heard ON jraw_nodes(last_heard);

INSERT OR IGNORE INTO jraw_nodes
    (kind, node_hash, first_heard, last_heard, frames, last_gateway)
SELECT kind, sender_hash, MIN(received_at), MAX(received_at), COUNT(*), MAX(gateway)
FROM raw_frames
WHERE kind = 1 AND sender_hash IS NOT NULL AND sender_hash <> ''
GROUP BY sender_hash;

UPDATE jraw_nodes SET
    name = COALESCE(
        (SELECT r.node_name FROM raw_frames r
         WHERE r.kind = jraw_nodes.kind AND r.sender_hash = jraw_nodes.node_hash
           AND r.node_name IS NOT NULL
         ORDER BY r.received_at DESC LIMIT 1),
        name),
    public_key = COALESCE(
        (SELECT r.public_key FROM raw_frames r
         WHERE r.kind = jraw_nodes.kind AND r.sender_hash = jraw_nodes.node_hash
           AND r.public_key IS NOT NULL
         ORDER BY r.received_at DESC LIMIT 1),
        public_key)
WHERE kind = 1;

INSERT OR IGNORE INTO jraw_nodes
    (kind, node_hash, first_heard, last_heard, frames, last_gateway)
SELECT kind, destination_hash, MIN(received_at), MAX(received_at), COUNT(*), MAX(gateway)
FROM raw_frames
WHERE kind = 2 AND destination_hash IS NOT NULL AND destination_hash <> ''
GROUP BY destination_hash;
PRAGMA user_version = 12;
"#,
        )?;
    }

    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 13 {
        connection.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_nodes_node_id ON nodes(node_id);
             CREATE INDEX IF NOT EXISTS idx_packets_from_received
                 ON packets(from_num, received_at, id);
             CREATE INDEX IF NOT EXISTS idx_packets_channel_name_from
                 ON packets(channel_name, from_num);
             PRAGMA user_version = 13;",
        )?;
    }

    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 14 {
        connection.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_receptions_receiver_time
                 ON packet_receptions(receiver, received_at, id);
             PRAGMA user_version = 14;",
        )?;
    }

    // Version 15 removes replayed duplicates, adds the reception summary and
    // clears positions that were stored as 0°, 0° for packets without a fix.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 15 {
        migrate_v15(connection)?;
    }

    // Version 16 keeps the position MeshCore nodes advertise.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 16 {
        migrate_v16(connection)?;
    }

    // Version 17 identifies MeshCore packets so the copies of one flood can
    // be listed together, and stores the path hash size for filtering.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 17 {
        migrate_v17(connection)?;
    }

    // Version 18 stores the spreading factor and TIER detector Nexus
    // 2.8.301+ reports for each LoRa reception (`MeshPacket.rx_sf_tier`).
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 18 {
        for table in ["packets", "packet_receptions", "messages"] {
            ensure_column(connection, table, "rx_sf_tier", "INTEGER")?;
        }
        ensure_column(connection, "raw_frames", "sf_tier", "INTEGER")?;
        connection.execute_batch("PRAGMA user_version = 18;")?;
    }

    // Version 19 keeps each node's SF from its direct receptions (`node_sf`,
    // `jraw_nodes.sf_tier`), filled from what is already stored.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 19 {
        migrate_v19(connection)?;
    }

    // Version 20 keeps what Reticulum announces say about their destination
    // (`jraw_nodes.aspect`) and counts announces RNS would reject, replaying
    // the stored announces: LXMF names were missed before.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 20 {
        migrate_v20(connection)?;
    }

    // Version 21 keeps the FEAT2 field of each MeshCore node's last advert
    // (`jraw_nodes.advert_feat2`): ZephCore 1.19.1+ tags its firmware there.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 21 {
        ensure_column(connection, "jraw_nodes", "advert_feat2", "INTEGER")?;
        connection.execute_batch("PRAGMA user_version = 21;")?;
    }

    // Version 22 also keeps FEAT1 (`jraw_nodes.advert_feat1`).
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 22 {
        ensure_column(connection, "jraw_nodes", "advert_feat1", "INTEGER")?;
        connection.execute_batch("PRAGMA user_version = 22;")?;
    }

    // Version 23 checks advert signatures and keeps what a node's adverts
    // say over time (clock, interval, closest hops, hash size, region,
    // stale copies, moves), replaying the stored adverts.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 23 {
        migrate_v23(connection)?;
    }

    // Version 24 keeps the sender's OK to MQTT flag per packet and per node,
    // replaying the stored Meshtastic raw frames.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 24 {
        migrate_v24(connection)?;
    }

    // Version 25 keeps which nodes each source has marked as favorite.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 25 {
        connection.execute_batch(SOURCE_FAVORITES_SCHEMA)?;
        connection.execute_batch("PRAGMA user_version = 25;")?;
    }

    // Version 26 keeps the `reply_id` of text messages, which ties a Nexus
    // reply to the command it answers, filled back from the raw frames.
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 26 {
        migrate_v26(connection)?;
    }

    // Version 27 adds what nodes transmit, heard over "Mesh via UDP".
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 27 {
        connection.execute_batch(crate::udp_db::SCHEMA)?;
        connection.execute_batch("PRAGMA user_version = 27;")?;
    }
    Ok(())
}

fn migrate_v26(connection: &Connection) -> Result<()> {
    ensure_column(connection, "messages", "reply_id", "INTEGER")?;
    let transaction = connection.unchecked_transaction()?;
    {
        let mut frames =
            transaction.prepare("SELECT frame FROM raw_frames WHERE kind = 3 ORDER BY id")?;
        // `packet_id > 0` lets SQLite use the partial unique index.
        let mut update = transaction.prepare(
            "UPDATE messages SET reply_id = ?3
             WHERE from_num = ?1 AND packet_id = ?2 AND packet_id > 0 AND reply_id IS NULL",
        )?;
        let mut rows = frames.query([])?;
        while let Some(row) = rows.next()? {
            let frame: Vec<u8> = row.get(0)?;
            let Ok(packet) = pb::MeshPacket::decode(frame.as_slice()) else {
                continue;
            };
            let Some(pb::mesh_packet::PayloadVariant::Decoded(data)) = &packet.payload_variant
            else {
                continue;
            };
            if data.reply_id == 0 || data.portnum != pb::PortNum::TextMessageApp as i32 {
                continue;
            }
            update.execute(params![
                i64::from(packet.from),
                i64::from(packet.id),
                i64::from(data.reply_id)
            ])?;
        }
    }
    transaction.execute_batch("PRAGMA user_version = 26;")?;
    transaction.commit()?;
    Ok(())
}

/// Favorites per source (schema v25).
///
/// `source_favorites` holds the newest `is_favorite` a source reported for a
/// node: from its node DB, or from an admin message an app sent it through the
/// mux. `source_node_dumps` holds when each source last started sending its
/// node DB; a row older than that was not in the newest dump, so the node was
/// dropped from the source's node DB and no longer counts.
pub(crate) const SOURCE_FAVORITES_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS source_favorites (
    source_num INTEGER NOT NULL,
    node_num INTEGER NOT NULL,
    favorite INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (source_num, node_num)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS source_node_dumps (
    source_num INTEGER PRIMARY KEY,
    dump_at INTEGER NOT NULL
);
";

fn set_source_favorite(
    connection: &Connection,
    source_num: u32,
    node_num: u32,
    favorite: bool,
    now: i64,
) -> Result<()> {
    execute_cached(
        connection,
        "INSERT INTO source_favorites (source_num, node_num, favorite, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (source_num, node_num) DO UPDATE SET
             favorite = excluded.favorite, updated_at = excluded.updated_at",
        params![i64::from(source_num), i64::from(node_num), favorite, now],
    )?;
    Ok(())
}

/// An app changing a favorite through the mux: an admin message to its own node.
fn record_favorite_admin(connection: &Connection, packet: &pb::MeshPacket, now: i64) -> Result<()> {
    let Some(pb::mesh_packet::PayloadVariant::Decoded(data)) = &packet.payload_variant else {
        return Ok(());
    };
    if data.portnum != pb::PortNum::AdminApp as i32 || packet.to != packet.from {
        return Ok(());
    }
    let Ok(admin) = pb::AdminMessage::decode(data.payload.as_slice()) else {
        return Ok(());
    };
    match admin.payload_variant {
        Some(pb::admin_message::PayloadVariant::SetFavoriteNode(node)) => {
            set_source_favorite(connection, packet.from, node, true, now)
        }
        Some(pb::admin_message::PayloadVariant::RemoveFavoriteNode(node)) => {
            set_source_favorite(connection, packet.from, node, false, now)
        }
        _ => Ok(()),
    }
}

/// Columns of `nodes` that the OK to MQTT flag fills (schema v24).
const OK_TO_MQTT_NODE_COLUMNS: [(&str, &str); 3] = [
    ("ok_to_mqtt", "INTEGER"),
    ("ok_to_mqtt_at", "INTEGER"),
    ("ok_to_mqtt_changes", "INTEGER NOT NULL DEFAULT 0"),
];

fn migrate_v24(connection: &Connection) -> Result<()> {
    ensure_column(connection, "packets", "ok_to_mqtt", "INTEGER")?;
    for (column, definition) in OK_TO_MQTT_NODE_COLUMNS {
        ensure_column(connection, "nodes", column, definition)?;
    }
    let transaction = connection.unchecked_transaction()?;
    {
        // Raw frames keep the packet as it was stored (decrypted when we
        // could), so the flag of every packet still within retention can be
        // read back. Older packets stay unknown.
        let mut frames = transaction.prepare(
            "SELECT frame, received_at, gateway FROM raw_frames
             WHERE kind = 3 AND source <> 'client' ORDER BY id",
        )?;
        let mut rows = frames.query([])?;
        while let Some(row) = rows.next()? {
            let frame: Vec<u8> = row.get(0)?;
            let heard_at: i64 = row.get(1)?;
            let gateway: i64 = row.get(2)?;
            let Ok(packet) = pb::MeshPacket::decode(frame.as_slice()) else {
                continue;
            };
            let own = gateway == i64::from(packet.from);
            record_ok_to_mqtt(&transaction, &packet, own, heard_at)?;
        }
    }
    transaction.execute_batch("PRAGMA user_version = 24;")?;
    transaction.commit()?;
    Ok(())
}

/// `packets.ok_to_mqtt`: the sender allows MQTT uplink (Data bitfield bit 0).
const OK_TO_MQTT_YES: i64 = 1;
/// The bitfield is there and the bit is clear: gateways must not upload it.
const OK_TO_MQTT_NO: i64 = 0;
/// No bitfield at all (older firmware, some modules); gateways treat it as
/// not OK too.
const OK_TO_MQTT_UNSET: i64 = -1;

/// The sender's OK to MQTT flag, when the packet is decoded. Encrypted
/// packets keep the flag inside the ciphertext: unknown (`None`).
///
/// `own`: the packet comes from the node that hands it to us. A node gives
/// its app its own packets (telemetry above all) before `perhapsEncode` adds
/// the bitfield, so a missing one says nothing there: unknown too.
fn ok_to_mqtt_flag(packet: &pb::MeshPacket, own: bool) -> Option<i64> {
    let data = muxtastic_core::packet::decoded(packet)?;
    Some(match data.bitfield {
        None if own => return None,
        None => OK_TO_MQTT_UNSET,
        Some(bits) if bits & 1 != 0 => OK_TO_MQTT_YES,
        Some(_) => OK_TO_MQTT_NO,
    })
}

fn ok_to_mqtt_label(flag: Option<i64>) -> Option<&'static str> {
    match flag? {
        OK_TO_MQTT_YES => Some("yes"),
        OK_TO_MQTT_NO => Some("no"),
        _ => Some("unset"),
    }
}

/// Store the OK to MQTT flag of a decoded packet on its packet row, and on
/// its sender when the packet speaks for the sender's own setting.
///
/// A NodeInfo reply (`request_id` set) does not: Meshtastic 2.8 relays answer
/// NodeInfo requests from their cache in the target's name, with the relay's
/// own OK to MQTT setting (TrafficManagementModule). Packets without a
/// bitfield say nothing about the setting either.
fn record_ok_to_mqtt(
    connection: &Connection,
    packet: &pb::MeshPacket,
    own: bool,
    heard_at: i64,
) -> Result<()> {
    let Some(flag) = ok_to_mqtt_flag(packet, own) else {
        return Ok(());
    };
    if packet.id != 0 {
        execute_cached(
            connection,
            // `packet_id > 0` lets SQLite use the partial unique index.
            "UPDATE packets SET ok_to_mqtt = ?3
             WHERE from_num = ?1 AND packet_id = ?2 AND packet_id > 0 AND ok_to_mqtt IS NULL",
            params![packet.from as i64, packet.id as i64, flag],
        )?;
    }
    let nodeinfo_reply = muxtastic_core::packet::decoded(packet).is_some_and(|data| {
        data.portnum == pb::PortNum::NodeinfoApp as i32 && data.request_id != 0
    });
    if flag == OK_TO_MQTT_UNSET || nodeinfo_reply || packet.from == 0 {
        return Ok(());
    }
    execute_cached(
        connection,
        "UPDATE nodes SET
            ok_to_mqtt_changes = ok_to_mqtt_changes
                + (ok_to_mqtt IS NOT NULL AND ok_to_mqtt <> ?2),
            ok_to_mqtt = ?2,
            ok_to_mqtt_at = ?3
         WHERE num = ?1 AND (ok_to_mqtt_at IS NULL OR ok_to_mqtt_at <= ?3)",
        params![packet.from as i64, flag, heard_at],
    )?;
    Ok(())
}

/// Columns of `jraw_nodes` that MeshCore adverts fill (schema v23).
const ADVERT_COLUMNS: [(&str, &str); 12] = [
    ("advert_ts", "INTEGER"),
    ("advert_heard_at", "INTEGER"),
    ("first_advert_at", "INTEGER"),
    ("advert_count", "INTEGER NOT NULL DEFAULT 0"),
    ("min_hops", "INTEGER"),
    ("advert_hash_size", "INTEGER"),
    ("advert_scope", "INTEGER"),
    ("advert_frame_id", "INTEGER"),
    ("advert_data_len", "INTEGER"),
    ("stale_adverts", "INTEGER NOT NULL DEFAULT 0"),
    ("clock_backsteps", "INTEGER NOT NULL DEFAULT 0"),
    ("position_changes", "INTEGER NOT NULL DEFAULT 0"),
];

fn migrate_v23(connection: &Connection) -> Result<()> {
    for (column, definition) in ADVERT_COLUMNS {
        ensure_column(connection, "jraw_nodes", column, definition)?;
    }
    let transaction = connection.unchecked_transaction()?;
    {
        // Invalid adverts are counted in `bad_announces` from now on; the
        // replay counts the stored ones again. Names and positions stay:
        // the retention cleanup may have removed the adverts they came from.
        transaction.execute("UPDATE jraw_nodes SET bad_announces = 0 WHERE kind = 1", [])?;
        let mut adverts = transaction.prepare(
            "SELECT id, frame, received_at FROM raw_frames
             WHERE kind = 1 AND payload_type = 4 ORDER BY id",
        )?;
        let mut rows = adverts.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let frame: Vec<u8> = row.get(1)?;
            let heard_at: i64 = row.get(2)?;
            if let Some(info) = parse_meshcore_frame(&frame) {
                meshcore_advert_node(&transaction, &info, &frame, id, heard_at)?;
            }
        }
    }
    transaction.execute_batch("PRAGMA user_version = 23;")?;
    transaction.commit()?;
    Ok(())
}

/// What one received MeshCore advert (raw frame `frame_id`) says about its
/// node. Only adverts whose signature checks out count; the others are
/// counted in `bad_announces` and change nothing else. A copy of an advert
/// already heard (same packet hash) only lowers `min_hops`, and counts as
/// stale when the node has sent a newer one since. A new advert sets the
/// node's name, type, position, FEAT fields, clock and region.
fn meshcore_advert_node(
    connection: &Connection,
    info: &MeshCoreInfo,
    frame: &[u8],
    frame_id: i64,
    heard_at: i64,
) -> Result<()> {
    if info.payload_type != 0x04 {
        return Ok(());
    }
    let (Some(key), Some(valid), Some(timestamp)) = (
        info.public_key.as_deref(),
        info.advert_signature_valid(frame),
        info.advert_timestamp,
    ) else {
        return Ok(());
    };
    let hash = hex(key);
    if !valid {
        execute_cached(
            connection,
            "UPDATE jraw_nodes SET bad_announces = bad_announces + 1
             WHERE kind = 1 AND node_hash = ?1",
            params![hash],
        )?;
        return Ok(());
    }
    let timestamp = i64::from(timestamp);
    if let Some(hops) = info.hop_count() {
        execute_cached(
            connection,
            "UPDATE jraw_nodes SET min_hops = MIN(COALESCE(min_hops, ?2), ?2)
             WHERE kind = 1 AND node_hash = ?1",
            params![hash, hops as i64],
        )?;
    }
    let packet_hash = info.packet_hash(frame).to_vec();
    let copy: bool = connection
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM raw_frames
                           WHERE kind = 1 AND packet_hash = ?1 AND id < ?2)",
        )?
        .query_row(params![packet_hash, frame_id], |row| row.get(0))?;
    let Some((newest, latitude, longitude)) = connection
        .prepare_cached(
            "SELECT advert_ts, latitude, longitude FROM jraw_nodes
             WHERE kind = 1 AND node_hash = ?1",
        )?
        .query_row(params![hash], |row| {
            Ok((
                row.get::<_, Option<i64>>(0)?,
                row.get::<_, Option<f64>>(1)?,
                row.get::<_, Option<f64>>(2)?,
            ))
        })
        .optional()?
    else {
        return Ok(());
    };
    let older = newest.is_some_and(|newest| timestamp < newest);
    if copy {
        if older {
            execute_cached(
                connection,
                "UPDATE jraw_nodes SET stale_adverts = stale_adverts + 1
                 WHERE kind = 1 AND node_hash = ?1",
                params![hash],
            )?;
        }
        return Ok(());
    }
    let position = advert_degrees(info);
    // Only a node we already follow can move; the first advert after an
    // upgrade sets the baseline.
    let moved = newest.is_some()
        && matches!((position, latitude, longitude), (Some((lat, lon)), Some(old_lat), Some(old_lon))
            if (lat - old_lat).abs() > 1e-7 || (lon - old_lon).abs() > 1e-7);
    // Only a flood carries the sender's hash size; a zero-hop advert's path
    // length byte is plain 0.
    let hash_size = matches!(info.route_type, 0 | 1).then_some(i64::from(info.path_hash_size));
    execute_cached(
        connection,
        "UPDATE jraw_nodes SET
            name = COALESCE(?2, name),
            public_key = ?3,
            node_type = ?4,
            latitude = COALESCE(?5, latitude),
            longitude = COALESCE(?6, longitude),
            advert_feat1 = ?7,
            advert_feat2 = ?8,
            advert_ts = ?9,
            advert_heard_at = ?10,
            first_advert_at = COALESCE(first_advert_at, ?10),
            advert_count = advert_count + 1,
            clock_backsteps = clock_backsteps + ?11,
            position_changes = position_changes + ?12,
            advert_hash_size = COALESCE(?13, advert_hash_size),
            advert_scope = ?14,
            advert_frame_id = ?15,
            advert_data_len = ?16
         WHERE kind = 1 AND node_hash = ?1",
        params![
            hash,
            info.node_name,
            key,
            info.node_type.map(i64::from),
            position.map(|(lat, _)| lat),
            position.map(|(_, lon)| lon),
            info.advert_feat1.map(i64::from),
            info.advert_feat2.map(i64::from),
            timestamp,
            heard_at,
            i64::from(older),
            i64::from(moved),
            hash_size,
            info.transport_codes.map(|[scope, _]| i64::from(scope)),
            frame_id,
            info.advert_data_len.map(|len| len as i64),
        ],
    )?;
    Ok(())
}

fn migrate_v20(connection: &Connection) -> Result<()> {
    ensure_column(connection, "jraw_nodes", "aspect", "TEXT")?;
    ensure_column(
        connection,
        "jraw_nodes",
        "bad_announces",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    let transaction = connection.unchecked_transaction()?;
    {
        let mut announces = transaction.prepare(
            "SELECT id, frame FROM raw_frames WHERE kind = 2 AND route_type = 1 ORDER BY id",
        )?;
        let mut rename =
            transaction.prepare("UPDATE raw_frames SET node_name = ?2 WHERE id = ?1")?;
        let mut rows = announces.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let frame: Vec<u8> = row.get(1)?;
            let Some(info) = parse_reticulum_frame(&frame) else {
                continue;
            };
            let Some(announce) = &info.announce else {
                continue;
            };
            rename.execute(params![id, info.node_name])?;
            reticulum_announce_node(&transaction, &info.destination_hash, announce)?;
        }
    }
    transaction.execute_batch("PRAGMA user_version = 20;")?;
    transaction.commit()?;
    Ok(())
}

/// Keep what a decoded announce says about its destination's node row. Only
/// announces RNS would accept may name it; the others are counted.
fn reticulum_announce_node(
    connection: &Connection,
    destination_hash: &str,
    announce: &ReticulumAnnounce,
) -> Result<()> {
    if announce.valid() {
        execute_cached(
            connection,
            "UPDATE jraw_nodes SET
                name = COALESCE(?2, name),
                aspect = COALESCE(?3, aspect)
             WHERE kind = 2 AND node_hash = ?1",
            params![destination_hash, announce.name, announce.aspect],
        )?;
    } else {
        execute_cached(
            connection,
            "UPDATE jraw_nodes SET bad_announces = bad_announces + 1
             WHERE kind = 2 AND node_hash = ?1",
            params![destination_hash],
        )?;
    }
    Ok(())
}

fn migrate_v19(connection: &Connection) -> Result<()> {
    ensure_column(connection, "jraw_nodes", "sf_tier", "INTEGER")?;
    let transaction = connection.unchecked_transaction()?;
    // SQLite returns the other columns from the row holding MAX(id).
    transaction.execute_batch(
        "INSERT OR REPLACE INTO node_sf (num, sf_tier, heard_at)
         SELECT from_num, rx_sf_tier, received_at FROM (
             SELECT from_num, rx_sf_tier, received_at, MAX(id)
             FROM packet_receptions
             WHERE rx_sf_tier IS NOT NULL AND hop_start = hop_limit
             GROUP BY from_num);",
    )?;
    {
        let mut adverts = transaction.prepare(
            "SELECT public_key, sf_tier FROM raw_frames
             WHERE kind = 1 AND payload_type = 4 AND path_hex = ''
               AND sf_tier IS NOT NULL AND public_key IS NOT NULL
             ORDER BY id",
        )?;
        let mut update = transaction
            .prepare("UPDATE jraw_nodes SET sf_tier = ?2 WHERE kind = 1 AND node_hash = ?1")?;
        let mut rows = adverts.query([])?;
        while let Some(row) = rows.next()? {
            let key: Vec<u8> = row.get(0)?;
            let sf_tier: i64 = row.get(1)?;
            update.execute(params![hex(&key), sf_tier])?;
        }
    }
    transaction.execute_batch("PRAGMA user_version = 19;")?;
    transaction.commit()?;
    Ok(())
}

/// Refresh the query planner's index statistics where they are missing or
/// stale. `analysis_limit` bounds the work to a sample of each index, so this
/// takes milliseconds even on a large file. On open every table is checked
/// (`0x10002`); later runs only redo tables that changed a lot.
fn optimize(connection: &Connection, on_open: bool) {
    let sql = if on_open {
        "PRAGMA analysis_limit = 1000; PRAGMA optimize = 0x10002;"
    } else {
        "PRAGMA analysis_limit = 1000; PRAGMA optimize;"
    };
    if let Err(error) = connection.execute_batch(sql) {
        warn!(%error, "could not refresh SQLite index statistics");
    }
}

fn migrate_v17(connection: &Connection) -> Result<()> {
    ensure_column(connection, "raw_frames", "packet_hash", "BLOB")?;
    ensure_column(connection, "raw_frames", "path_hash_size", "INTEGER")?;
    let transaction = connection.unchecked_transaction()?;
    {
        let mut frames = transaction
            .prepare("SELECT id, frame FROM raw_frames WHERE kind = 1 AND packet_hash IS NULL")?;
        let mut update = transaction
            .prepare("UPDATE raw_frames SET packet_hash = ?2, path_hash_size = ?3 WHERE id = ?1")?;
        let mut rows = frames.query([])?;
        while let Some(row) = rows.next()? {
            let frame: Vec<u8> = row.get(1)?;
            let Some(info) = parse_meshcore_frame(&frame) else {
                continue;
            };
            update.execute(params![
                row.get::<_, i64>(0)?,
                info.packet_hash(&frame).to_vec(),
                meshcore_hash_size(&info),
            ])?;
        }
    }
    transaction.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_raw_kind_packet_hash
             ON raw_frames(kind, packet_hash, id);
         CREATE INDEX IF NOT EXISTS idx_raw_kind_gateway
             ON raw_frames(kind, gateway, id);
         PRAGMA user_version = 17;",
    )?;
    transaction.commit()?;
    Ok(())
}

/// Path hash size a MeshCore packet was sent with, in bytes. A TRACE's path
/// holds SNR readings instead of hashes, so it has none.
fn meshcore_hash_size(info: &MeshCoreInfo) -> Option<i64> {
    info.trace
        .is_none()
        .then_some(i64::from(info.path_hash_size))
}

fn migrate_v16(connection: &Connection) -> Result<()> {
    ensure_column(connection, "jraw_nodes", "latitude", "REAL")?;
    ensure_column(connection, "jraw_nodes", "longitude", "REAL")?;

    // Advertised MeshCore nodes used to be keyed by their short path hash, so
    // nodes sharing it overwrote each other. Re-key them by full public key.
    let transaction = connection.unchecked_transaction()?;
    {
        #[allow(clippy::type_complexity)]
        let keyed: Vec<(Option<String>, Vec<u8>, Option<i64>, i64, i64, i64, i64)> = {
            let mut statement = transaction.prepare(
                "SELECT name, public_key, node_type, first_heard, last_heard, frames, last_gateway
                 FROM jraw_nodes
                 WHERE kind = 1 AND public_key IS NOT NULL AND length(public_key) = 32
                 ORDER BY last_heard",
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        transaction.execute(
            "DELETE FROM jraw_nodes WHERE kind = 1 AND public_key IS NOT NULL",
            [],
        )?;
        let mut merge = transaction.prepare(
            "INSERT INTO jraw_nodes
             (kind, node_hash, name, public_key, node_type, first_heard, last_heard,
              frames, last_gateway)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(kind, node_hash) DO UPDATE SET
                name = COALESCE(excluded.name, jraw_nodes.name),
                node_type = COALESCE(excluded.node_type, jraw_nodes.node_type),
                first_heard = MIN(jraw_nodes.first_heard, excluded.first_heard),
                last_heard = MAX(jraw_nodes.last_heard, excluded.last_heard),
                frames = jraw_nodes.frames + excluded.frames,
                last_gateway = excluded.last_gateway",
        )?;
        for (name, key, node_type, first_heard, last_heard, frames, gateway) in keyed {
            merge.execute(params![
                hex(&key),
                name,
                key,
                node_type,
                first_heard,
                last_heard,
                frames,
                gateway
            ])?;
        }

        // Replay the stored adverts, oldest first: this restores nodes that a
        // collision had overwritten and fills in the advertised positions.
        let mut adverts = transaction.prepare(
            "SELECT frame, gateway, received_at FROM raw_frames
             WHERE kind = 1 AND payload_type = 4 ORDER BY id",
        )?;
        let mut replay = transaction.prepare(
            "INSERT INTO jraw_nodes
             (kind, node_hash, name, public_key, node_type, first_heard, last_heard,
              frames, last_gateway, latitude, longitude)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?5, 1, ?6, ?7, ?8)
             ON CONFLICT(kind, node_hash) DO UPDATE SET
                name = COALESCE(excluded.name, jraw_nodes.name),
                node_type = COALESCE(excluded.node_type, jraw_nodes.node_type),
                latitude = COALESCE(excluded.latitude, jraw_nodes.latitude),
                longitude = COALESCE(excluded.longitude, jraw_nodes.longitude),
                first_heard = MIN(jraw_nodes.first_heard, excluded.first_heard),
                last_heard = MAX(jraw_nodes.last_heard, excluded.last_heard)",
        )?;
        let mut rows = adverts.query([])?;
        while let Some(row) = rows.next()? {
            let frame: Vec<u8> = row.get(0)?;
            let Some(info) = parse_meshcore_frame(&frame) else {
                continue;
            };
            let Some(key) = info.public_key.as_deref() else {
                continue;
            };
            let position = advert_degrees(&info);
            replay.execute(params![
                hex(key),
                info.node_name,
                key,
                info.node_type.map(i64::from),
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(1)?,
                position.map(|(latitude, _)| latitude),
                position.map(|(_, longitude)| longitude),
            ])?;
        }
    }
    transaction.execute_batch("PRAGMA user_version = 16;")?;
    transaction.commit()?;
    Ok(())
}

/// The position a MeshCore advert carries, in degrees. `None` when the advert
/// has no position or the node left it unset (0, 0).
fn advert_degrees(info: &MeshCoreInfo) -> Option<(f64, f64)> {
    let (latitude, longitude) = info.advert_position?;
    if latitude == 0 && longitude == 0 {
        return None;
    }
    Some((f64::from(latitude) / 1e6, f64::from(longitude) / 1e6))
}

fn migrate_v15(connection: &Connection) -> Result<()> {
    let receptions: i64 =
        connection.query_row("SELECT COUNT(*) FROM packet_receptions", [], |row| {
            row.get(0)
        })?;
    if receptions > 100_000 {
        info!(
            receptions,
            "upgrading the web database (removing duplicate receptions); this can take a few minutes"
        );
    }
    connection.execute_batch(
        r#"
BEGIN IMMEDIATE;

-- Byte-identical receptions are broker redeliveries or MQTT loop copies.
DELETE FROM packet_receptions
WHERE packet_id > 0
  AND id NOT IN (
      SELECT MIN(id) FROM packet_receptions
      WHERE packet_id > 0
      GROUP BY from_num, packet_id, receiver, relay_node, hop_limit,
               rx_time, rx_snr, rx_rssi
  );

-- The Meshtastic raw feed stored one copy of the packet per reception.
DELETE FROM raw_frames
WHERE kind = 3
  AND id NOT IN (
      SELECT MIN(id) FROM raw_frames WHERE kind = 3
      GROUP BY source, gateway, frame
  );

UPDATE packets SET
    reception_count = (SELECT COUNT(*) FROM packet_receptions r
                       WHERE r.from_num = packets.from_num
                         AND r.packet_id = packets.packet_id),
    gateway_count = (SELECT COUNT(DISTINCT r.receiver) FROM packet_receptions r
                     WHERE r.from_num = packets.from_num
                       AND r.packet_id = packets.packet_id),
    best_snr = (SELECT MAX(r.rx_snr) FROM packet_receptions r
                WHERE r.from_num = packets.from_num
                  AND r.packet_id = packets.packet_id),
    best_rssi = (SELECT MAX(r.rx_rssi) FROM packet_receptions r
                 WHERE r.from_num = packets.from_num
                   AND r.packet_id = packets.packet_id)
WHERE packet_id > 0;

DELETE FROM reception_summary;
INSERT INTO reception_summary (from_num, receiver, source, receptions, last_heard)
SELECT from_num, receiver, source, COUNT(*), MAX(received_at)
FROM packet_receptions
GROUP BY from_num, receiver, source;

UPDATE nodes SET latitude_i = NULL, longitude_i = NULL
WHERE latitude_i = 0 AND longitude_i = 0;

-- Older versions stored MQTT topic names in the node channel table under a
-- hashed index, which could overwrite a real local channel slot. Local slots
-- are 0-7 and are rewritten by the next config dump.
DELETE FROM channels WHERE idx > 7;

CREATE INDEX IF NOT EXISTS idx_raw_source_gateway
    ON raw_frames(source, gateway, received_at);
PRAGMA user_version = 15;
COMMIT;
"#,
    )?;

    // Hand the freed pages back to the filesystem when a large share of the
    // file is empty, and switch existing files to incremental auto-vacuum so
    // the retention cleanup can keep doing that.
    let pages: i64 = connection.query_row("PRAGMA page_count", [], |row| row.get(0))?;
    let free: i64 = connection.query_row("PRAGMA freelist_count", [], |row| row.get(0))?;
    let auto_vacuum: i64 = connection.query_row("PRAGMA auto_vacuum", [], |row| row.get(0))?;
    if auto_vacuum != 2 || free > pages / 4 {
        if free > 25_000 {
            info!(
                free_pages = free,
                "compacting the web database after the upgrade"
            );
        }
        if let Err(error) = connection.execute_batch("PRAGMA auto_vacuum=INCREMENTAL; VACUUM;") {
            warn!(%error, "could not compact the web database; continuing without it");
        }
    }
    // The upgrade can leave a write-ahead log as large as the old database.
    if let Err(error) = connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);") {
        warn!(%error, "could not truncate the write-ahead log after the upgrade");
    }
    Ok(())
}

/// Run one statement through the connection's prepared-statement cache.
fn execute_cached(
    connection: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> rusqlite::Result<usize> {
    connection.prepare_cached(sql)?.execute(params)
}

fn column_exists(connection: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let columns: Vec<String> = statement
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(columns.iter().any(|name| name == column))
}

fn ensure_column(
    connection: &Connection,
    table: &str,
    column: &str,
    declaration: &str,
) -> Result<()> {
    if !column_exists(connection, table, column)? {
        connection.execute_batch(&format!(
            "ALTER TABLE {table} ADD COLUMN {column} {declaration}"
        ))?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_frame(
    connection: &Connection,
    frame: &pb::FromRadio,
    diagnostics: Option<NexusDiagnostics>,
    source: DbSource,
    receiver: Option<&str>,
    known_channel: Option<&str>,
    extra_channels: &[ExtraChannel],
    now: i64,
) -> Result<()> {
    let Some(variant) = &frame.payload_variant else {
        return Ok(());
    };
    // A source's node DB: its favorites, and when it started sending them.
    if source == DbSource::Physical {
        let source_num = receiver
            .and_then(|receiver| receiver.strip_prefix('!'))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok());
        match (variant, source_num) {
            (from_radio::PayloadVariant::MyInfo(info), _) if info.my_node_num != 0 => {
                execute_cached(
                    connection,
                    "INSERT INTO source_node_dumps (source_num, dump_at) VALUES (?1, ?2)
                     ON CONFLICT (source_num) DO UPDATE SET dump_at = excluded.dump_at",
                    params![i64::from(info.my_node_num), now],
                )?;
            }
            (from_radio::PayloadVariant::NodeInfo(node), Some(source_num))
                if node.num != 0 && node.num != source_num =>
            {
                set_source_favorite(connection, source_num, node.num, node.is_favorite, now)?;
            }
            _ => {}
        }
    }
    if let (DbSource::Client, from_radio::PayloadVariant::Packet(packet)) = (source, variant) {
        record_favorite_admin(connection, packet, now)?;
    }
    match variant {
        from_radio::PayloadVariant::Channel(channel) => {
            upsert_channel(connection, channel, receiver, now)
        }
        from_radio::PayloadVariant::NodeInfo(node) => upsert_node(connection, node, source, now),
        from_radio::PayloadVariant::Packet(packet) => {
            let decrypted =
                decrypt_extra_channel(connection, packet, receiver, known_channel, extra_channels);
            let (packet, channel_name, was_decrypted) = match &decrypted {
                Some((packet, name)) => (packet, Some(name.as_str()), true),
                None => (packet, known_channel, false),
            };
            let fresh = apply_packet(
                connection,
                packet,
                diagnostics,
                source,
                receiver,
                channel_name,
                was_decrypted,
                now,
            )?;
            // An identical reception already stored means this is a replayed
            // copy; storing its raw frame again would only bloat the feed.
            if !fresh {
                return Ok(());
            }
            insert_meshtastic_raw(
                connection,
                packet,
                diagnostics,
                source,
                receiver,
                was_decrypted,
                now,
            )
        }
        // What a node tells its app about itself (queue, identity,
        // firmware) only comes straight from the node.
        other if matches!(source, DbSource::Physical) => {
            crate::telemetry_db::record_status(connection, other, receiver, now)
        }
        _ => Ok(()),
    }
}

fn decrypt_extra_channel(
    connection: &Connection,
    packet: &pb::MeshPacket,
    receiver: Option<&str>,
    known_channel: Option<&str>,
    extra_channels: &[ExtraChannel],
) -> Option<(pb::MeshPacket, String)> {
    if extra_channels.is_empty() {
        return None;
    }
    let looked_up;
    let hint = match known_channel {
        Some(name) => Some(name),
        None => {
            looked_up = channel_name_for(connection, receiver, packet.channel as i64)
                .ok()
                .filter(|name| !name.is_empty());
            looked_up.as_deref()
        }
    };
    let (data, channel_name) = channel_crypto::decrypt_packet(packet, extra_channels, hint)?;
    let mut decoded = packet.clone();
    decoded.payload_variant = Some(pb::mesh_packet::PayloadVariant::Decoded(data));
    Some((decoded, channel_name))
}

/// Record one packet. Returns false when this exact reception was already
/// stored (a replayed copy), true otherwise.
#[allow(clippy::too_many_arguments)]
fn apply_packet(
    connection: &Connection,
    packet: &pb::MeshPacket,
    diagnostics: Option<NexusDiagnostics>,
    source: DbSource,
    receiver: Option<&str>,
    channel_name_override: Option<&str>,
    decrypted: bool,
    now: i64,
) -> Result<bool> {
    // JRAW chunks are transport frames, not Meshtastic packets; they are
    // recorded by apply_raw once the assembler completes a frame.
    if let Some(pb::mesh_packet::PayloadVariant::Encrypted(bytes)) = &packet.payload_variant {
        if parse_chunk(bytes).is_some() {
            return Ok(true);
        }
    }

    let decoded = muxtastic_core::packet::decoded(packet);
    let channel_name = match channel_name_override {
        Some(name) => name.to_owned(),
        None => channel_name_for(connection, receiver, database_channel(packet))?,
    };
    insert_packet(
        connection,
        packet,
        diagnostics,
        source,
        &channel_name,
        decrypted,
        now,
    )?;
    // What an app hands its node has no bitfield yet: the node adds it.
    if source != DbSource::Client {
        let own = receiver_num(receiver, packet) == packet.from;
        record_ok_to_mqtt(connection, packet, own, now)?;
    }
    if let Some(receiver) = receiver {
        let fresh = insert_reception(
            connection,
            packet,
            diagnostics,
            source,
            receiver,
            &channel_name,
            decrypted,
            now,
        )?;
        if !fresh {
            return Ok(false);
        }
    }

    let Some(data) = decoded else {
        return Ok(true);
    };
    if data.portnum == pb::PortNum::TextMessageApp as i32 {
        insert_message(
            connection,
            packet,
            data,
            diagnostics,
            source,
            &channel_name,
            decrypted,
            now,
        )?;
    } else if data.portnum == pb::PortNum::NodeinfoApp as i32 {
        apply_nodeinfo_packet(connection, packet, source, now)?;
    } else if data.portnum == pb::PortNum::PositionApp as i32 {
        apply_position_packet(connection, packet, source, now)?;
    } else if data.portnum == pb::PortNum::TracerouteApp as i32 {
        insert_traceroute(connection, packet, data, source, receiver, decrypted, now)?;
    } else if data.portnum == pb::PortNum::TelemetryApp as i32 {
        crate::telemetry_db::record_packet(
            connection,
            packet,
            data,
            source.as_str(),
            receiver,
            now,
        )?;
    }
    Ok(true)
}

const OPAQUE_CHANNEL_BASE: i64 = 256;
const PKI_CHANNEL: i64 = 512;

fn database_channel(packet: &pb::MeshPacket) -> i64 {
    let decoded = matches!(
        packet.payload_variant,
        Some(pb::mesh_packet::PayloadVariant::Decoded(_))
    );
    let raw = packet.channel as i64;
    if decoded {
        raw
    } else if raw == 0 && packet.to != 0xFFFF_FFFF {
        PKI_CHANNEL
    } else {
        OPAQUE_CHANNEL_BASE + (raw & 0xFF)
    }
}

fn channel_name_for(
    connection: &Connection,
    receiver: Option<&str>,
    channel: i64,
) -> Result<String> {
    if let Some(receiver) = receiver.filter(|receiver| !receiver.is_empty()) {
        let name = connection
            .query_row(
                "SELECT NULLIF(name, '') FROM node_channels
                 WHERE receiver = ?1 AND idx = ?2",
                params![receiver, channel],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten();
        if let Some(name) = name {
            return Ok(name);
        }
    }
    Ok(connection
        .query_row(
            "SELECT COALESCE(name, '') FROM channels WHERE idx = ?1",
            params![channel],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or_default())
}

fn packet_bytes(packet: &pb::MeshPacket) -> i64 {
    match &packet.payload_variant {
        Some(pb::mesh_packet::PayloadVariant::Encrypted(bytes)) => bytes.len() as i64,
        Some(pb::mesh_packet::PayloadVariant::Decoded(data)) => data.payload.len() as i64,
        _ => 0,
    }
}

fn insert_packet(
    connection: &Connection,
    packet: &pb::MeshPacket,
    diagnostics: Option<NexusDiagnostics>,
    source: DbSource,
    channel_name: &str,
    decrypted: bool,
    now: i64,
) -> Result<()> {
    let decoded = muxtastic_core::packet::decoded(packet);
    let portnum = decoded.map(|data| data.portnum);
    let bytes = packet_bytes(packet);
    let (frequency_error, coding_rate, sf_tier) = diagnostics_values(diagnostics);
    execute_cached(
        connection,
        "INSERT OR IGNORE INTO packets
         (packet_id, from_num, to_num, relay_node, channel, channel_name, decrypted,
          portnum, bytes, transport, via_mqtt, source, rx_time, rx_snr, rx_rssi,
          rx_frequency_error, rx_coding_rate, rx_sf_tier, hop_limit, hop_start, received_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                 ?17, ?18, ?19, ?20, ?21)",
        params![
            packet.id as i64,
            packet.from as i64,
            packet.to as i64,
            packet.relay_node as i64,
            database_channel(packet),
            channel_name,
            decrypted as i64,
            portnum.map(|value| value as i64),
            bytes,
            packet.transport_mechanism as i64,
            packet.via_mqtt as i64,
            source.as_str(),
            packet.rx_time as i64,
            packet.rx_snr as f64,
            packet.rx_rssi as i64,
            frequency_error,
            coding_rate,
            sf_tier,
            packet.hop_limit as i64,
            packet.hop_start as i64,
            now,
        ],
    )?;
    Ok(())
}

/// The NodeNum of the node that handed us `packet` (`!hex` receiver id), or
/// the sender when there is none.
fn receiver_num(receiver: Option<&str>, packet: &pb::MeshPacket) -> u32 {
    receiver
        .and_then(|receiver| receiver.strip_prefix('!'))
        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        .unwrap_or(packet.from)
}

fn insert_meshtastic_raw(
    connection: &Connection,
    packet: &pb::MeshPacket,
    diagnostics: Option<NexusDiagnostics>,
    source: DbSource,
    receiver: Option<&str>,
    decrypted: bool,
    now: i64,
) -> Result<()> {
    if source == DbSource::Client {
        return Ok(());
    }
    if let Some(pb::mesh_packet::PayloadVariant::Encrypted(bytes)) = &packet.payload_variant {
        if parse_chunk(bytes).is_some() {
            return Ok(());
        }
    }

    let gateway = if source == DbSource::Udp && receiver.is_none() && packet.relay_node == 0 {
        // Relayed by a node we could not identify.
        0
    } else {
        receiver_num(receiver, packet)
    };
    let frame = packet.encode_to_vec();
    let frame_len = frame.len() as i64;
    let payload_name =
        muxtastic_core::packet::portnum(packet).map(|value| portnum_label(value as i64));
    let (frequency_error, coding_rate, sf_tier) = diagnostics_values(diagnostics);

    execute_cached(
        connection,
        "INSERT INTO raw_frames
         (kind, source, decrypted, gateway, sequence, channel, rx_time, rx_rssi, rx_snr,
          frequency_error, coding_rate, sf_tier, frame, frame_len, route_type, payload_type,
          route_name, payload_name, path_hex, sender_hash, destination_hash,
          channel_hash, node_name, public_key, received_at)
         VALUES (3, ?1, ?2, ?3, 0, ?4, ?5, ?6, ?7, ?8, ?9, ?14, ?10, ?11,
                 NULL, NULL, NULL, ?12, NULL, NULL, NULL, NULL, NULL, NULL, ?13)",
        params![
            source.as_str(),
            decrypted as i64,
            gateway as i64,
            database_channel(packet),
            packet.rx_time as i64,
            packet.rx_rssi as i64,
            packet.rx_snr as f64,
            frequency_error,
            coding_rate,
            frame,
            frame_len,
            payload_name,
            now,
            sf_tier,
        ],
    )?;
    Ok(())
}

/// Record one reception. Returns false when an identical row already exists.
///
/// The same receiver may legitimately hear a packet more than once (direct,
/// then through a relay), so repeats are kept. A byte-identical repeat — same
/// receiver, relay, hop limit, receive time and signal values — is a broker
/// redelivery or an MQTT loop and is dropped.
#[allow(clippy::too_many_arguments)]
fn insert_reception(
    connection: &Connection,
    packet: &pb::MeshPacket,
    diagnostics: Option<NexusDiagnostics>,
    source: DbSource,
    receiver: &str,
    channel_name: &str,
    decrypted: bool,
    now: i64,
) -> Result<bool> {
    if packet.id == 0 {
        return Ok(true);
    }
    let (frequency_error, coding_rate, sf_tier) = diagnostics_values(diagnostics);
    let (heard_before, identical): (i64, i64) = connection
        .prepare_cached(
            "SELECT COUNT(*),
                    COALESCE(SUM(relay_node = ?4 AND hop_limit = ?5 AND rx_time = ?6
                                 AND rx_snr = ?7 AND rx_rssi = ?8), 0)
             FROM packet_receptions
             WHERE from_num = ?1 AND packet_id = ?2 AND receiver = ?3",
        )?
        .query_row(
            params![
                packet.from as i64,
                packet.id as i64,
                receiver,
                packet.relay_node as i64,
                packet.hop_limit as i64,
                packet.rx_time as i64,
                packet.rx_snr as f64,
                packet.rx_rssi as i64,
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
    if identical > 0 {
        return Ok(false);
    }

    execute_cached(
        connection,
        "INSERT INTO packet_receptions
         (packet_id, from_num, to_num, relay_node, channel, channel_name, decrypted,
          receiver, source, via_mqtt, rx_time, rx_snr, rx_rssi, rx_frequency_error,
          rx_coding_rate, rx_sf_tier, hop_limit, hop_start, received_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                 ?17, ?18, ?19)",
        params![
            packet.id as i64,
            packet.from as i64,
            packet.to as i64,
            packet.relay_node as i64,
            database_channel(packet),
            channel_name,
            decrypted as i64,
            receiver,
            source.as_str(),
            packet.via_mqtt as i64,
            packet.rx_time as i64,
            packet.rx_snr as f64,
            packet.rx_rssi as i64,
            frequency_error,
            coding_rate,
            sf_tier,
            packet.hop_limit as i64,
            packet.hop_start as i64,
            now,
        ],
    )?;

    // Keep the per-packet aggregates current without rescanning every
    // reception of the packet.
    execute_cached(
        connection,
        "UPDATE packets SET
            reception_count = reception_count + 1,
            gateway_count = gateway_count + ?3,
            best_snr = CASE WHEN best_snr IS NULL OR ?4 > best_snr THEN ?4 ELSE best_snr END,
            best_rssi = CASE WHEN best_rssi IS NULL OR ?5 > best_rssi THEN ?5 ELSE best_rssi END
         WHERE from_num = ?1 AND packet_id = ?2 AND packet_id > 0",
        params![
            packet.from as i64,
            packet.id as i64,
            (heard_before == 0) as i64,
            packet.rx_snr as f64,
            packet.rx_rssi as i64,
        ],
    )?;
    execute_cached(
        connection,
        "INSERT INTO reception_summary (from_num, receiver, source, receptions, last_heard)
         VALUES (?1, ?2, ?3, 1, ?4)
         ON CONFLICT(from_num, receiver, source) DO UPDATE SET
            receptions = receptions + 1,
            last_heard = MAX(last_heard, excluded.last_heard)",
        params![packet.from as i64, receiver, source.as_str(), now],
    )?;
    // Heard directly: the SF is the sender's own, not a relay's.
    if let Some(sf_tier) = sf_tier.filter(|_| packet.hop_start == packet.hop_limit) {
        execute_cached(
            connection,
            "INSERT INTO node_sf (num, sf_tier, heard_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(num) DO UPDATE SET sf_tier = excluded.sf_tier,
                heard_at = excluded.heard_at
             WHERE excluded.heard_at >= node_sf.heard_at",
            params![packet.from as i64, sf_tier, now],
        )?;
    }

    // If the row was created by a local client echo first, replace the
    // placeholder RF/source values with the real reception.
    for sql in [
        "UPDATE packets SET
            source = ?1, rx_time = ?2, rx_snr = ?3, rx_rssi = ?4,
            rx_frequency_error = ?5, rx_coding_rate = ?6, rx_sf_tier = ?14,
            hop_limit = ?7, hop_start = ?8, via_mqtt = ?9,
            channel_name = ?12, decrypted = ?13
         WHERE from_num = ?10 AND packet_id = ?11 AND packet_id > 0 AND source = 'client'",
        "UPDATE messages SET
            source = ?1, rx_time = ?2, rx_snr = ?3, rx_rssi = ?4,
            rx_frequency_error = ?5, rx_coding_rate = ?6, rx_sf_tier = ?14,
            hop_limit = ?7, hop_start = ?8, via_mqtt = ?9,
            channel_name = ?12, decrypted = ?13
         WHERE from_num = ?10 AND packet_id = ?11 AND packet_id > 0 AND source = 'client'",
    ] {
        execute_cached(
            connection,
            sql,
            params![
                source.as_str(),
                packet.rx_time as i64,
                packet.rx_snr as f64,
                packet.rx_rssi as i64,
                frequency_error,
                coding_rate,
                packet.hop_limit as i64,
                packet.hop_start as i64,
                packet.via_mqtt as i64,
                packet.from as i64,
                packet.id as i64,
                channel_name,
                decrypted as i64,
                sf_tier,
            ],
        )?;
    }
    Ok(true)
}

/// Recompute `reception_summary` from the reception rows.
fn rebuild_reception_summary(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(
        "DELETE FROM reception_summary;
         INSERT INTO reception_summary (from_num, receiver, source, receptions, last_heard)
         SELECT from_num, receiver, source, COUNT(*), MAX(received_at)
         FROM packet_receptions
         GROUP BY from_num, receiver, source;",
    )
}

fn insert_traceroute(
    connection: &Connection,
    packet: &pb::MeshPacket,
    data: &pb::Data,
    source: DbSource,
    receiver: Option<&str>,
    decrypted: bool,
    now: i64,
) -> Result<()> {
    let Ok(discovery) = pb::RouteDiscovery::decode(data.payload.as_slice()) else {
        return Ok(());
    };
    execute_cached(
        connection,
        "INSERT OR IGNORE INTO traceroutes
         (packet_id, from_num, to_num, channel, request_id, rx_time,
          route, snr_towards, route_back, snr_back, source, receiver, decrypted,
          received_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            packet.id as i64,
            packet.from as i64,
            packet.to as i64,
            database_channel(packet),
            data.request_id as i64,
            packet.rx_time as i64,
            serde_json::to_string(&discovery.route)?,
            serde_json::to_string(&discovery.snr_towards)?,
            serde_json::to_string(&discovery.route_back)?,
            serde_json::to_string(&discovery.snr_back)?,
            source.as_str(),
            receiver,
            decrypted as i64,
            now,
        ],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_message(
    connection: &Connection,
    packet: &pb::MeshPacket,
    data: &pb::Data,
    diagnostics: Option<NexusDiagnostics>,
    source: DbSource,
    channel_name: &str,
    decrypted: bool,
    now: i64,
) -> Result<()> {
    let text = String::from_utf8_lossy(&data.payload);
    let (frequency_error, coding_rate, sf_tier) = diagnostics_values(diagnostics);
    execute_cached(
        connection,
        "INSERT OR IGNORE INTO messages
         (packet_id, from_num, to_num, channel, channel_name, decrypted, text, rx_time,
          rx_snr, rx_rssi, rx_frequency_error, rx_coding_rate, rx_sf_tier, hop_limit,
          hop_start, via_mqtt, source, received_at, reply_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                 ?17, ?18, ?19)",
        params![
            packet.id as i64,
            packet.from as i64,
            packet.to as i64,
            database_channel(packet),
            channel_name,
            decrypted as i64,
            text.as_ref(),
            packet.rx_time as i64,
            packet.rx_snr as f64,
            packet.rx_rssi as i64,
            frequency_error,
            coding_rate,
            sf_tier,
            packet.hop_limit as i64,
            packet.hop_start as i64,
            packet.via_mqtt as i64,
            source.as_str(),
            now,
            (data.reply_id != 0).then_some(i64::from(data.reply_id)),
        ],
    )?;
    Ok(())
}

fn diagnostics_values(
    diagnostics: Option<NexusDiagnostics>,
) -> (Option<f64>, Option<i64>, Option<i64>) {
    diagnostics
        .map(|diagnostics| {
            (
                diagnostics.frequency_error.map(f64::from),
                diagnostics.coding_rate.map(i64::from),
                diagnostics.sf_tier.map(i64::from),
            )
        })
        .unwrap_or((None, None, None))
}

fn apply_nodeinfo_packet(
    connection: &Connection,
    packet: &pb::MeshPacket,
    source: DbSource,
    now: i64,
) -> Result<()> {
    let Some(user) = muxtastic_core::packet::nodeinfo(packet) else {
        return Ok(());
    };
    let node = pb::NodeInfo {
        num: packet.from,
        user: Some(user),
        snr: packet.rx_snr,
        last_heard: packet.rx_time,
        hops_away: Some(muxtastic_core::packet::hops_away(packet)),
        via_mqtt: packet.via_mqtt,
        ..Default::default()
    };
    upsert_node(connection, &node, source, now)
}

fn apply_position_packet(
    connection: &Connection,
    packet: &pb::MeshPacket,
    source: DbSource,
    now: i64,
) -> Result<()> {
    let Some(position) = muxtastic_core::packet::position(packet) else {
        return Ok(());
    };
    // `packet::position` already rejects 0°, 0°. A packet carrying only one
    // coordinate is not a position either: keep what is stored and only note
    // the contact, instead of storing 0 for the missing half.
    let (latitude, longitude) = match (position.latitude_i, position.longitude_i) {
        (Some(latitude), Some(longitude)) if latitude != 0 || longitude != 0 => {
            (latitude, longitude)
        }
        _ => {
            execute_cached(
                connection,
                "INSERT INTO nodes (num, last_heard, via_mqtt, source, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(num) DO UPDATE SET
                    last_heard = MAX(nodes.last_heard, excluded.last_heard),
                    via_mqtt = excluded.via_mqtt,
                    source = excluded.source,
                    updated_at = excluded.updated_at",
                params![
                    packet.from as i64,
                    packet.rx_time as i64,
                    packet.via_mqtt as i64,
                    source.as_str(),
                    now,
                ],
            )?;
            return Ok(());
        }
    };
    execute_cached(
        connection,
        "INSERT INTO nodes
         (num, last_heard, via_mqtt, source, latitude_i, longitude_i, altitude, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(num) DO UPDATE SET
            last_heard = MAX(nodes.last_heard, excluded.last_heard),
            via_mqtt = excluded.via_mqtt,
            source = excluded.source,
            latitude_i = excluded.latitude_i,
            longitude_i = excluded.longitude_i,
            altitude = COALESCE(excluded.altitude, nodes.altitude),
            updated_at = excluded.updated_at",
        params![
            packet.from as i64,
            packet.rx_time as i64,
            packet.via_mqtt as i64,
            source.as_str(),
            latitude as i64,
            longitude as i64,
            position.altitude.map(|value| value as i64),
            now,
        ],
    )?;
    Ok(())
}

fn upsert_node(
    connection: &Connection,
    node: &pb::NodeInfo,
    source: DbSource,
    now: i64,
) -> Result<()> {
    let user = node.user.as_ref();
    let node_id = user.map(|user| user.id.clone()).filter(|id| !id.is_empty());
    let long_name = user
        .map(|user| user.long_name.clone())
        .filter(|name| !name.is_empty());
    let short_name = user
        .map(|user| user.short_name.clone())
        .filter(|name| !name.is_empty());
    let hw_model = user.map(|user| user.hw_model as i64);
    let role = user.map(|user| user.role as i64);
    let public_key = user
        .map(|user| user.public_key.clone())
        .filter(|key| !key.is_empty());

    let metrics = node.device_metrics.as_ref();
    let position = node.position.as_ref();
    let coordinates = position
        .and_then(|position| Some((position.latitude_i?, position.longitude_i?)))
        .filter(|(latitude, longitude)| *latitude != 0 || *longitude != 0);

    execute_cached(
        connection,
        "INSERT INTO nodes
         (num, node_id, long_name, short_name, hw_model, role, last_heard, snr,
          hops_away, via_mqtt, source, battery_level, voltage, channel_utilization,
          air_util_tx, latitude_i, longitude_i, altitude, public_key, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                 ?15, ?16, ?17, ?18, ?19, ?20)
         ON CONFLICT(num) DO UPDATE SET
            node_id = COALESCE(excluded.node_id, nodes.node_id),
            long_name = COALESCE(excluded.long_name, nodes.long_name),
            short_name = COALESCE(excluded.short_name, nodes.short_name),
            hw_model = COALESCE(excluded.hw_model, nodes.hw_model),
            role = COALESCE(excluded.role, nodes.role),
            last_heard = MAX(nodes.last_heard, excluded.last_heard),
            snr = COALESCE(excluded.snr, nodes.snr),
            hops_away = COALESCE(excluded.hops_away, nodes.hops_away),
            via_mqtt = excluded.via_mqtt,
            source = excluded.source,
            battery_level = COALESCE(excluded.battery_level, nodes.battery_level),
            voltage = COALESCE(excluded.voltage, nodes.voltage),
            channel_utilization = COALESCE(excluded.channel_utilization, nodes.channel_utilization),
            air_util_tx = COALESCE(excluded.air_util_tx, nodes.air_util_tx),
            latitude_i = COALESCE(excluded.latitude_i, nodes.latitude_i),
            longitude_i = COALESCE(excluded.longitude_i, nodes.longitude_i),
            altitude = COALESCE(excluded.altitude, nodes.altitude),
            public_key = COALESCE(excluded.public_key, nodes.public_key),
            updated_at = excluded.updated_at",
        params![
            node.num as i64,
            node_id,
            long_name,
            short_name,
            hw_model,
            role,
            node.last_heard as i64,
            (node.snr != 0.0).then_some(node.snr as f64),
            node.hops_away.map(|value| value as i64),
            node.via_mqtt as i64,
            source.as_str(),
            metrics
                .and_then(|metrics| metrics.battery_level)
                .map(|value| value as i64),
            metrics
                .and_then(|metrics| metrics.voltage)
                .map(|value| value as f64),
            metrics
                .and_then(|metrics| metrics.channel_utilization)
                .map(|value| value as f64),
            metrics
                .and_then(|metrics| metrics.air_util_tx)
                .map(|value| value as f64),
            coordinates.map(|(latitude, _)| latitude as i64),
            coordinates.map(|(_, longitude)| longitude as i64),
            position
                .and_then(|position| position.altitude)
                .map(|value| value as i64),
            public_key,
            now,
        ],
    )?;
    Ok(())
}

fn upsert_channel(
    connection: &Connection,
    channel: &pb::Channel,
    receiver: Option<&str>,
    now: i64,
) -> Result<()> {
    let settings = channel.settings.as_ref();
    let name = settings.map(|settings| settings.name.clone());
    let uplink = settings
        .map(|settings| settings.uplink_enabled as i64)
        .unwrap_or(0);
    let downlink = settings
        .map(|settings| settings.downlink_enabled as i64)
        .unwrap_or(0);
    execute_cached(
        connection,
        "INSERT INTO channels (idx, name, role, uplink, downlink, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(idx) DO UPDATE SET
            name = excluded.name,
            role = excluded.role,
            uplink = excluded.uplink,
            downlink = excluded.downlink,
            updated_at = excluded.updated_at",
        params![
            channel.index as i64,
            name.clone(),
            channel.role as i64,
            uplink,
            downlink,
            now,
        ],
    )?;
    if let Some(receiver) = receiver.filter(|receiver| !receiver.is_empty()) {
        execute_cached(
            connection,
            "INSERT INTO node_channels (receiver, idx, name, role, uplink, downlink, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(receiver, idx) DO UPDATE SET
                name = excluded.name,
                role = excluded.role,
                uplink = excluded.uplink,
                downlink = excluded.downlink,
                updated_at = excluded.updated_at",
            params![
                receiver,
                channel.index as i64,
                name,
                channel.role as i64,
                uplink,
                downlink,
                now,
            ],
        )?;
    }
    Ok(())
}

fn apply_raw(connection: &Connection, raw: &RawTunnelFrame, now: i64) -> Result<()> {
    let meshcore = if raw.kind == RawTunnelKind::MeshCore {
        parse_meshcore_frame(&raw.frame)
    } else {
        None
    };
    let reticulum = if raw.kind == RawTunnelKind::RNode {
        parse_reticulum_frame(&raw.frame)
    } else {
        None
    };

    let (packet_hash, path_hash_size) = match &meshcore {
        Some(info) => (
            Some(info.packet_hash(&raw.frame).to_vec()),
            meshcore_hash_size(info),
        ),
        None => (None, None),
    };
    let (
        route_type,
        payload_type,
        route_name,
        payload_name,
        path_hex,
        sender_hash,
        destination_hash,
        channel_hash,
        node_name,
        public_key,
    ) = if let Some(info) = &meshcore {
        (
            Some(info.route_type as i64),
            Some(info.payload_type as i64),
            Some(meshcore_route_name(info.route_type).to_owned()),
            Some(meshcore_payload_name(info.payload_type).to_owned()),
            Some(info.path_hex.clone()),
            info.sender_hash.clone(),
            info.destination_hash.clone(),
            info.channel_hash.map(i64::from),
            info.node_name.clone(),
            info.public_key.clone(),
        )
    } else if let Some(info) = &reticulum {
        (
            Some(i64::from(info.packet_type)),
            Some(i64::from(info.context)),
            Some(reticulum_packet_type_name(info.packet_type).to_owned()),
            Some(reticulum_context_name(info.context).to_owned()),
            None,
            None,
            Some(info.destination_hash.clone()),
            None,
            info.node_name.clone(),
            info.public_key.clone(),
        )
    } else {
        (None, None, None, None, None, None, None, None, None, None)
    };

    execute_cached(
        connection,
        "INSERT INTO raw_frames
         (kind, source, gateway, sequence, channel, rx_time, rx_rssi, rx_snr,
          frequency_error, coding_rate, frame, frame_len, route_type, payload_type,
          route_name, payload_name, path_hex, sender_hash, destination_hash,
          channel_hash, node_name, public_key, received_at, packet_hash, path_hash_size,
          sf_tier)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                 ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)",
        params![
            raw.kind.wire_value() as i64,
            raw.source.as_str(),
            raw.gateway as i64,
            raw.sequence as i64,
            raw.channel as i64,
            raw.rx_time as i64,
            raw.rssi.map(|value| value as i64),
            raw.snr.map(f64::from),
            raw.frequency_error.map(f64::from),
            raw.coding_rate.map(i64::from),
            raw.frame,
            raw.frame.len() as i64,
            route_type,
            payload_type,
            route_name,
            payload_name,
            path_hex,
            sender_hash,
            destination_hash,
            channel_hash,
            node_name,
            public_key,
            now,
            packet_hash,
            path_hash_size,
            raw.sf_tier.map(i64::from),
        ],
    )?;
    let frame_id = connection.last_insert_rowid();

    if let Some(info) = &meshcore {
        let advert = info.payload_type == 0x04;
        // An advert identifies its node by full public key. Other frames only
        // carry a one-byte hash, which many nodes share.
        let node_key = match (&info.public_key, advert) {
            (Some(key), true) => Some(hex(key)),
            _ => info.sender_hash.clone(),
        };
        if let Some(hash) = &node_key {
            // What an advert says goes through `meshcore_advert_node`,
            // which checks its signature first.
            upsert_jraw_node(
                connection,
                RawTunnelKind::MeshCore,
                hash,
                None,
                None,
                None,
                None,
                raw.gateway,
                now,
            )?;
        }
        let valid = info.advert_signature_valid(&raw.frame) == Some(true);
        // An advert with an empty path was heard straight from its node, so
        // its SF is the node's own.
        if let (true, Some(key), Some(sf_tier)) = (
            advert && valid && info.path_hex.is_empty(),
            &info.public_key,
            raw.sf_tier,
        ) {
            execute_cached(
                connection,
                "UPDATE jraw_nodes SET sf_tier = ?2 WHERE kind = 1 AND node_hash = ?1",
                params![hex(key), i64::from(sf_tier)],
            )?;
        }
        meshcore_advert_node(connection, info, &raw.frame, frame_id, now)?;
    } else if let Some(info) = &reticulum {
        if info.packet_type == 1 {
            // A key and name RNS would reject must not stick to the node.
            let trusted = info.announce.as_ref().is_some_and(ReticulumAnnounce::valid);
            upsert_jraw_node(
                connection,
                RawTunnelKind::RNode,
                &info.destination_hash,
                info.node_name.as_deref().filter(|_| trusted),
                info.public_key.as_deref().filter(|_| trusted),
                None,
                None,
                raw.gateway,
                now,
            )?;
            if let Some(announce) = &info.announce {
                reticulum_announce_node(connection, &info.destination_hash, announce)?;
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn upsert_jraw_node(
    connection: &Connection,
    kind: RawTunnelKind,
    node_hash: &str,
    name: Option<&str>,
    public_key: Option<&[u8]>,
    node_type: Option<i64>,
    position: Option<(f64, f64)>,
    gateway: u32,
    now: i64,
) -> Result<()> {
    execute_cached(
        connection,
        "INSERT INTO jraw_nodes
         (kind, node_hash, name, public_key, node_type, first_heard, last_heard,
          frames, last_gateway, latitude, longitude)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 1, ?7, ?8, ?9)
         ON CONFLICT(kind, node_hash) DO UPDATE SET
            name = COALESCE(excluded.name, jraw_nodes.name),
            public_key = COALESCE(excluded.public_key, jraw_nodes.public_key),
            node_type = COALESCE(excluded.node_type, jraw_nodes.node_type),
            latitude = COALESCE(excluded.latitude, jraw_nodes.latitude),
            longitude = COALESCE(excluded.longitude, jraw_nodes.longitude),
            last_heard = excluded.last_heard,
            frames = jraw_nodes.frames + 1,
            last_gateway = excluded.last_gateway",
        params![
            kind.wire_value() as i64,
            node_hash,
            name,
            public_key,
            node_type,
            now,
            gateway as i64,
            position.map(|(latitude, _)| latitude),
            position.map(|(_, longitude)| longitude),
        ],
    )?;
    Ok(())
}

fn percent(part: i64, total: i64) -> f64 {
    if total > 0 {
        part as f64 / total as f64 * 100.0
    } else {
        0.0
    }
}

fn stats(connection: &Connection) -> Result<Stats> {
    let now = now_unix();
    let since = now - 86_400;
    let rate_since = now - HOURLY_WINDOW_SECS;
    // One pass over `packets` instead of one query per figure.
    #[allow(clippy::type_complexity)]
    let (
        packets,
        packets_24h,
        via_mqtt,
        mqtt_source,
        receptions,
        multi_heard,
        bytes,
        decoded_packets,
        pki_packets,
        decrypted,
    ): (i64, i64, i64, i64, i64, i64, i64, i64, i64, i64) = connection.query_row(
        "SELECT COUNT(*),
                COALESCE(SUM(received_at >= ?1), 0),
                COALESCE(SUM(via_mqtt = 1), 0),
                COALESCE(SUM(source = 'mqtt'), 0),
                COALESCE(SUM(reception_count), 0),
                COALESCE(SUM(gateway_count > 1), 0),
                COALESCE(SUM(bytes), 0),
                COUNT(portnum),
                COALESCE(SUM(channel = 512), 0),
                COALESCE(SUM(decrypted = 1), 0)
         FROM packets WHERE transport <> 0",
        params![since],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
                row.get(8)?,
                row.get(9)?,
            ))
        },
    )?;
    let (messages, messages_24h): (i64, i64) = connection.query_row(
        "SELECT COUNT(*), COALESCE(SUM(m.received_at >= ?1), 0) FROM messages m
         JOIN packets p ON p.from_num = m.from_num AND p.packet_id = m.packet_id
                       AND p.packet_id > 0
         WHERE p.transport <> 0",
        params![since],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let mut raw_by_kind: HashMap<i64, i64> = HashMap::new();
    {
        let mut statement =
            connection.prepare_cached("SELECT kind, COUNT(*) FROM raw_frames GROUP BY kind")?;
        let rows =
            statement.query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?;
        for row in rows {
            let (kind, frames) = row?;
            raw_by_kind.insert(kind, frames);
        }
    }
    let raw_kind = |kind: i64| raw_by_kind.get(&kind).copied().unwrap_or(0);
    let totals = Totals {
        packets,
        packets_24h,
        messages,
        messages_24h,
        nodes: count(connection, "SELECT COUNT(*) FROM nodes", params![])?,
        raw_frames: raw_by_kind.values().sum(),
        jencore_frames: raw_kind(1),
        jenrnode_frames: raw_kind(2),
        meshtastic_frames: raw_kind(3),
        via_mqtt,
        mqtt_source,
        receptions,
        multi_heard,
        bytes,
        decoded_packets,
        opaque_packets: packets - decoded_packets,
        pki_packets,
        decrypted,
    };

    let (window_packets, window_bytes): (i64, i64) = connection.query_row(
        "SELECT COUNT(*), COALESCE(SUM(bytes), 0) FROM packets
         WHERE transport <> 0 AND received_at >= ?1",
        params![rate_since],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let packets_per_hour = window_packets as f64;
    let bytes_per_hour = window_bytes as f64;

    let mut hourly_map: HashMap<i64, i64> = HashMap::new();
    {
        let mut statement = connection.prepare(
            "SELECT (received_at / 3600) * 3600 AS hour, COUNT(*)
             FROM packets WHERE transport <> 0 AND received_at >= ?1 GROUP BY hour",
        )?;
        let rows = statement.query_map(params![since], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (hour, count) = row?;
            hourly_map.insert(hour, count);
        }
    }
    let current_hour = (now / 3600) * 3600;
    let hourly = (0..24)
        .map(|offset| {
            let hour = current_hour - (23 - offset) * 3600;
            HourBucket {
                hour_start: hour,
                count: *hourly_map.get(&hour).unwrap_or(&0),
            }
        })
        .collect();

    let mut portnums = Vec::new();
    {
        let mut statement = connection.prepare(
            "SELECT portnum, COUNT(*) FROM packets
             WHERE portnum IS NOT NULL AND transport <> 0
             GROUP BY portnum ORDER BY COUNT(*) DESC LIMIT 12",
        )?;
        let rows =
            statement.query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?;
        for row in rows {
            let (portnum, count) = row?;
            portnums.push(CountBucket {
                key: portnum,
                label: portnum_label(portnum),
                count,
                percent: percent(count, totals.packets),
            });
        }
    }

    // One pass over `packets` gives both the per-channel counts (internal
    // packets excluded) and the channel list (all packets). Each channel's
    // senders are fetched separately, only when asked for: with hundreds of
    // channels the breakdown made up most of this payload.
    let mut channel_counts = Vec::new();
    let mut channel_list = Vec::new();
    {
        let mut window_map: HashMap<String, (i64, i64)> = HashMap::new();
        {
            let mut statement = connection.prepare_cached(
                "SELECT CASE WHEN channel_name <> '' THEN channel_name
                              ELSE '#' || channel END AS channel_key,
                        COUNT(*), COALESCE(SUM(bytes), 0)
                 FROM packets
                 WHERE transport <> 0 AND received_at >= ?1
                 GROUP BY channel_key",
            )?;
            let rows = statement.query_map(params![rate_since], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    (row.get::<_, i64>(1)?, row.get::<_, i64>(2)?),
                ))
            })?;
            for row in rows {
                let (key, values) = row?;
                window_map.insert(key, values);
            }
        }

        let mut statement = connection.prepare_cached(
            "SELECT MIN(CASE WHEN transport <> 0 THEN channel END),
                    MIN(channel),
                    CASE WHEN channel_name <> '' THEN channel_name ELSE '' END AS name,
                    CASE WHEN channel_name <> '' THEN channel_name
                         ELSE '#' || channel END AS channel_key,
                    COALESCE(SUM(transport <> 0), 0),
                    COALESCE(SUM(CASE WHEN transport <> 0 THEN bytes ELSE 0 END), 0),
                    COUNT(DISTINCT CASE WHEN transport <> 0 THEN from_num END)
             FROM packets
             GROUP BY channel_key",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Option<i64>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?;
        for row in rows {
            let (counted_channel, any_channel, name, key, count, bytes, node_count) = row?;
            channel_list.push(ChannelInfo {
                channel: any_channel,
                name: name.clone(),
                role: 0,
                key: key.clone(),
            });
            let Some(channel) = counted_channel else {
                continue;
            };
            let (window_count, window_bytes) = window_map.get(&key).copied().unwrap_or((0, 0));
            channel_counts.push(ChannelCount {
                channel,
                name,
                key,
                count,
                bytes,
                packets_per_hour: window_count as f64,
                bytes_per_hour: window_bytes as f64,
                percent: percent(count, totals.packets),
                node_count,
                nodes: Vec::new(),
            });
        }
        channel_counts.sort_by(|left, right| {
            right
                .count
                .cmp(&left.count)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.channel.cmp(&right.channel))
        });
        channel_list.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.channel.cmp(&right.channel))
        });
    }
    if channel_list.is_empty() {
        // No packets yet: fall back to the configured channel table.
        channel_list = channels(connection)?;
    }

    let mut transports = Vec::new();
    {
        let mut statement = connection.prepare(
            "SELECT transport, COUNT(*) FROM packets
             GROUP BY transport ORDER BY COUNT(*) DESC",
        )?;
        let rows =
            statement.query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?;
        for row in rows {
            let (transport, count) = row?;
            transports.push(CountBucket {
                key: transport,
                label: transport_label(transport),
                count,
                percent: percent(count, totals.packets),
            });
        }
    }

    let mut top_nodes = Vec::new();
    {
        let mut statement = connection.prepare(
            "SELECT p.from_num,
                    COALESCE(NULLIF(n.long_name, ''), NULLIF(n.short_name, ''),
                             printf('!%08x', p.from_num)),
                    COUNT(*)
             FROM packets p LEFT JOIN nodes n ON n.num = p.from_num
             WHERE p.transport <> 0
             GROUP BY p.from_num ORDER BY COUNT(*) DESC LIMIT 10",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(NodeCount {
                num: row.get(0)?,
                name: row.get(1)?,
                count: row.get(2)?,
                percent: 0.0,
            })
        })?;
        for row in rows {
            let mut node = row?;
            node.percent = percent(node.count, totals.packets);
            top_nodes.push(node);
        }
    }

    Ok(Stats {
        totals,
        packets_per_hour,
        bytes_per_hour,
        window_secs: HOURLY_WINDOW_SECS,
        hourly,
        portnums,
        channels: channel_counts,
        transports,
        top_nodes,
        channel_list,
    })
}

/// Senders on one channel (`key` as in [`ChannelCount::key`]), busiest first.
fn channel_nodes(connection: &Connection, key: &str) -> Result<Vec<ChannelNodeCount>> {
    let index = key
        .strip_prefix('#')
        .and_then(|index| index.parse::<i64>().ok());
    let sql = "SELECT p.from_num,
                COALESCE(NULLIF(n.long_name, ''), NULLIF(n.short_name, ''),
                         printf('!%08x', p.from_num)),
                COUNT(*), COALESCE(SUM(p.bytes), 0)
         FROM packets p LEFT JOIN nodes n ON n.num = p.from_num
         WHERE p.transport <> 0 AND CHANNEL_FILTER
         GROUP BY p.from_num ORDER BY COUNT(*) DESC, p.from_num";
    // An unnamed channel is known by its index only.
    let (sql, value): (String, rusqlite::types::Value) = match index {
        Some(index) => (
            sql.replace("CHANNEL_FILTER", "p.channel = ?1 AND p.channel_name = ''"),
            index.into(),
        ),
        None => (
            sql.replace("CHANNEL_FILTER", "p.channel_name = ?1"),
            key.to_owned().into(),
        ),
    };
    let mut statement = connection.prepare_cached(&sql)?;
    let rows = statement.query_map(params![value], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut nodes = Vec::new();
    for row in rows {
        let (num, name, count, bytes) = row?;
        nodes.push(ChannelNodeCount {
            num,
            name,
            count,
            bytes,
            percent: 0.0,
        });
    }
    let total: i64 = nodes.iter().map(|node| node.count).sum();
    for node in &mut nodes {
        node.percent = percent(node.count, total);
    }
    Ok(nodes)
}

fn messages(connection: &Connection, channel: Option<&str>, limit: usize) -> Result<Vec<Message>> {
    let limit = limit.clamp(1, 1000) as i64;
    let mut statement = connection.prepare(
        "SELECT m.id, m.packet_id, m.from_num,
                COALESCE(NULLIF(n.long_name, ''), NULLIF(n.short_name, ''), ''),
                m.channel, m.channel_name,
                m.text, m.rx_time, m.rx_snr,
                m.rx_rssi, m.rx_frequency_error, m.rx_coding_rate, m.hop_limit,
                m.hop_start, m.via_mqtt, m.source, m.received_at,
                COALESCE(p.reception_count, 0), COALESCE(p.gateway_count, 0),
                p.best_snr, p.best_rssi, COALESCE(p.relay_node, 0),
                COALESCE(m.decrypted, 0), m.rx_sf_tier
         FROM messages m
         LEFT JOIN nodes n ON n.num = m.from_num
         LEFT JOIN packets p ON p.from_num = m.from_num AND p.packet_id = m.packet_id
                             AND p.packet_id > 0
         WHERE (?1 IS NULL
                OR (?1 GLOB '#*' AND m.channel = CAST(SUBSTR(?1, 2) AS INTEGER))
                OR m.channel_name = ?1)
         ORDER BY m.id DESC LIMIT ?2",
    )?;
    let rows = statement.query_map(params![channel, limit], |row| {
        Ok(Message {
            id: row.get(0)?,
            packet_id: row.get(1)?,
            from_num: row.get(2)?,
            sender: row.get(3)?,
            channel: row.get(4)?,
            channel_name: row.get(5)?,
            text: row.get(6)?,
            rx_time: row.get(7)?,
            rx_snr: row.get(8)?,
            rx_rssi: row.get(9)?,
            rx_frequency_error: row.get(10)?,
            rx_coding_rate: row.get(11)?,
            rx_sf_tier: row.get(23)?,
            hop_limit: row.get(12)?,
            hop_start: row.get(13)?,
            via_mqtt: row.get::<_, i64>(14)? != 0,
            source: row.get(15)?,
            received_at: row.get(16)?,
            reception_count: row.get(17)?,
            gateway_count: row.get(18)?,
            best_snr: row.get(19)?,
            best_rssi: row.get(20)?,
            relay_node: row.get(21)?,
            decrypted: row.get::<_, i64>(22)? != 0,
            network: "meshtastic",
            sent_at: None,
            meshcore_receptions: Vec::new(),
            region_code: None,
            region: None,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn meshcore_channel_label(name: &str) -> String {
    format!("{MESHCORE_CHANNEL_PREFIX}{name}")
}

/// MeshCore group text we can decrypt, one entry per message. A flooded
/// message is heard several times over different paths; the copies share
/// their payload and are folded into one message with a reception count.
fn meshcore_messages(
    connection: &Connection,
    keys: &MeshCoreKeys,
    channel: Option<&str>,
) -> Result<Vec<Message>> {
    let mut statement = connection.prepare_cached(
        "SELECT id, gateway, rx_time, rx_rssi, rx_snr, frequency_error, coding_rate,
                frame, source, received_at, sf_tier
         FROM raw_frames WHERE kind = 1 AND payload_type = 5
         ORDER BY id DESC LIMIT ?1",
    )?;
    let directory = MeshCoreDirectory::load(connection)?;
    let mut rows = statement.query(params![MESHCORE_CHAT_SCAN])?;
    let mut by_payload: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut gateways: Vec<HashSet<i64>> = Vec::new();
    let mut out: Vec<Message> = Vec::new();
    while let Some(row) = rows.next()? {
        let frame: Vec<u8> = row.get(7)?;
        let Some(info) = parse_meshcore_frame(&frame) else {
            continue;
        };
        let payload = info.payload(&frame);
        let gateway: i64 = row.get(1)?;
        let rssi: Option<i64> = row.get(3)?;
        let snr: Option<f64> = row.get(4)?;
        let hops = info.path_hashes().len() as i64;
        let received_at: i64 = row.get(9)?;
        let sf_tier: Option<i64> = row.get(10)?;
        let diagnostics = RxDiagnostics {
            rx_frequency_error: row.get(5)?,
            rx_coding_rate: row.get(6)?,
            rx_sf_tier: sf_tier,
        };
        let reception = |info: &MeshCoreInfo| MeshCoreReception {
            received_at,
            gateway_id: format!("!{:08x}", gateway as u32),
            rx_snr: snr,
            rx_rssi: rssi,
            diagnostics,
            route_name: meshcore_route_name(info.route_type),
            path_hash_size: i64::from(info.path_hash_size),
            path: info
                .path_hashes()
                .iter()
                .map(|hash| directory.resolve(hash, true))
                .collect(),
        };

        if let Some(&index) = by_payload.get(payload) {
            // An older copy of a message already seen: rows arrive newest
            // first, so this one becomes the reception the message shows.
            let message = &mut out[index];
            message.id = -row.get::<_, i64>(0)?;
            message.rx_time = row.get(2)?;
            message.rx_rssi = rssi;
            message.rx_snr = snr;
            message.rx_frequency_error = row.get(5)?;
            message.rx_coding_rate = row.get(6)?;
            message.rx_sf_tier = sf_tier;
            message.source = row.get(8)?;
            message.received_at = received_at;
            message.hop_start = Some(hops);
            message.reception_count += 1;
            // Kept oldest first.
            message.meshcore_receptions.insert(0, reception(&info));
            gateways[index].insert(gateway);
            message.gateway_count = gateways[index].len() as i64;
            message.best_snr = match (message.best_snr, snr) {
                (Some(best), Some(snr)) => Some(best.max(snr)),
                (best, snr) => best.or(snr),
            };
            message.best_rssi = match (message.best_rssi, rssi) {
                (Some(best), Some(rssi)) => Some(best.max(rssi)),
                (best, rssi) => best.or(rssi),
            };
            continue;
        }

        let Some(group) = keys.decrypt_group(info.payload_type, payload) else {
            continue;
        };
        let channel_name = meshcore_channel_label(&group.channel);
        if channel.is_some_and(|wanted| wanted != channel_name) {
            continue;
        }
        let region_code = info.transport_codes.map(|[scope, _]| scope);
        let region = region_code
            .and_then(|scope| keys.region_for(info.payload_type, payload, scope))
            .map(str::to_owned);
        // Group text is "sender name: message".
        let (sender, text) = match group.text.split_once(": ") {
            Some((sender, text)) => (sender.to_owned(), text.to_owned()),
            None => (String::new(), group.text),
        };
        by_payload.insert(payload.to_vec(), out.len());
        gateways.push(HashSet::from([gateway]));
        out.push(Message {
            id: -row.get::<_, i64>(0)?,
            packet_id: 0,
            from_num: 0,
            sender,
            channel: -1,
            channel_name,
            text,
            rx_time: row.get(2)?,
            rx_snr: snr,
            rx_rssi: rssi,
            rx_frequency_error: row.get(5)?,
            rx_coding_rate: row.get(6)?,
            rx_sf_tier: sf_tier,
            // MeshCore has no hop limit; the path length is the hops used.
            hop_limit: Some(0),
            hop_start: Some(hops),
            via_mqtt: false,
            source: row.get(8)?,
            received_at,
            reception_count: 1,
            gateway_count: 1,
            best_snr: snr,
            best_rssi: rssi,
            relay_node: 0,
            decrypted: true,
            network: "meshcore",
            sent_at: group.timestamp.map(i64::from),
            meshcore_receptions: vec![reception(&info)],
            region_code: region_code.map(i64::from),
            region,
        });
    }
    Ok(out)
}

/// The largest groups of a breakdown plus the total over all of its groups.
struct Counted {
    rows: Vec<CountBucket>,
    total: i64,
}

fn count_buckets(counts: HashMap<String, i64>, limit: usize) -> Counted {
    let total: i64 = counts.values().sum();
    let mut rows: Vec<(String, i64)> = counts.into_iter().collect();
    rows.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    rows.truncate(limit);
    let rows = rows
        .into_iter()
        .enumerate()
        .map(|(index, (label, count))| CountBucket {
            key: index as i64,
            label,
            count,
            percent: percent(count, total),
        })
        .collect();
    Counted { rows, total }
}

fn grouped_counts(connection: &Connection, sql: &str, kind: i64, limit: usize) -> Result<Counted> {
    let mut statement = connection.prepare_cached(sql)?;
    let rows = statement.query_map(params![kind], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    let mut counts = HashMap::new();
    for row in rows {
        let (label, count) = row?;
        counts.insert(label, count);
    }
    Ok(count_buckets(counts, limit))
}

fn jraw_stats(
    connection: &Connection,
    kind: i64,
    keys: &MeshCoreKeys,
    now: i64,
) -> Result<JrawStats> {
    let since = now - 86_400;
    let (frames, frames_24h, bytes): (i64, i64, i64) = connection.query_row(
        "SELECT COUNT(*), COALESCE(SUM(received_at >= ?2), 0), COALESCE(SUM(frame_len), 0)
         FROM raw_frames WHERE kind = ?1",
        params![kind, since],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let (nodes, nodes_24h, named): (i64, i64, i64) = connection.query_row(
        "SELECT COUNT(*), COALESCE(SUM(last_heard >= ?2), 0),
                COALESCE(SUM(name IS NOT NULL AND name <> ''), 0)
         FROM jraw_nodes WHERE kind = ?1 AND public_key IS NOT NULL",
        params![kind, since],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;

    let mut hourly_map: HashMap<i64, i64> = HashMap::new();
    {
        let mut statement = connection.prepare_cached(
            "SELECT (received_at / 3600) * 3600 AS hour, COUNT(*)
             FROM raw_frames WHERE kind = ?1 AND received_at >= ?2 GROUP BY hour",
        )?;
        let rows = statement.query_map(params![kind, since], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (hour, count) = row?;
            hourly_map.insert(hour, count);
        }
    }
    let current_hour = (now / 3600) * 3600;
    let hourly = (0..24)
        .map(|offset| {
            let hour = current_hour - (23 - offset) * 3600;
            HourBucket {
                hour_start: hour,
                count: *hourly_map.get(&hour).unwrap_or(&0),
            }
        })
        .collect();

    let first_grouping = grouped_counts(
        connection,
        "SELECT COALESCE(route_name, 'unparsed'), COUNT(*) FROM raw_frames
         WHERE kind = ?1 GROUP BY 1",
        kind,
        20,
    )?;
    let second_grouping = grouped_counts(
        connection,
        "SELECT COALESCE(payload_name, 'unparsed'), COUNT(*) FROM raw_frames
         WHERE kind = ?1 GROUP BY 1",
        kind,
        30,
    )?;
    let gateways = grouped_counts(
        connection,
        "SELECT COALESCE(NULLIF(n.long_name, ''), NULLIF(n.short_name, ''),
                         printf('!%08x', r.gateway)), COUNT(*)
         FROM raw_frames r LEFT JOIN nodes n ON n.num = r.gateway
         WHERE r.kind = ?1 GROUP BY r.gateway",
        kind,
        20,
    )?;

    let card = |label: &str, value: i64, sub: String| StatCard {
        label: label.to_owned(),
        value: value as f64,
        unit: "count",
        sub,
    };
    let mut cards = vec![
        card("Frames", frames, format!("{frames_24h} in 24h")),
        StatCard {
            label: "Data".to_owned(),
            value: bytes as f64,
            unit: "bytes",
            sub: "frame bytes stored".to_owned(),
        },
    ];
    let mut tables = Vec::new();
    let build = |title: &str, note: &str, counted: Counted, pie: bool| StatTable {
        title: title.to_owned(),
        note: note.to_owned(),
        rows: counted.rows,
        total: counted.total,
        pie,
    };
    let table = |title: &str, note: &str, counted: Counted| build(title, note, counted, false);
    let pie = |title: &str, note: &str, counted: Counted| build(title, note, counted, true);

    if kind == 1 {
        let (repeaters, rooms, positioned): (i64, i64, i64) = connection.query_row(
            "SELECT COALESCE(SUM(node_type = 2), 0), COALESCE(SUM(node_type = 3), 0),
                    COALESCE(SUM(latitude IS NOT NULL), 0)
             FROM jraw_nodes WHERE kind = 1 AND public_key IS NOT NULL",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        cards.push(card(
            "Nodes",
            nodes,
            format!("{nodes_24h} heard in 24h · {named} named"),
        ));
        cards.push(card(
            "Repeaters",
            repeaters,
            format!("{rooms} room servers"),
        ));
        cards.push(card(
            "With position",
            positioned,
            "advertised a location".to_owned(),
        ));

        // Everything below needs the frames themselves: decrypt group
        // messages and resolve path hashes for the last 24 hours.
        let directory = MeshCoreDirectory::load(connection)?;
        let mut statement = connection.prepare_cached(
            "SELECT frame FROM raw_frames WHERE kind = 1 AND received_at >= ?1
             ORDER BY id DESC LIMIT ?2",
        )?;
        let mut rows = statement.query(params![since, JRAW_STATS_SCAN])?;
        let mut seen_messages: HashSet<Vec<u8>> = HashSet::new();
        // Copies of one packet share a hash; per-packet counts use the first.
        let mut seen_packets: HashSet<[u8; 8]> = HashSet::new();
        let mut hash_sizes: HashMap<String, i64> = HashMap::new();
        let mut scanned = 0i64;
        let mut channels: HashMap<String, i64> = HashMap::new();
        let mut senders: HashMap<String, i64> = HashMap::new();
        let mut relays: HashMap<String, i64> = HashMap::new();
        let mut regions: HashMap<String, i64> = HashMap::new();
        let (mut group_messages, mut decrypted, mut scoped, mut hops, mut with_path) =
            (0i64, 0i64, 0i64, 0i64, 0i64);
        while let Some(row) = rows.next()? {
            let frame: Vec<u8> = row.get(0)?;
            let Some(info) = parse_meshcore_frame(&frame) else {
                continue;
            };
            let payload = info.payload(&frame);
            let path = info.path_hashes();
            scanned += 1;
            let first_copy = seen_packets.insert(info.packet_hash(&frame));
            if first_copy {
                let size = match meshcore_hash_size(&info) {
                    Some(size) => format!("{size}-byte"),
                    None => "TRACE (no path hashes)".to_owned(),
                };
                *hash_sizes.entry(size).or_default() += 1;
                let region = match info.transport_codes {
                    None => "not region-scoped".to_owned(),
                    Some([scope, _]) => keys
                        .region_for(info.payload_type, payload, scope)
                        .map_or_else(|| format!("code 0x{scope:04x} (unknown)"), str::to_owned),
                };
                *regions.entry(region).or_default() += 1;
            }
            if info.trace.is_none() && info.route_type <= 1 {
                with_path += 1;
                hops += path.len() as i64;
            }
            for hash in &path {
                let found = directory.resolve(hash, true);
                let label = match found.candidates {
                    0 => format!("{hash} (unknown)"),
                    1 => found.names[0].clone(),
                    count => format!("{hash} ({count} candidates)"),
                };
                *relays.entry(label).or_default() += 1;
            }
            if info.transport_codes.is_some() && first_copy {
                scoped += 1;
            }
            if info.payload_type == 0x05 && seen_messages.insert(payload.to_vec()) {
                group_messages += 1;
                let label = match keys.decrypt_group(info.payload_type, payload) {
                    Some(group) => {
                        decrypted += 1;
                        if let Some((sender, _)) = group.text.split_once(": ") {
                            *senders.entry(sender.to_owned()).or_default() += 1;
                        }
                        meshcore_channel_label(&group.channel)
                    }
                    None => format!(
                        "hash 0x{:02x} (no key)",
                        info.channel_hash.unwrap_or_default()
                    ),
                };
                *channels.entry(label).or_default() += 1;
            }
        }
        let packets = seen_packets.len() as i64;
        let mut packet_card = card(
            "Packets",
            packets,
            format!("distinct, in 24h · {scanned} copies heard"),
        );
        if packets > 0 {
            packet_card.sub = format!(
                "distinct, in 24h · {scanned} copies, {:.1} per packet",
                scanned as f64 / packets as f64
            );
        }
        cards.push(packet_card);
        cards.push(card(
            "Group messages",
            group_messages,
            format!("distinct, in 24h · {decrypted} decrypted"),
        ));
        cards.push(card(
            "Region-scoped",
            scoped,
            "distinct packets with a region code, in 24h".to_owned(),
        ));
        if with_path > 0 {
            cards.push(StatCard {
                label: "Average hops".to_owned(),
                value: hops as f64 / with_path as f64,
                unit: "decimal",
                sub: format!("per flood frame as heard, {with_path} frames in 24h"),
            });
        }

        tables.push(pie("Payload types", "all stored frames", second_grouping));
        tables.push(pie("Routes", "all stored frames", first_grouping));
        tables.push(pie(
            "Channels",
            "distinct group messages, last 24 hours",
            count_buckets(channels, 30),
        ));
        tables.push(table(
            "Top chat senders",
            "decrypted group messages, last 24 hours",
            count_buckets(senders, 15),
        ));
        tables.push(table(
            "Busiest repeaters",
            "appearances in frame paths, last 24 hours",
            count_buckets(relays, 20),
        ));
        tables.push(pie(
            "Regions",
            "distinct packets, last 24 hours",
            count_buckets(regions, 15),
        ));
        tables.push(pie(
            "Path hash sizes",
            "distinct packets, last 24 hours",
            count_buckets(hash_sizes, 5),
        ));
    } else {
        cards.push(card(
            "Destinations",
            nodes,
            format!("announced · {nodes_24h} heard in 24h · {named} named"),
        ));
        tables.push(pie("Packet types", "all stored frames", first_grouping));
        tables.push(pie("Contexts", "all stored frames", second_grouping));
    }
    tables.push(table("Heard by", "all stored frames", gateways));

    Ok(JrawStats {
        kind,
        cards,
        hourly,
        tables,
    })
}

/// Named series per breakdown chart; the rest is folded into one "other".
const BREAKDOWN_SERIES: usize = 9;

/// Bucket sizes a breakdown may use, smallest first.
const BREAKDOWN_STEPS: [i64; 14] = [
    60, 120, 300, 600, 900, 1_800, 3_600, 7_200, 10_800, 21_600, 43_200, 86_400, 172_800, 604_800,
];
/// Shortest and longest window a breakdown covers (5 minutes, 90 days).
pub const BREAKDOWN_RANGE_SECS: std::ops::RangeInclusive<i64> = 300..=90 * 86_400;
/// Fewest and most buckets a caller may ask for.
pub const BREAKDOWN_BUCKETS: std::ops::RangeInclusive<usize> = 6..=400;

/// The time span of a breakdown: `count` buckets of `step` seconds from
/// `start`. Buckets are aligned to local time (`offset` seconds east of UTC),
/// so day buckets start at local midnight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakdownWindow {
    pub start: i64,
    pub step: i64,
    pub count: usize,
    pub offset: i64,
}

impl BreakdownWindow {
    /// `range` seconds ending at `end`, in the smallest step that needs at
    /// most `max_buckets` buckets. The last bucket is the one holding `end`.
    pub fn new(range: i64, end: i64, max_buckets: usize, offset: i64) -> Self {
        let range = range.clamp(*BREAKDOWN_RANGE_SECS.start(), *BREAKDOWN_RANGE_SECS.end());
        let max_buckets = max_buckets.clamp(*BREAKDOWN_BUCKETS.start(), *BREAKDOWN_BUCKETS.end());
        let step = BREAKDOWN_STEPS
            .iter()
            .copied()
            .find(|step| (range + step - 1) / step <= max_buckets as i64)
            .unwrap_or(BREAKDOWN_STEPS[BREAKDOWN_STEPS.len() - 1]);
        let count = ((range + step - 1) / step).max(1) as usize;
        let last = (end + offset).div_euclid(step) * step - offset;
        Self {
            start: last - (count as i64 - 1) * step,
            step,
            count,
            offset,
        }
    }

    /// The last 24 hours in hour buckets, aligned to UTC.
    pub fn last_day(now: i64) -> Self {
        Self::new(86_400, now, 24, 0)
    }

    /// End of the last bucket (exclusive).
    pub fn end(&self) -> i64 {
        self.start + self.count as i64 * self.step
    }

    pub fn slots(&self) -> Vec<i64> {
        (0..self.count as i64)
            .map(|index| self.start + index * self.step)
            .collect()
    }

    /// Bucket index of a bucket start as the SQL bucket expression returns it.
    fn slot(&self, bucket: i64) -> Option<usize> {
        let slot = usize::try_from((bucket - self.start).div_euclid(self.step)).ok()?;
        (slot < self.count).then_some(slot)
    }
}

/// Collects `(slot, label, order, count)` rows into one stacked chart.
struct BreakdownBuilder {
    key: &'static str,
    title: &'static str,
    note: &'static str,
    slots: usize,
    /// label -> (order, count per slot)
    series: HashMap<String, (i64, Vec<i64>)>,
}

impl BreakdownBuilder {
    fn new(key: &'static str, title: &'static str, note: &'static str, slots: usize) -> Self {
        Self {
            key,
            title,
            note,
            slots,
            series: HashMap::new(),
        }
    }

    /// Add `count` to `label` in slot `slot` (0 = oldest).
    /// `order` ranks series that have a natural order (hops); 0 otherwise.
    fn add(&mut self, slot: usize, label: String, order: i64, count: i64) {
        let slots = self.slots;
        let entry = self
            .series
            .entry(label)
            .or_insert_with(|| (order, vec![0; slots]));
        entry.1[slot] += count;
    }

    fn build(self) -> BreakdownChart {
        let mut series: Vec<BreakdownSeries> = self
            .series
            .into_iter()
            .map(|(label, (order, counts))| BreakdownSeries {
                total: counts.iter().sum(),
                label,
                order,
                counts,
                other: false,
            })
            .filter(|series| series.total > 0)
            .collect();
        series.sort_by(|left, right| {
            right
                .total
                .cmp(&left.total)
                .then_with(|| left.label.cmp(&right.label))
        });
        if series.len() > BREAKDOWN_SERIES {
            let rest = series.split_off(BREAKDOWN_SERIES - 1);
            let mut counts = vec![0; self.slots];
            for item in &rest {
                for (slot, count) in item.counts.iter().enumerate() {
                    counts[slot] += count;
                }
            }
            series.push(BreakdownSeries {
                label: format!("{} others", rest.len()),
                total: counts.iter().sum(),
                order: i64::MAX,
                counts,
                other: true,
            });
        }
        // Series with a natural order (hops) keep it; the rest stay busiest first.
        series.sort_by_key(|series| series.order);
        BreakdownChart {
            key: self.key,
            title: self.title.to_owned(),
            note: self.note.to_owned(),
            total: series.iter().map(|series| series.total).sum(),
            series,
        }
    }
}

/// A Meshtastic channel as the UI names it (see `channelLabel` in app.js).
fn mesh_channel_label(channel: i64, name: &str) -> String {
    if channel == 512 {
        "PKI".to_owned()
    } else if (256..512).contains(&channel) {
        format!("Opaque 0x{:02x}", channel - 256)
    } else if !name.is_empty() {
        name.to_owned()
    } else {
        format!("Channel {channel}")
    }
}

/// Packets (Meshtastic) or frames (MeshCore `kind` 1, Reticulum 2) per
/// bucket of `window`, one stacked chart per property.
fn hourly_breakdown(
    connection: &Connection,
    kind: i64,
    keys: &MeshCoreKeys,
    window: BreakdownWindow,
) -> Result<HourlyBreakdown> {
    let (since, until, step, offset) = (window.start, window.end(), window.step, window.offset);
    let slots = window.count;
    let mut charts = Vec::new();
    if kind == 0 {
        let mut channel = BreakdownBuilder::new("channel", "By channel", "", slots);
        let mut portnum = BreakdownBuilder::new(
            "portnum",
            "By packet type",
            "encrypted ones have no type",
            slots,
        );
        let mut hops = BreakdownBuilder::new(
            "hops",
            "By hops",
            "hops the first copy heard had used",
            slots,
        );
        let mut source = BreakdownBuilder::new("source", "By how it arrived", "", slots);
        // `+received_at` keeps SQLite off the index (see BREAKDOWN_SCAN_SECS).
        let column = if until - since > BREAKDOWN_SCAN_SECS {
            "+received_at"
        } else {
            "received_at"
        };
        let mut statement = connection.prepare_cached(&format!(
            "SELECT ((received_at + ?4) / ?3) * ?3 - ?4, channel, channel_name, portnum, source,
                    via_mqtt, hop_start, hop_limit, COUNT(*)
             FROM packets WHERE transport <> 0 AND {column} >= ?1 AND {column} < ?2
             GROUP BY 1, 2, 3, 4, 5, 6, 7, 8"
        ))?;
        let mut rows = statement.query(params![since, until, step, offset])?;
        while let Some(row) = rows.next()? {
            let Some(slot) = window.slot(row.get(0)?) else {
                continue;
            };
            let count: i64 = row.get(8)?;
            let channel_name: String = row.get(2)?;
            channel.add(
                slot,
                mesh_channel_label(row.get(1)?, &channel_name),
                0,
                count,
            );
            let port = row
                .get::<_, Option<i64>>(3)?
                .map_or_else(|| "encrypted".to_owned(), portnum_label);
            portnum.add(slot, port, 0, count);
            let (hop_start, hop_limit): (Option<i64>, Option<i64>) = (row.get(6)?, row.get(7)?);
            let (label, order) = match (hop_start, hop_limit) {
                (Some(start), Some(limit)) if start >= limit && start > 0 => match start - limit {
                    0 => ("direct (0 hops)".to_owned(), 0),
                    1 => ("1 hop".to_owned(), 1),
                    used => (format!("{used} hops"), used),
                },
                _ => ("unknown".to_owned(), 100),
            };
            hops.add(slot, label, order, count);
            let arrived = match (
                row.get::<_, String>(4)?.as_str(),
                row.get::<_, i64>(5)? != 0,
            ) {
                ("mqtt", _) => "MQTT broker",
                ("client", _) => "client app",
                (_, true) => "LoRa, via_mqtt flag set",
                _ => "LoRa",
            };
            source.add(slot, arrived.to_owned(), 0, count);
        }
        charts.extend([
            channel.build(),
            portnum.build(),
            hops.build(),
            source.build(),
        ]);
    } else if kind == BREAKDOWN_ADSB {
        // ADS-B frames (OxiMesh JRAW type 3), one row per frame.
        let mut message = BreakdownBuilder::new("message", "By message", "every frame", slots);
        let mut status = BreakdownBuilder::new(
            "status",
            "By status",
            "crc, not_adsb and bad_batch are bad data",
            slots,
        );
        let mut gateway = BreakdownBuilder::new("gateway", "By receiver", "every frame", slots);
        let mut statement = connection.prepare_cached(
            "SELECT ((f.received_at + ?4) / ?3) * ?3 - ?4, f.type_code, f.status,
                    COALESCE(NULLIF(n.long_name, ''), NULLIF(n.short_name, ''),
                             printf('!%08x', f.gateway)),
                    f.source, COUNT(*)
             FROM adsb_frames f LEFT JOIN nodes n ON n.num = f.gateway
             WHERE f.received_at >= ?1 AND f.received_at < ?2
             GROUP BY 1, 2, 3, f.gateway, 5",
        )?;
        let mut rows = statement.query(params![since, until, step, offset])?;
        while let Some(row) = rows.next()? {
            let Some(slot) = window.slot(row.get(0)?) else {
                continue;
            };
            let count: i64 = row.get(5)?;
            let (label, order) = match row.get::<_, Option<i64>>(1)? {
                Some(1..=4) => ("identification", 0),
                Some(5..=8) => ("surface position", 1),
                Some(9..=18) => ("airborne position", 2),
                Some(19) => ("velocity", 3),
                Some(20..=22) => ("airborne position (GNSS alt)", 4),
                Some(28) => ("status / squawk", 5),
                Some(_) => ("other ADS-B", 6),
                None => ("not ADS-B", 7),
            };
            message.add(slot, label.to_owned(), order, count);
            status.add(slot, row.get(2)?, 0, count);
            let name: String = row.get(3)?;
            let label = match row.get::<_, String>(4)?.as_str() {
                "mqtt" => format!("{name} (MQTT)"),
                _ => name,
            };
            gateway.add(slot, label, 0, count);
        }
        charts.extend([message.build(), status.build(), gateway.build()]);
    } else {
        let meshcore = kind == 1;
        let (first_title, second_title) = if meshcore {
            ("By payload type", "By route")
        } else {
            ("By packet type", "By context")
        };
        let mut first = BreakdownBuilder::new("payload", first_title, "every copy", slots);
        let mut second = BreakdownBuilder::new("route", second_title, "every copy", slots);
        let mut gateway = BreakdownBuilder::new("gateway", "By gateway", "every copy", slots);
        let mut statement = connection.prepare_cached(
            "SELECT ((r.received_at + ?5) / ?4) * ?4 - ?5,
                    COALESCE(r.payload_name, 'unparsed'), COALESCE(r.route_name, 'unparsed'),
                    COALESCE(NULLIF(n.long_name, ''), NULLIF(n.short_name, ''),
                             printf('!%08x', r.gateway)),
                    r.source, COUNT(*)
             FROM raw_frames r LEFT JOIN nodes n ON n.num = r.gateway
             WHERE r.kind = ?1 AND r.received_at >= ?2 AND r.received_at < ?3
             GROUP BY 1, 2, 3, r.gateway, 5",
        )?;
        let mut rows = statement.query(params![kind, since, until, step, offset])?;
        while let Some(row) = rows.next()? {
            let Some(slot) = window.slot(row.get(0)?) else {
                continue;
            };
            let count: i64 = row.get(5)?;
            let (payload, route): (String, String) = (row.get(1)?, row.get(2)?);
            // Reticulum stores the packet type as the route and the context
            // as the payload; show the packet type first.
            let (a, b) = if meshcore {
                (payload, route)
            } else {
                (route, payload)
            };
            first.add(slot, a, 0, count);
            second.add(slot, b, 0, count);
            let name: String = row.get(3)?;
            let label = match row.get::<_, String>(4)?.as_str() {
                "mqtt" => format!("{name} (MQTT)"),
                _ => name,
            };
            gateway.add(slot, label, 0, count);
        }
        charts.push(first.build());
        if meshcore {
            // Group frames are opened with the known keys to name their channel.
            let mut channel = BreakdownBuilder::new(
                "channel",
                "By channel",
                "group frames only, every copy",
                slots,
            );
            let mut statement = connection.prepare_cached(
                "SELECT ((received_at + ?4) / ?3) * ?3 - ?4, frame FROM raw_frames
                 WHERE kind = 1 AND received_at >= ?1 AND received_at < ?2
                   AND payload_type IN (5, 6)",
            )?;
            let mut rows = statement.query(params![since, until, step, offset])?;
            while let Some(row) = rows.next()? {
                let Some(slot) = window.slot(row.get(0)?) else {
                    continue;
                };
                let frame: Vec<u8> = row.get(1)?;
                let Some(info) = parse_meshcore_frame(&frame) else {
                    continue;
                };
                let payload = info.payload(&frame);
                let label = match keys.decrypt_group(info.payload_type, payload) {
                    Some(group) => group.channel,
                    None => format!("0x{:02x} (no key)", info.channel_hash.unwrap_or_default()),
                };
                channel.add(slot, label, 0, 1);
            }
            charts.push(channel.build());
        }
        charts.push(second.build());
        charts.push(gateway.build());
    }
    // Every packet or frame is in the first chart (MeshCore channels are
    // group frames only), so its stacks are the totals.
    let mut totals = vec![0; slots];
    if let Some(first) = charts.first() {
        for series in &first.series {
            for (slot, count) in series.counts.iter().enumerate() {
                totals[slot] += count;
            }
        }
    }
    Ok(HourlyBreakdown {
        kind,
        unit: if kind == 0 { "packets" } else { "frames" },
        start: window.start,
        end: window.end(),
        step: window.step,
        slots: window.slots(),
        totals,
        charts,
    })
}

const RECEPTION_COLUMNS: &str = "id, packet_id, from_num, to_num, relay_node, channel,
    receiver, source, via_mqtt, rx_time, rx_snr, rx_rssi, rx_frequency_error,
    rx_coding_rate, hop_limit, hop_start, received_at, channel_name, decrypted, rx_sf_tier";

fn reception_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Reception> {
    Ok(Reception {
        id: row.get(0)?,
        packet_id: row.get(1)?,
        from_num: row.get(2)?,
        to_num: row.get(3)?,
        relay_node: row.get(4)?,
        channel: row.get(5)?,
        receiver: row.get(6)?,
        source: row.get(7)?,
        via_mqtt: row.get::<_, i64>(8)? != 0,
        rx_time: row.get(9)?,
        rx_snr: row.get(10)?,
        rx_rssi: row.get(11)?,
        rx_frequency_error: row.get(12)?,
        rx_coding_rate: row.get(13)?,
        rx_sf_tier: row.get(19)?,
        hop_limit: row.get(14)?,
        hop_start: row.get(15)?,
        received_at: row.get(16)?,
        channel_name: row.get(17)?,
        decrypted: row.get::<_, i64>(18)? != 0,
    })
}

fn receptions(connection: &Connection, from_num: i64, packet_id: i64) -> Result<Vec<Reception>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {RECEPTION_COLUMNS}
         FROM packet_receptions
         WHERE from_num = ?1 AND packet_id = ?2
         ORDER BY rx_snr DESC, id"
    ))?;
    let rows = statement.query_map(params![from_num, packet_id], reception_from_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn recent_receptions(connection: &Connection, limit: usize) -> Result<Vec<Reception>> {
    let limit = limit.clamp(1, 500) as i64;
    let mut statement = connection.prepare(&format!(
        "SELECT {RECEPTION_COLUMNS}
         FROM packet_receptions
         ORDER BY id DESC LIMIT ?1"
    ))?;
    let rows = statement.query_map(params![limit], reception_from_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// The newest packets, each with the first copy every receiver heard of it.
/// Columns are every receiver heard from since the oldest packet shown, so a
/// receiver that missed all of them still gets an (empty) column.
fn reception_matrix(connection: &Connection, limit: usize) -> Result<ReceptionMatrix> {
    let limit = limit.clamp(1, 500) as i64;
    let mut packets = {
        let mut statement = connection.prepare(
            "SELECT packet_id, from_num, to_num, portnum, channel, channel_name, decrypted,
                    received_at
             FROM packets WHERE packet_id > 0
             ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit], |row| {
            Ok(MatrixPacket {
                network: "meshtastic",
                from_label: None,
                type_label: None,
                channel_label: None,
                destination: None,
                packet_hash: None,
                packet_id: row.get(0)?,
                from_num: row.get(1)?,
                to_num: row.get(2)?,
                portnum: row.get(3)?,
                portnum_name: row.get::<_, Option<i64>>(3)?.map(portnum_label),
                channel: row.get(4)?,
                channel_name: row.get(5)?,
                decrypted: row.get::<_, i64>(6)? != 0,
                received_at: row.get(7)?,
                cells: Vec::new(),
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };

    let mut copies = connection.prepare_cached(
        "SELECT receiver, source, received_at, rx_time, rx_snr, rx_rssi,
                rx_frequency_error, rx_coding_rate, rx_sf_tier,
                hop_start, hop_limit, relay_node, via_mqtt
         FROM packet_receptions
         WHERE from_num = ?1 AND packet_id = ?2
         ORDER BY id",
    )?;
    let mut heard: HashMap<(String, String), i64> = HashMap::new();
    for packet in &mut packets {
        // A receiver's own packets were sent, not heard: they get a cell but
        // do not count towards what the receiver heard.
        let own = format!("!{:08x}", packet.from_num as u32);
        let mut rows = copies.query(params![packet.from_num, packet.packet_id])?;
        while let Some(row) = rows.next()? {
            let receiver: String = row.get(0)?;
            let source: String = row.get(1)?;
            if let Some(cell) = packet
                .cells
                .iter_mut()
                .find(|cell| cell.receiver == receiver && cell.source == source)
            {
                cell.copies += 1;
                continue;
            }
            *heard.entry((receiver.clone(), source.clone())).or_default() +=
                i64::from(receiver != own);
            packet.cells.push(MatrixCell {
                receiver,
                source,
                copies: 1,
                received_at: row.get(2)?,
                rx_time: row.get(3)?,
                rx_snr: row.get(4)?,
                rx_rssi: row.get(5)?,
                diagnostics: RxDiagnostics::from_row(row, 6)?,
                hop_start: row.get(9)?,
                hop_limit: row.get(10)?,
                relay_node: row.get(11)?,
                via_mqtt: row.get::<_, i64>(12)? != 0,
                hops: None,
                last_hop: None,
            });
        }
    }

    if let Some(oldest) = packets.iter().map(|packet| packet.received_at).min() {
        let mut statement = connection.prepare(
            "SELECT DISTINCT receiver, source FROM reception_summary WHERE last_heard >= ?1",
        )?;
        let rows = statement.query_map(params![oldest], |row| Ok((row.get(0)?, row.get(1)?)))?;
        for row in rows {
            heard.entry(row?).or_default();
        }
    }
    Ok(ReceptionMatrix {
        receivers: sorted_receivers(heard),
        packets,
    })
}

/// Matrix columns: own radios first, then the receivers that heard the most.
fn sorted_receivers(heard: HashMap<(String, String), i64>) -> Vec<MatrixReceiver> {
    let mut receivers: Vec<MatrixReceiver> = heard
        .into_iter()
        .map(|((receiver, source), packets)| MatrixReceiver {
            receiver,
            source,
            packets,
        })
        .collect();
    receivers.sort_by(|left, right| {
        (left.source != "physical")
            .cmp(&(right.source != "physical"))
            .then(right.packets.cmp(&left.packets))
            .then(left.receiver.cmp(&right.receiver))
            .then(left.source.cmp(&right.source))
    });
    receivers
}

/// Which networks a reception matrix shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatrixNetworks {
    pub meshtastic: bool,
    pub meshcore: bool,
    pub reticulum: bool,
}

impl Default for MatrixNetworks {
    fn default() -> Self {
        Self {
            meshtastic: true,
            meshcore: false,
            reticulum: false,
        }
    }
}

impl MatrixNetworks {
    /// Parse a comma-separated list such as `meshtastic,meshcore`; unknown
    /// names are ignored and an empty list means Meshtastic only.
    pub fn parse(list: &str) -> Self {
        let mut out = Self {
            meshtastic: false,
            meshcore: false,
            reticulum: false,
        };
        for name in list.split(',').map(str::trim) {
            match name {
                "meshtastic" | "mt" => out.meshtastic = true,
                "meshcore" | "mc" => out.meshcore = true,
                "reticulum" | "rnode" => out.reticulum = true,
                _ => {}
            }
        }
        if out
            == (Self {
                meshtastic: false,
                meshcore: false,
                reticulum: false,
            })
        {
            return Self::default();
        }
        out
    }
}

/// The newest packets of every selected network, merged newest first. A
/// receiver (a Nexus gateway hears both Meshtastic and raw frames) keeps one
/// column across networks.
fn reception_matrix_for(
    connection: &Connection,
    networks: MatrixNetworks,
    limit: usize,
    keys: &MeshCoreKeys,
) -> Result<ReceptionMatrix> {
    let limit = limit.clamp(1, 500);
    let mut parts = Vec::new();
    if networks.meshtastic {
        parts.push(reception_matrix(connection, limit)?);
    }
    if networks.meshcore {
        parts.push(meshcore_matrix(connection, limit, keys)?);
    }
    if networks.reticulum {
        parts.push(reticulum_matrix(connection, limit)?);
    }
    if parts.len() == 1 {
        return Ok(parts.remove(0));
    }

    let mut columns: HashSet<(String, String)> = HashSet::new();
    let mut packets = Vec::new();
    for part in parts {
        columns.extend(part.receivers.into_iter().map(|r| (r.receiver, r.source)));
        packets.extend(part.packets);
    }
    // Newest first; the sort is stable, so ties keep each network's order.
    packets.sort_by_key(|packet| std::cmp::Reverse(packet.received_at));
    packets.truncate(limit);
    let mut heard: HashMap<(String, String), i64> =
        columns.into_iter().map(|column| (column, 0)).collect();
    for packet in &packets {
        let own =
            (packet.network == "meshtastic").then(|| format!("!{:08x}", packet.from_num as u32));
        for cell in &packet.cells {
            *heard
                .entry((cell.receiver.clone(), cell.source.clone()))
                .or_default() += i64::from(own.as_deref() != Some(cell.receiver.as_str()));
        }
    }
    Ok(ReceptionMatrix {
        receivers: sorted_receivers(heard),
        packets,
    })
}

/// One matrix row per MeshCore packet, from the grouped packet listing.
fn meshcore_matrix(
    connection: &Connection,
    limit: usize,
    keys: &MeshCoreKeys,
) -> Result<ReceptionMatrix> {
    let filter = RawFilter {
        kind: Some(1),
        group: true,
        ..RawFilter::default()
    };
    let frames = meshcore_packets(connection, &filter, limit, keys)?;
    let mut heard: HashMap<(String, String), i64> = HashMap::new();
    let mut packets = Vec::with_capacity(frames.len());
    for frame in frames {
        let from_label = frame
            .node_name
            .clone()
            .or_else(|| {
                frame.sender.as_ref().map(|sender| {
                    match (sender.candidates, sender.names.first()) {
                        (1, Some(name)) => name.clone(),
                        _ => sender.hash.clone(),
                    }
                })
            })
            .or_else(|| frame.sender_hash.clone());
        let channel_label = frame.channel_name.clone().or_else(|| {
            frame
                .channel_hash
                .map(|hash| format!("0x{:02x} (no key)", hash as u8))
        });
        let mut cells: Vec<MatrixCell> = Vec::new();
        for copy in &frame.receptions {
            if let Some(cell) = cells
                .iter_mut()
                .find(|cell| cell.receiver == copy.gateway_id && cell.source == copy.source)
            {
                cell.copies += 1;
                continue;
            }
            *heard
                .entry((copy.gateway_id.clone(), copy.source.clone()))
                .or_default() += 1;
            cells.push(MatrixCell {
                receiver: copy.gateway_id.clone(),
                source: copy.source.clone(),
                copies: 1,
                received_at: copy.received_at,
                rx_time: copy.rx_time,
                rx_snr: copy.rx_snr,
                rx_rssi: copy.rx_rssi,
                diagnostics: copy.diagnostics,
                hop_start: None,
                hop_limit: None,
                relay_node: 0,
                via_mqtt: copy.source == "mqtt",
                // A TRACE path lists the route asked for, not the hops taken.
                hops: copy.trace.is_empty().then_some(copy.path.len() as i64),
                last_hop: copy.last_hop.clone(),
            });
        }
        packets.push(MatrixPacket {
            network: "meshcore",
            from_label,
            type_label: frame.payload_name.clone(),
            channel_label,
            destination: None,
            packet_hash: frame.packet_hash.clone(),
            packet_id: frame.id,
            from_num: 0,
            to_num: 0,
            portnum: None,
            portnum_name: None,
            channel: 0,
            channel_name: String::new(),
            decrypted: frame.decrypted,
            received_at: frame.received_at,
            cells,
        });
    }
    raw_receivers_since(connection, 1, &packets, &mut heard)?;
    Ok(ReceptionMatrix {
        receivers: sorted_receivers(heard),
        packets,
    })
}

/// Every raw-feed gateway heard since the oldest packet shown gets a column.
fn raw_receivers_since(
    connection: &Connection,
    kind: i64,
    packets: &[MatrixPacket],
    heard: &mut HashMap<(String, String), i64>,
) -> Result<()> {
    let Some(oldest) = packets.iter().map(|packet| packet.received_at).min() else {
        return Ok(());
    };
    let mut statement = connection.prepare_cached(
        "SELECT DISTINCT gateway, source FROM raw_frames WHERE kind = ?1 AND received_at >= ?2",
    )?;
    let rows = statement.query_map(params![kind, oldest], |row| {
        Ok((
            format!("!{:08x}", row.get::<_, i64>(0)? as u32),
            row.get::<_, String>(1)?,
        ))
    })?;
    for row in rows {
        heard.entry(row?).or_default();
    }
    Ok(())
}

/// One matrix row per Reticulum packet. Nothing stores a Reticulum packet
/// hash, so the newest frames are read and their copies grouped by the hash
/// RNS itself uses ([`reticulum_packet_hash`]).
fn reticulum_matrix(connection: &Connection, limit: usize) -> Result<ReceptionMatrix> {
    let scan = (limit as i64 * 16).min(RAW_FILTER_SCAN);
    let mut statement = connection.prepare_cached(
        "SELECT id, gateway, source, frame, rx_time, rx_snr, rx_rssi,
                frequency_error, coding_rate, sf_tier, received_at
         FROM raw_frames WHERE kind = 2 ORDER BY id DESC LIMIT ?1",
    )?;
    let mut rows = statement.query(params![scan])?;
    // Read newest first; each packet is keyed by its hash (or its own id
    // when the frame is too short to hash).
    let mut order: Vec<Vec<u8>> = Vec::new();
    type Copies = Vec<(i64, MatrixCell, Option<ReticulumInfo>)>;
    let mut groups: HashMap<Vec<u8>, Copies> = HashMap::new();
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let frame: Vec<u8> = row.get(3)?;
        let key = reticulum_packet_hash(&frame)
            .map(|hash| hash.to_vec())
            .unwrap_or_else(|| id.to_be_bytes().to_vec());
        let info = parse_reticulum_frame(&frame);
        let source: String = row.get(2)?;
        let cell = MatrixCell {
            receiver: format!("!{:08x}", row.get::<_, i64>(1)? as u32),
            via_mqtt: source == "mqtt",
            source,
            copies: 1,
            received_at: row.get(10)?,
            rx_time: row.get(4)?,
            rx_snr: row.get(5)?,
            rx_rssi: row.get(6)?,
            diagnostics: RxDiagnostics::from_row(row, 7)?,
            hop_start: None,
            hop_limit: None,
            relay_node: 0,
            hops: info.as_ref().map(|info| i64::from(info.hops)),
            last_hop: None,
        };
        let group = groups.entry(key.clone()).or_default();
        if group.is_empty() {
            order.push(key);
        }
        group.push((id, cell, info));
    }

    let mut packets = Vec::new();
    for key in order {
        let Some(mut copies) = groups.remove(&key) else {
            continue;
        };
        // Oldest copy first: it stands for the packet and wins its cell.
        copies.reverse();
        let (first_id, first_cell, first_info) = &copies[0];
        let received_at = first_cell.received_at;
        let first_id = *first_id;
        let info = first_info.clone();
        let mut cells: Vec<MatrixCell> = Vec::new();
        for (_, cell, _) in copies {
            if let Some(existing) = cells.iter_mut().find(|existing| {
                existing.receiver == cell.receiver && existing.source == cell.source
            }) {
                existing.copies += 1;
                continue;
            }
            cells.push(cell);
        }
        let type_label = info.as_ref().map(|info| {
            let packet_type = reticulum_packet_type_name(info.packet_type);
            let label = match info.context {
                0 => packet_type.to_owned(),
                context => format!("{packet_type} · {}", reticulum_context_name(context)),
            };
            match info.announce.as_ref().and_then(|announce| announce.app) {
                Some(app) => format!("{label} · {app}"),
                None => label,
            }
        });
        packets.push(MatrixPacket {
            network: "reticulum",
            from_label: info.as_ref().and_then(|info| info.node_name.clone()),
            type_label,
            channel_label: None,
            destination: info.as_ref().map(|info| info.destination_hash.clone()),
            packet_hash: (key.len() == 8).then(|| hex(&key)),
            packet_id: first_id,
            from_num: 0,
            to_num: 0,
            portnum: None,
            portnum_name: None,
            channel: 0,
            channel_name: String::new(),
            decrypted: false,
            received_at,
            cells,
        });
    }
    // Newest first by when each packet was first heard.
    packets.sort_by_key(|packet| std::cmp::Reverse(packet.packet_id));
    packets.truncate(limit.clamp(1, 500));
    let mut heard: HashMap<(String, String), i64> = HashMap::new();
    raw_receivers_since(connection, 2, &packets, &mut heard)?;
    for packet in &packets {
        for cell in &packet.cells {
            *heard
                .entry((cell.receiver.clone(), cell.source.clone()))
                .or_default() += 1;
        }
    }
    Ok(ReceptionMatrix {
        receivers: sorted_receivers(heard),
        packets,
    })
}

fn node_receptions(connection: &Connection, from_num: i64, limit: usize) -> Result<Vec<Reception>> {
    let limit = limit.clamp(1, 2000) as i64;
    let mut statement = connection.prepare(&format!(
        "SELECT {RECEPTION_COLUMNS}
         FROM packet_receptions
         WHERE from_num = ?1
         ORDER BY received_at DESC, id DESC LIMIT ?2"
    ))?;
    let rows = statement.query_map(params![from_num, limit], reception_from_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn metric_stats(
    min: Option<f64>,
    max: Option<f64>,
    sum: Option<f64>,
    sum_squares: Option<f64>,
    count: i64,
) -> MetricStats {
    if count <= 0 {
        return MetricStats {
            min: None,
            max: None,
            avg: None,
            stddev: None,
            count: 0,
        };
    }
    let count_f = count as f64;
    let sum = sum.unwrap_or(0.0);
    let avg = sum / count_f;
    let variance = (sum_squares.unwrap_or(0.0) / count_f - avg * avg).max(0.0);
    MetricStats {
        min,
        max,
        avg: Some(avg),
        stddev: Some(variance.sqrt()),
        count,
    }
}

/// MeshCore TRACE packets and node discovery rounds heard, newest first.
///
/// A trace is one packet whose copies grow an SNR reading per hop; its copies
/// are listed together. A discovery round is a zero-hop request plus the
/// answers of the repeaters that heard it, tied together by their tag.
fn meshcore_traces(connection: &Connection, limit: usize) -> Result<Vec<MeshCoreTraceEntry>> {
    let limit = limit.clamp(1, 500);
    let directory = MeshCoreDirectory::load(connection)?;
    let mut statement = connection.prepare_cached(
        "SELECT frame, gateway, rx_snr, rx_rssi, received_at,
                frequency_error, coding_rate, sf_tier FROM raw_frames
         WHERE kind = 1 AND payload_type IN (9, 11)
         ORDER BY id DESC LIMIT ?1",
    )?;
    let mut rows = statement.query(params![MESHCORE_TRACE_SCAN])?;
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<MeshCoreTraceEntry> = Vec::new();
    while let Some(row) = rows.next()? {
        let frame: Vec<u8> = row.get(0)?;
        let Some(info) = parse_meshcore_frame(&frame) else {
            continue;
        };
        let gateway_id = format!("!{:08x}", row.get::<_, i64>(1)? as u32);
        let rx_snr: Option<f64> = row.get(2)?;
        let rx_rssi: Option<i64> = row.get(3)?;
        let received_at: i64 = row.get(4)?;
        let diagnostics = RxDiagnostics::from_row(row, 5)?;
        let (key, tag) = if let Some(trace) = &info.trace {
            (
                format!("trace:{}", hex(&info.packet_hash(&frame))),
                trace.tag,
            )
        } else if let Some(discover) = &info.discover {
            (format!("discover:{:08x}", discover.tag), discover.tag)
        } else {
            continue;
        };
        let at = *index.entry(key).or_insert_with(|| {
            out.push(MeshCoreTraceEntry {
                kind: if info.trace.is_some() {
                    "trace"
                } else {
                    "discover"
                },
                tag: format!("{tag:08x}"),
                first_heard: received_at,
                last_heard: received_at,
                route: Vec::new(),
                hash_width: None,
                copies: Vec::new(),
                requests: Vec::new(),
                responses: Vec::new(),
            });
            out.len() - 1
        });
        let entry = &mut out[at];
        // Rows arrive newest first.
        entry.first_heard = received_at;
        if let Some(trace) = &info.trace {
            if entry.route.is_empty() {
                entry.route = trace
                    .route
                    .iter()
                    .map(|hash| directory.resolve(hash, true))
                    .collect();
                entry.hash_width = Some(1i64 << (trace.flags & 0x03));
            }
            entry.copies.insert(
                0,
                TraceCopy {
                    received_at,
                    gateway_id,
                    rx_snr,
                    rx_rssi,
                    diagnostics,
                    snrs: trace
                        .snr_quarters
                        .iter()
                        .map(|quarters| f64::from(*quarters) / 4.0)
                        .collect(),
                    last_hop: last_hop_match(&info, &directory),
                },
            );
        } else if let Some(discover) = &info.discover {
            if discover.request {
                entry.requests.insert(
                    0,
                    DiscoverRequest {
                        received_at,
                        gateway_id,
                        rx_snr,
                        rx_rssi,
                        diagnostics,
                        filter: discover.filter.map(i64::from),
                    },
                );
            } else {
                let node = discover.public_key.as_deref().map(|key| {
                    let mut node = directory.resolve(&hex(key), false);
                    node.hash.truncate(8);
                    node
                });
                entry.responses.insert(
                    0,
                    DiscoverResponse {
                        received_at,
                        gateway_id,
                        rx_snr,
                        rx_rssi,
                        diagnostics,
                        node,
                        node_type: discover.node_type.map(i64::from),
                        snr_at_node: discover
                            .snr_quarters
                            .map(|quarters| f64::from(quarters) / 4.0),
                        prefix_only: discover
                            .public_key
                            .as_ref()
                            .is_some_and(|key| key.len() < 32),
                    },
                );
            }
        }
    }
    out.truncate(limit);
    Ok(out)
}

#[derive(Default)]
struct MetricSums {
    min: Option<f64>,
    max: Option<f64>,
    sum: f64,
    sum_squares: f64,
    count: i64,
}

impl MetricSums {
    fn add(&mut self, value: Option<f64>) {
        let Some(value) = value else {
            return;
        };
        self.min = Some(self.min.map_or(value, |min| min.min(value)));
        self.max = Some(self.max.map_or(value, |max| max.max(value)));
        self.sum += value;
        self.sum_squares += value * value;
        self.count += 1;
    }

    fn stats(&self) -> MetricStats {
        metric_stats(
            self.min,
            self.max,
            Some(self.sum),
            Some(self.sum_squares),
            self.count,
        )
    }
}

/// Last-hop statistics of one gateway over its newest MeshCore frames: who
/// it hears each copy from and how well. Frames whose last hop cannot be
/// told (direct routes, anonymous senders) are only counted.
fn meshcore_relays(
    connection: &Connection,
    gateway: i64,
    limit: usize,
) -> Result<MeshCoreRelayStats> {
    let limit = limit.clamp(1, 500);
    let directory = MeshCoreDirectory::load(connection)?;
    let mut statement = connection.prepare_cached(
        "SELECT frame, rx_rssi, rx_snr, frequency_error, received_at FROM raw_frames
         WHERE kind = 1 AND gateway = ?1
         ORDER BY id DESC LIMIT ?2",
    )?;
    let mut rows = statement.query(params![gateway, MESHCORE_RELAY_SCAN])?;
    struct Relay {
        via: &'static str,
        node: HashMatch,
        frames: i64,
        rssi: MetricSums,
        snr: MetricSums,
        frequency_error: MetricSums,
        samples: Vec<MeshCoreRelaySample>,
    }
    let mut relays: HashMap<String, Relay> = HashMap::new();
    let (mut frames, mut unattributed) = (0i64, 0i64);
    let mut oldest: Option<i64> = None;
    while let Some(row) = rows.next()? {
        let frame: Vec<u8> = row.get(0)?;
        let Some(info) = parse_meshcore_frame(&frame) else {
            continue;
        };
        frames += 1;
        let received_at: i64 = row.get(4)?;
        oldest = Some(received_at);
        let Some(hop) = last_hop_match(&info, &directory) else {
            unattributed += 1;
            continue;
        };
        let rssi = row.get::<_, Option<i64>>(1)?.map(|value| value as f64);
        let snr: Option<f64> = row.get(2)?;
        let frequency_error: Option<f64> = row.get(3)?;
        // A node is heard under 1-, 2- and 3-byte hashes; when the hash can
        // only be one known node, its copies count together.
        let identity = directory
            .unique_key(&hop.node.hash, hop.via == "repeater")
            .map_or_else(|| hop.node.hash.clone(), str::to_owned);
        let key = format!("{}:{identity}", hop.via);
        let relay = relays.entry(key.clone()).or_insert_with(|| Relay {
            via: hop.via,
            node: hop.node.clone(),
            frames: 0,
            rssi: MetricSums::default(),
            snr: MetricSums::default(),
            frequency_error: MetricSums::default(),
            samples: Vec::new(),
        });
        relay.frames += 1;
        relay.rssi.add(rssi);
        relay.snr.add(snr);
        relay.frequency_error.add(frequency_error);
        if relay.samples.len() < MESHCORE_RELAY_SAMPLES {
            relay.samples.push(MeshCoreRelaySample {
                key,
                received_at,
                rx_rssi: rssi,
                rx_snr: snr,
                rx_frequency_error: frequency_error,
            });
        }
    }
    let mut list: Vec<(String, Relay)> = relays.into_iter().collect();
    list.sort_by(|left, right| {
        right
            .1
            .frames
            .cmp(&left.1.frames)
            .then_with(|| left.0.cmp(&right.0))
    });
    list.truncate(limit);
    let mut series = Vec::new();
    let relays = list
        .into_iter()
        .enumerate()
        .map(|(rank, (key, relay))| {
            if rank < MESHCORE_RELAY_TIMELINES {
                series.extend(relay.samples);
            }
            MeshCoreRelay {
                key,
                via: relay.via,
                node: relay.node,
                frames: relay.frames,
                rssi: relay.rssi.stats(),
                snr: relay.snr.stats(),
                frequency_error: relay.frequency_error.stats(),
            }
        })
        .collect();
    Ok(MeshCoreRelayStats {
        frames,
        unattributed,
        since: oldest,
        relays,
        series,
    })
}

fn relay_series(connection: &Connection, receiver: &str, limit: usize) -> Result<Vec<RelaySample>> {
    let limit = limit.clamp(1, 2000) as i64;
    let mut statement = connection.prepare(
        "SELECT relay_node & 255, received_at, rx_rssi, rx_snr, rx_frequency_error
         FROM packet_receptions
         WHERE receiver = ?1
         ORDER BY received_at DESC, id DESC LIMIT ?2",
    )?;
    let rows = statement.query_map(params![receiver, limit], |row| {
        Ok(RelaySample {
            relay_node: row.get(0)?,
            received_at: row.get(1)?,
            rx_rssi: row.get(2)?,
            rx_snr: row.get(3)?,
            rx_frequency_error: row.get(4)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn relay_stats(connection: &Connection, receiver: &str, limit: usize) -> Result<Vec<RelayStats>> {
    let limit = limit.clamp(1, 200) as i64;
    let mut statement = connection.prepare(
        "SELECT relay_node & 255 AS relay, COUNT(*),
                MIN(rx_rssi), MAX(rx_rssi), SUM(rx_rssi), SUM(rx_rssi * rx_rssi), COUNT(rx_rssi),
                MIN(rx_snr), MAX(rx_snr), SUM(rx_snr), SUM(rx_snr * rx_snr), COUNT(rx_snr),
                MIN(rx_frequency_error), MAX(rx_frequency_error),
                SUM(rx_frequency_error), SUM(rx_frequency_error * rx_frequency_error),
                COUNT(rx_frequency_error)
         FROM packet_receptions
         WHERE receiver = ?1
         GROUP BY relay
         ORDER BY COUNT(*) DESC, relay
         LIMIT ?2",
    )?;
    let rows = statement.query_map(params![receiver, limit], |row| {
        let packets: i64 = row.get(1)?;
        Ok(RelayStats {
            relay_node: row.get(0)?,
            packets,
            rssi: metric_stats(
                row.get::<_, Option<f64>>(2)?,
                row.get::<_, Option<f64>>(3)?,
                row.get::<_, Option<f64>>(4)?,
                row.get::<_, Option<f64>>(5)?,
                row.get::<_, i64>(6)?,
            ),
            snr: metric_stats(
                row.get::<_, Option<f64>>(7)?,
                row.get::<_, Option<f64>>(8)?,
                row.get::<_, Option<f64>>(9)?,
                row.get::<_, Option<f64>>(10)?,
                row.get::<_, i64>(11)?,
            ),
            frequency_error: metric_stats(
                row.get::<_, Option<f64>>(12)?,
                row.get::<_, Option<f64>>(13)?,
                row.get::<_, Option<f64>>(14)?,
                row.get::<_, Option<f64>>(15)?,
                row.get::<_, i64>(16)?,
            ),
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

const NODE_COLUMNS: &str = "n.num, n.node_id, n.long_name, n.short_name, n.hw_model, n.role,
    n.last_heard, n.snr, n.hops_away, n.via_mqtt, n.battery_level, n.voltage,
    n.channel_utilization, n.air_util_tx, n.latitude_i, n.longitude_i, n.altitude,
    n.public_key, n.updated_at, n.source,
    lp.channel AS last_channel,
    COALESCE(lp.channel_name, '') AS last_channel_name,
    lp.hop_start AS last_hop_start,
    lp.hop_limit AS last_hop_limit,
    COALESCE((SELECT GROUP_CONCAT(DISTINCT s.receiver) FROM reception_summary s
              WHERE s.from_num = n.num), '') AS gateways,
    ns.sf_tier, ns.heard_at,
    n.ok_to_mqtt, n.ok_to_mqtt_at, n.ok_to_mqtt_changes";

/// Nodes joined with their most recent packet (one index probe per node).
const NODE_FROM: &str = "nodes n
    LEFT JOIN packets lp ON lp.id = (
        SELECT p.id FROM packets p WHERE p.from_num = n.num
        ORDER BY p.received_at DESC, p.id DESC LIMIT 1)
    LEFT JOIN node_sf ns ON ns.num = n.num";

fn node_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Node> {
    let hw_model: Option<i64> = row.get(4)?;
    let num: i64 = row.get(0)?;
    let key: Option<Vec<u8>> = row.get(17)?;
    let key_num = key
        .as_deref()
        .and_then(meshtastic_key_node_num)
        .map(i64::from);
    Ok(Node {
        num,
        node_id: row.get(1)?,
        long_name: row.get(2)?,
        short_name: row.get(3)?,
        hw_model,
        hardware: hardware_name(hw_model),
        role: row.get(5)?,
        last_heard: row.get(6)?,
        snr: row.get(7)?,
        hops_away: row.get(8)?,
        via_mqtt: row.get::<_, i64>(9)? != 0,
        battery_level: row.get(10)?,
        voltage: row.get(11)?,
        channel_utilization: row.get(12)?,
        air_util_tx: row.get(13)?,
        latitude_i: row.get(14)?,
        longitude_i: row.get(15)?,
        altitude: row.get(16)?,
        public_key: key.as_deref().map(hex),
        key_num,
        id_kind: match key_num {
            Some(derived) if derived == num => "2.8",
            Some(_) => "legacy",
            None => "unknown",
        },
        key_twins: Vec::new(),
        key_shared: false,
        updated_at: row.get(18)?,
        source: row.get(19)?,
        channel: row.get(20)?,
        channel_name: row.get(21)?,
        hop_start: row.get(22)?,
        hop_limit: row.get(23)?,
        gateways: row.get(24)?,
        sf_tier: row.get(25)?,
        sf_heard_at: row.get(26)?,
        ok_to_mqtt: row
            .get::<_, Option<i64>>(27)?
            .map(|flag| flag == OK_TO_MQTT_YES),
        ok_to_mqtt_at: row.get(28)?,
        ok_to_mqtt_changes: row.get(29)?,
    })
}

fn node_names(connection: &Connection) -> Result<Vec<NodeName>> {
    let mut statement = connection.prepare(
        "SELECT num, node_id, long_name, short_name FROM nodes
         ORDER BY last_heard DESC, num",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(NodeName {
            num: row.get(0)?,
            node_id: row.get(1)?,
            long_name: row.get(2)?,
            short_name: row.get(3)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn mqtt_gateways(connection: &Connection, limit: usize) -> Result<Vec<MqttGateway>> {
    let limit = limit.clamp(1, 1000) as i64;
    let mut statement = connection.prepare(
        "WITH packet_gateways(receiver, packets, last_heard) AS (
             SELECT receiver, SUM(receptions), MAX(last_heard)
             FROM reception_summary
             WHERE source = 'mqtt' AND receiver <> ''
             GROUP BY receiver
         ),
         raw_gateways(receiver, packets, last_heard) AS (
             SELECT printf('!%08x', gateway), COUNT(*), MAX(received_at)
             FROM raw_frames r
             WHERE source = 'mqtt' AND gateway <> 0
               AND NOT EXISTS (
                   SELECT 1 FROM packet_gateways g
                   WHERE g.receiver = printf('!%08x', r.gateway)
               )
             GROUP BY gateway
         ),
         gateways AS (
             SELECT * FROM packet_gateways
             UNION ALL
             SELECT * FROM raw_gateways
         )
         SELECT g.receiver, g.packets, g.last_heard,
                n.num, n.node_id, n.long_name, n.short_name, n.hw_model
         FROM gateways g
         LEFT JOIN nodes n ON n.node_id = g.receiver
         ORDER BY g.last_heard DESC, g.receiver
         LIMIT ?1",
    )?;
    let rows = statement.query_map(params![limit], |row| {
        let hw_model: Option<i64> = row.get(7)?;
        Ok(MqttGateway {
            receiver: row.get(0)?,
            packets: row.get(1)?,
            last_heard: row.get(2)?,
            num: row.get(3)?,
            node_id: row.get(4)?,
            long_name: row.get(5)?,
            short_name: row.get(6)?,
            hardware: hardware_name(hw_model),
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn packet_list(connection: &Connection, filter: &PacketFilter) -> Result<Vec<PacketListEntry>> {
    let limit = filter.limit.clamp(1, 2000) as i64;
    let decrypted = filter.decrypted.map(i64::from);
    let mut statement = connection.prepare(
        "SELECT p.id, p.packet_id, p.from_num,
                COALESCE(NULLIF(fn.long_name, ''), NULLIF(fn.short_name, ''),
                         printf('!%08x', p.from_num)),
                p.to_num,
                CASE WHEN p.to_num = 4294967295 THEN 'broadcast'
                     ELSE COALESCE(NULLIF(tn.long_name, ''), NULLIF(tn.short_name, ''),
                                   printf('!%08x', p.to_num)) END,
                p.relay_node, p.channel, p.channel_name, p.portnum, p.bytes,
                p.transport, p.via_mqtt, p.source, p.decrypted, p.rx_time,
                p.rx_snr, p.rx_rssi, p.received_at, COALESCE(p.reception_count, 0),
                COALESCE(p.gateway_count, 0),
                COALESCE((SELECT GROUP_CONCAT(DISTINCT r.receiver)
                          FROM packet_receptions r
                          WHERE r.from_num = p.from_num AND r.packet_id = p.packet_id), ''),
                COALESCE((SELECT m.text FROM messages m
                          WHERE m.from_num = p.from_num AND m.packet_id = p.packet_id
                            AND m.packet_id > 0
                          LIMIT 1), ''),
                p.ok_to_mqtt,
                COALESCE((SELECT GROUP_CONCAT(DISTINCT
                              CASE WHEN u.sender_num IS NULL THEN u.sender_ip
                                   ELSE printf('!%08x', u.sender_num) END)
                          FROM udp_transmissions u
                          WHERE u.from_num = p.from_num AND u.packet_id = p.packet_id
                            AND u.own = 0), '')
         FROM packets p
         LEFT JOIN nodes fn ON fn.num = p.from_num
         LEFT JOIN nodes tn ON tn.num = p.to_num
         WHERE p.transport <> 0
           AND (?1 IS NULL OR p.portnum = ?1)
           AND (?2 IS NULL OR EXISTS (
               SELECT 1 FROM packet_receptions gr
               WHERE gr.from_num = p.from_num AND gr.packet_id = p.packet_id
                 AND gr.receiver = ?2))
           AND (?3 IS NULL OR ((?3 GLOB '#*' AND p.channel = CAST(SUBSTR(?3, 2) AS INTEGER))
                               OR p.channel_name = ?3))
           AND (?4 IS NULL OR p.source = ?4)
           AND (?5 IS NULL OR p.decrypted = ?5)
           AND (?7 IS NULL OR (?7 = 'unknown' AND p.ok_to_mqtt IS NULL)
                OR p.ok_to_mqtt = CASE ?7 WHEN 'yes' THEN 1 WHEN 'no' THEN 0
                                          WHEN 'unset' THEN -1 END)
         ORDER BY p.received_at DESC, p.id DESC
         LIMIT ?6",
    )?;
    let rows = statement.query_map(
        params![
            filter.portnum,
            filter.gateway.as_deref(),
            filter.channel.as_deref(),
            filter.source.as_deref(),
            decrypted,
            limit,
            filter.ok_to_mqtt.as_deref()
        ],
        |row| {
            let portnum: Option<i64> = row.get(9)?;
            let transport: i64 = row.get(11)?;
            Ok(PacketListEntry {
                id: row.get(0)?,
                packet_id: row.get(1)?,
                from_num: row.get(2)?,
                from_name: row.get(3)?,
                to_num: row.get(4)?,
                to_name: row.get(5)?,
                relay_node: row.get(6)?,
                channel: row.get(7)?,
                channel_name: row.get(8)?,
                portnum,
                portnum_name: portnum
                    .map(portnum_label)
                    .unwrap_or_else(|| "Encrypted".to_owned()),
                contents: row.get(22)?,
                bytes: row.get(10)?,
                transport,
                transport_name: transport_label(transport),
                via_mqtt: row.get::<_, i64>(12)? != 0,
                source: row.get(13)?,
                decrypted: row.get::<_, i64>(14)? != 0,
                rx_time: row.get(15)?,
                rx_snr: row.get(16)?,
                rx_rssi: row.get(17)?,
                received_at: row.get(18)?,
                reception_count: row.get(19)?,
                gateway_count: row.get(20)?,
                gateways: row.get(21)?,
                ok_to_mqtt: ok_to_mqtt_label(row.get(23)?),
                relayed_by: row.get(24)?,
            })
        },
    )?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn jraw_nodes(
    connection: &Connection,
    kind: Option<i64>,
    limit: usize,
    keys: &MeshCoreKeys,
) -> Result<Vec<JrawNode>> {
    let limit = limit.clamp(1, 2000) as i64;
    let mut statement = connection.prepare(
        "SELECT j.kind, j.node_hash, j.name, j.node_type, j.public_key,
                j.first_heard, j.last_heard, j.frames, j.last_gateway,
                COALESCE(NULLIF(n.long_name, ''), NULLIF(n.short_name, ''),
                         printf('!%08x', j.last_gateway)),
                j.latitude, j.longitude, j.sf_tier, j.aspect, j.bad_announces,
                j.advert_feat2, j.advert_feat1,
                j.advert_ts, j.advert_heard_at, j.first_advert_at, j.advert_count,
                j.min_hops, j.advert_hash_size, j.advert_scope, j.advert_frame_id,
                j.advert_data_len, j.stale_adverts, j.clock_backsteps, j.position_changes
         FROM jraw_nodes j
         LEFT JOIN nodes n ON n.num = j.last_gateway
         WHERE (?1 IS NULL OR j.kind = ?1)
         ORDER BY j.last_heard DESC, j.kind, j.node_hash LIMIT ?2",
    )?;
    let rows = statement.query_map(params![kind, limit], |row| {
        let kind: i64 = row.get(0)?;
        let gateway: i64 = row.get(8)?;
        Ok(JrawNode {
            kind,
            kind_name: if kind == 1 { "MeshCore" } else { "Reticulum" }.to_owned(),
            node_hash: row.get(1)?,
            name: row.get(2)?,
            node_type: row.get(3)?,
            public_key: row.get::<_, Option<Vec<u8>>>(4)?.map(|key| hex(&key)),
            first_heard: row.get(5)?,
            last_heard: row.get(6)?,
            frames: row.get(7)?,
            gateway,
            gateway_id: format!("!{:08x}", gateway as u32),
            gateway_name: row.get(9)?,
            latitude: row.get(10)?,
            longitude: row.get(11)?,
            sf_tier: row.get(12)?,
            app: row
                .get::<_, Option<String>>(13)?
                .as_deref()
                .and_then(destination_label),
            aspect: row.get(13)?,
            bad_announces: row.get(14)?,
            advert_feat1: row.get(16)?,
            advert_feat2: row.get(15)?,
            firmware: firmware_tag(row.get(15)?).map(|(label, _)| label),
            feat2_decoded: firmware_tag(row.get(15)?).map(|(_, explain)| explain),
            advert: if kind == 1 {
                let advert_ts: Option<i64> = row.get(17)?;
                let heard_at: Option<i64> = row.get(18)?;
                let first: Option<i64> = row.get(19)?;
                let count: i64 = row.get(20)?;
                let data_len: Option<i64> = row.get(25)?;
                Some(AdvertStats {
                    sent_at: advert_ts,
                    heard_at,
                    clock_offset: advert_ts.zip(heard_at).map(|(sent, heard)| sent - heard),
                    count,
                    interval: match (first, heard_at) {
                        (Some(first), Some(last)) if count > 1 => {
                            Some((last - first) / (count - 1))
                        }
                        _ => None,
                    },
                    min_hops: row.get(21)?,
                    hash_size: row.get(22)?,
                    region_code: row.get(23)?,
                    region: None,
                    frame_id: row.get(24)?,
                    name_cut: data_len.is_some_and(|len| len as usize >= MESHCORE_ADVERT_DATA_MAX),
                    stale: row.get(26)?,
                    clock_backsteps: row.get(27)?,
                    position_changes: row.get(28)?,
                })
            } else {
                None
            },
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    // Name the region of region-scoped adverts: the scope code is a keyed
    // hash of the payload, so it needs the advert itself.
    let mut frame = connection.prepare_cached("SELECT frame FROM raw_frames WHERE id = ?1")?;
    for node in &mut out {
        let Some(advert) = node.advert.as_mut() else {
            continue;
        };
        let (Some(code), Some(id)) = (advert.region_code, advert.frame_id) else {
            continue;
        };
        let Some(bytes) = frame
            .query_row(params![id], |row| row.get::<_, Vec<u8>>(0))
            .optional()?
        else {
            continue;
        };
        if let Some(info) = parse_meshcore_frame(&bytes) {
            advert.region = keys
                .region_for(info.payload_type, info.payload(&bytes), code as u16)
                .map(str::to_owned);
        }
    }
    Ok(out)
}

fn packet_filters(connection: &Connection) -> Result<PacketFilterOptions> {
    let mut portnums = Vec::new();
    let mut statement = connection.prepare(
        "SELECT portnum, COUNT(*) FROM packets
         WHERE transport <> 0 AND portnum IS NOT NULL
         GROUP BY portnum ORDER BY COUNT(*) DESC, portnum",
    )?;
    let rows = statement.query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?;
    for row in rows {
        let (portnum, count) = row?;
        portnums.push(PacketFilterOption {
            value: portnum.to_string(),
            label: portnum_label(portnum),
            count,
        });
    }

    let mut gateways = Vec::new();
    let mut statement = connection.prepare(
        "SELECT r.receiver,
                COALESCE(NULLIF(n.long_name, ''), NULLIF(n.short_name, ''), r.receiver),
                r.receptions
         FROM (SELECT receiver, SUM(receptions) AS receptions
               FROM reception_summary WHERE receiver <> ''
               GROUP BY receiver) r
         LEFT JOIN nodes n ON n.node_id = r.receiver
         ORDER BY r.receptions DESC, r.receiver",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    for row in rows {
        let (receiver, label, count) = row?;
        gateways.push(PacketFilterOption {
            value: receiver,
            label,
            count,
        });
    }

    Ok(PacketFilterOptions { portnums, gateways })
}

fn direct_nodes(connection: &Connection, receiver: &str, limit: usize) -> Result<Vec<DirectNode>> {
    let limit = limit.clamp(1, 500) as i64;
    let mut statement = connection.prepare(
        "SELECT n.num, n.node_id, n.long_name, n.short_name, n.hw_model, n.role,
                MAX(r.rx_snr), MAX(r.rx_rssi), COUNT(*), n.last_heard
         FROM packet_receptions r
         JOIN packets p ON p.from_num = r.from_num AND p.packet_id = r.packet_id
                       AND p.packet_id > 0
         JOIN nodes n ON n.num = r.from_num
         WHERE r.receiver = ?1 AND p.transport <> 0
           AND r.hop_start IS NOT NULL AND r.hop_start = r.hop_limit
         GROUP BY n.num
         ORDER BY n.last_heard DESC, n.num
         LIMIT ?2",
    )?;
    let rows = statement.query_map(params![receiver, limit], |row| {
        let hw_model: Option<i64> = row.get(4)?;
        Ok(DirectNode {
            num: row.get(0)?,
            node_id: row.get(1)?,
            long_name: row.get(2)?,
            short_name: row.get(3)?,
            hardware: hardware_name(hw_model),
            role: row.get(5)?,
            snr: row.get(6)?,
            rssi: row.get(7)?,
            packets: row.get(8)?,
            last_heard: row.get(9)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn traceroutes(connection: &Connection, limit: usize) -> Result<Vec<Traceroute>> {
    let limit = limit.clamp(1, 500) as i64;
    let mut statement = connection.prepare(
        "SELECT id, packet_id, from_num, to_num, channel, request_id, rx_time,
                route, snr_towards, route_back, snr_back, source, receiver, received_at,
                COALESCE(decrypted, 0)
         FROM traceroutes ORDER BY received_at DESC, id DESC LIMIT ?1",
    )?;
    let rows = statement.query_map(params![limit], |row| {
        Ok(Traceroute {
            id: row.get(0)?,
            packet_id: row.get(1)?,
            from_num: row.get(2)?,
            to_num: row.get(3)?,
            channel: row.get(4)?,
            request_id: row.get(5)?,
            rx_time: row.get(6)?,
            route: serde_json::from_str(&row.get::<_, String>(7)?).unwrap_or_default(),
            snr_towards: serde_json::from_str(&row.get::<_, String>(8)?).unwrap_or_default(),
            route_back: serde_json::from_str(&row.get::<_, String>(9)?).unwrap_or_default(),
            snr_back: serde_json::from_str(&row.get::<_, String>(10)?).unwrap_or_default(),
            source: row.get(11)?,
            receiver: row.get(12)?,
            received_at: row.get(13)?,
            decrypted: row.get::<_, i64>(14)? != 0,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn node_packets(connection: &Connection, num: i64, limit: usize) -> Result<Vec<PacketRow>> {
    let limit = limit.clamp(1, 1000) as i64;
    let mut statement = connection.prepare(
        "SELECT p.id, p.packet_id, p.from_num, p.to_num, p.relay_node, p.channel,
                p.channel_name, p.portnum, p.bytes, p.transport, p.rx_time,
                p.rx_snr, p.rx_rssi, p.via_mqtt, p.source, p.received_at,
                COALESCE(p.decrypted, 0), p.hop_start, p.hop_limit,
                COALESCE((SELECT m.text FROM messages m
                          WHERE m.from_num = p.from_num AND m.packet_id = p.packet_id
                            AND m.packet_id > 0
                          LIMIT 1), ''),
                p.ok_to_mqtt
         FROM packets p
         WHERE p.from_num = ?1
         ORDER BY p.received_at DESC, p.id DESC LIMIT ?2",
    )?;
    let rows = statement.query_map(params![num, limit], |row| {
        let portnum: Option<i64> = row.get(7)?;
        let transport: i64 = row.get(9)?;
        Ok(PacketRow {
            id: row.get(0)?,
            packet_id: row.get(1)?,
            from_num: row.get(2)?,
            to_num: row.get(3)?,
            relay_node: row.get(4)?,
            channel: row.get(5)?,
            channel_name: row.get(6)?,
            portnum,
            portnum_name: portnum.map(portnum_label).unwrap_or_else(|| "—".to_owned()),
            bytes: row.get(8)?,
            transport,
            transport_name: transport_label(transport),
            rx_time: row.get(10)?,
            rx_snr: row.get(11)?,
            rx_rssi: row.get(12)?,
            via_mqtt: row.get::<_, i64>(13)? != 0,
            source: row.get(14)?,
            received_at: row.get(15)?,
            decrypted: row.get::<_, i64>(16)? != 0,
            hop_start: row.get(17)?,
            hop_limit: row.get(18)?,
            contents: row.get(19)?,
            ok_to_mqtt: ok_to_mqtt_label(row.get(20)?),
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn nodes(connection: &Connection) -> Result<Vec<Node>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {NODE_COLUMNS} FROM {NODE_FROM} ORDER BY n.last_heard DESC, n.num"
    ))?;
    let rows = statement.query_map([], node_from_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    let mut by_key: HashMap<String, Vec<i64>> = HashMap::new();
    for node in &out {
        if let (Some(key), Some(_)) = (&node.public_key, node.key_num) {
            by_key.entry(key.clone()).or_default().push(node.num);
        }
    }
    for node in &mut out {
        if let Some(group) = node.public_key.as_ref().and_then(|key| by_key.get(key)) {
            link_key_twins(node, group);
        }
    }
    Ok(out)
}

fn node(connection: &Connection, num: i64) -> Result<Option<Node>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {NODE_COLUMNS} FROM {NODE_FROM} WHERE n.num = ?1"
    ))?;
    let mut rows = statement.query_map(params![num], node_from_row)?;
    let Some(mut node) = rows.next().transpose()? else {
        return Ok(None);
    };
    if node.key_num.is_some() {
        let mut twins = connection.prepare_cached(
            "SELECT num FROM nodes WHERE public_key = (SELECT public_key FROM nodes WHERE num = ?1)",
        )?;
        let group = twins
            .query_map(params![num], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        link_key_twins(&mut node, &group);
    }
    Ok(Some(node))
}

/// Link a node to the other NodeNums (`group`, itself included) heard with
/// the same public key. A node that moved to 2.8+ shows up twice: under its
/// old MAC-based number and under crc32(key). Anything else sharing a key
/// (no crc32 number among them, or several old numbers) is a copied key.
fn link_key_twins(node: &mut Node, group: &[i64]) {
    node.key_twins = group
        .iter()
        .copied()
        .filter(|num| *num != node.num)
        .collect();
    let renumbered =
        group.len() == 2 && node.key_num.is_some_and(|derived| group.contains(&derived));
    node.key_shared = group.len() > 1 && !renumbered;
}

/// Known MeshCore nodes, for turning the short hashes in frames into names.
struct MeshCoreDirectory {
    /// (public key hex, name, forwards packets).
    nodes: Vec<(String, String, bool)>,
}

impl MeshCoreDirectory {
    fn load(connection: &Connection) -> Result<Self> {
        let mut statement = connection.prepare_cached(
            "SELECT public_key, name, node_type FROM jraw_nodes
             WHERE kind = 1 AND public_key IS NOT NULL AND name IS NOT NULL AND name <> ''
             ORDER BY last_heard DESC",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                hex(&row.get::<_, Vec<u8>>(0)?),
                row.get::<_, String>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        })?;
        // One node can have several rows (one per hash size it was heard with).
        let mut seen = HashSet::new();
        let mut nodes = Vec::new();
        for row in rows {
            let (key, name, node_type) = row?;
            if seen.insert(key.clone()) {
                // Repeaters (2) and room servers (3) forward packets.
                nodes.push((key, name, matches!(node_type, Some(2 | 3))));
            }
        }
        Ok(Self { nodes })
    }

    /// Public key of the only known node `hash` can be, if exactly one is.
    fn unique_key(&self, hash: &str, forwarders_only: bool) -> Option<&str> {
        let mut found = None;
        for (key, _, forwards) in &self.nodes {
            if (*forwards || !forwarders_only) && !hash.is_empty() && key.starts_with(hash) {
                if found.is_some() {
                    return None;
                }
                found = Some(key.as_str());
            }
        }
        found
    }

    /// Nodes whose public key starts with `hash`. Short hashes collide, so
    /// every candidate is reported rather than a guess.
    fn resolve(&self, hash: &str, forwarders_only: bool) -> HashMatch {
        let mut names = Vec::new();
        let mut candidates = 0;
        for (key, name, forwards) in &self.nodes {
            if (*forwards || !forwarders_only) && !hash.is_empty() && key.starts_with(hash) {
                candidates += 1;
                if names.len() < MAX_HASH_NAMES {
                    names.push(name.clone());
                }
            }
        }
        HashMatch {
            hash: hash.to_owned(),
            names,
            candidates,
        }
    }
}

/// What can be read from a MeshCore frame with the keys and nodes we know.
#[derive(Default)]
struct MeshCoreView {
    path: Vec<HashMatch>,
    sender: Option<HashMatch>,
    destination: Option<HashMatch>,
    region_code: Option<i64>,
    region: Option<String>,
    channel_name: Option<String>,
    channel_candidates: Vec<String>,
    text: Option<String>,
    sent_at: Option<i64>,
    decrypted: bool,
    trace_tag: Option<i64>,
    trace: Vec<TraceHop>,
    latitude: Option<f64>,
    longitude: Option<f64>,
}

fn meshcore_view(
    info: &MeshCoreInfo,
    frame: &[u8],
    keys: &MeshCoreKeys,
    directory: &MeshCoreDirectory,
) -> MeshCoreView {
    let payload = info.payload(frame);
    let mut view = MeshCoreView {
        path: info
            .path_hashes()
            .iter()
            .map(|hash| directory.resolve(hash, true))
            .collect(),
        sent_at: info.advert_timestamp.map(i64::from),
        ..MeshCoreView::default()
    };
    // An advert names its own sender; other frames only carry a short hash.
    if info.payload_type != 0x04 {
        view.sender = info
            .sender_hash
            .as_deref()
            .map(|hash| directory.resolve(hash, false));
    }
    view.destination = info
        .destination_hash
        .as_deref()
        .map(|hash| directory.resolve(hash, false));

    if let Some([scope, _]) = info.transport_codes {
        view.region_code = Some(i64::from(scope));
        view.region = keys
            .region_for(info.payload_type, payload, scope)
            .map(str::to_owned);
    }

    if matches!(info.payload_type, 0x05 | 0x06) {
        if let Some(message) = keys.decrypt_group(info.payload_type, payload) {
            view.channel_name = Some(message.channel);
            view.text = Some(message.text);
            view.sent_at = message.timestamp.map(i64::from);
            view.decrypted = true;
        } else if let Some(hash) = info.channel_hash {
            view.channel_candidates = keys.channel_names(hash);
        }
    }

    if let Some(trace) = &info.trace {
        view.trace_tag = Some(i64::from(trace.tag));
        view.trace = trace
            .route
            .iter()
            .enumerate()
            .map(|(index, hash)| TraceHop {
                node: directory.resolve(hash, true),
                snr: trace
                    .snr_quarters
                    .get(index)
                    .map(|quarters| f64::from(*quarters) / 4.0),
            })
            .collect();
    }

    if let Some((latitude, longitude)) = info.advert_position {
        view.latitude = Some(f64::from(latitude) / 1e6);
        view.longitude = Some(f64::from(longitude) / 1e6);
    }
    view
}

/// Which raw frames to list. Everything unset matches all frames.
#[derive(Debug, Clone, Default)]
pub struct RawFilter {
    pub kind: Option<i64>,
    pub payload_type: Option<i64>,
    pub route_type: Option<i64>,
    /// MeshCore channel hash (group frames).
    pub channel_hash: Option<i64>,
    /// MeshCore group frames that were (`true`) or were not (`false`) decrypted.
    pub decrypted: Option<bool>,
    /// MeshCore region: `any` scoped frame, `unknown` code, or a region name.
    pub region: Option<String>,
    /// Text to find in contents, names, channels, regions and hashes.
    pub search: Option<String>,
    /// MeshCore path hash size in bytes (1, 2 or 3).
    pub path_hash_size: Option<i64>,
    /// List each MeshCore packet once, with every copy heard as a reception.
    pub group: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RawFilterOptions {
    pub payloads: Vec<PacketFilterOption>,
    pub routes: Vec<PacketFilterOption>,
    pub channels: Vec<PacketFilterOption>,
    pub regions: Vec<PacketFilterOption>,
    pub hash_sizes: Vec<PacketFilterOption>,
}

fn raw_filter_options(
    connection: &Connection,
    kind: i64,
    keys: &MeshCoreKeys,
) -> Result<RawFilterOptions> {
    let grouped = |sql: &str| -> Result<Vec<(i64, String, i64)>> {
        let mut statement = connection.prepare_cached(sql)?;
        let rows = statement.query_map(params![kind], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    };
    let option = |(value, label, count): (i64, String, i64)| PacketFilterOption {
        value: value.to_string(),
        label,
        count,
    };
    let mut out = RawFilterOptions {
        payloads: grouped(
            "SELECT payload_type, COALESCE(MAX(payload_name), 'unknown'), COUNT(*)
             FROM raw_frames WHERE kind = ?1 AND payload_type IS NOT NULL
             GROUP BY payload_type ORDER BY 3 DESC",
        )?
        .into_iter()
        .map(option)
        .collect(),
        routes: grouped(
            "SELECT route_type, COALESCE(MAX(route_name), 'unknown'), COUNT(*)
             FROM raw_frames WHERE kind = ?1 AND route_type IS NOT NULL
             GROUP BY route_type ORDER BY 3 DESC",
        )?
        .into_iter()
        .map(option)
        .collect(),
        ..RawFilterOptions::default()
    };
    if kind == 1 {
        out.channels = grouped(
            "SELECT channel_hash, '', COUNT(*) FROM raw_frames
             WHERE kind = ?1 AND channel_hash IS NOT NULL
             GROUP BY channel_hash ORDER BY 3 DESC",
        )?
        .into_iter()
        .map(|(hash, _, count)| {
            let names: Vec<String> = keys
                .channel_names(hash as u8)
                .iter()
                .map(|name| meshcore_channel_label(name))
                .collect();
            let label = if names.is_empty() {
                format!("0x{hash:02x} (no key)")
            } else {
                format!("{} · 0x{hash:02x}", names.join(" | "))
            };
            option((hash, label, count))
        })
        .collect();
        // Named channels first, then unknown hashes, each by frame count.
        out.channels
            .sort_by_key(|channel| (channel.label.ends_with("(no key)"), -channel.count));
        out.hash_sizes = grouped(
            "SELECT path_hash_size, path_hash_size || '-byte path hashes', COUNT(*)
             FROM raw_frames WHERE kind = ?1 AND path_hash_size IS NOT NULL
             GROUP BY path_hash_size ORDER BY path_hash_size",
        )?
        .into_iter()
        .map(option)
        .collect();

        let scoped: i64 = connection.query_row(
            "SELECT COUNT(*) FROM raw_frames WHERE kind = 1 AND route_type IN (0, 3)",
            [],
            |row| row.get(0),
        )?;
        let region = |value: &str, label: &str, count: i64| PacketFilterOption {
            value: value.to_owned(),
            label: label.to_owned(),
            count,
        };
        out.regions.push(region("any", "Any region-scoped", scoped));
        for known in keys.regions() {
            // Counting per region would mean checking every frame's code.
            out.regions.push(region(&known.name, &known.name, -1));
        }
        out.regions
            .push(region("unknown", "Unknown region code", -1));
    }
    Ok(out)
}

fn contains_folded(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(needle)
}

/// `needle` is already lowercase.
fn raw_frame_matches(frame: &RawFrame, needle: &str) -> bool {
    let text =
        |value: &Option<String>| value.as_deref().is_some_and(|v| contains_folded(v, needle));
    let hash = |found: &HashMatch| {
        contains_folded(&found.hash, needle)
            || found.names.iter().any(|name| contains_folded(name, needle))
    };
    text(&frame.payload_text)
        || text(&frame.node_name)
        || text(&frame.payload_name)
        || text(&frame.region)
        || text(&frame.sender_hash)
        || text(&frame.destination_hash)
        || text(&frame.public_key)
        || frame
            .channel_name
            .as_deref()
            .is_some_and(|name| contains_folded(&meshcore_channel_label(name), needle))
        || contains_folded(&frame.gateway_id, needle)
        || frame.path.iter().any(hash)
        || frame.trace.iter().any(|hop| hash(&hop.node))
        || frame.sender.as_ref().is_some_and(hash)
        || frame.destination.as_ref().is_some_and(hash)
}

const RAW_FRAME_COLUMNS: &str = "id, kind, source, gateway, sequence, channel, rx_time,
    rx_rssi, rx_snr, frequency_error, coding_rate, frame, frame_len, route_type,
    payload_type, route_name, payload_name, path_hex, sender_hash, destination_hash,
    channel_hash, node_name, public_key, received_at, COALESCE(decrypted, 0), packet_hash,
    sf_tier";

/// A stored raw frame as listed, with what the known keys and nodes reveal.
fn raw_frame_from_row(
    row: &rusqlite::Row<'_>,
    keys: &MeshCoreKeys,
    directory: &MeshCoreDirectory,
) -> rusqlite::Result<RawFrame> {
    let kind: i64 = row.get(1)?;
    let frame_bytes = row.get::<_, Vec<u8>>(11)?;
    let meshcore = if kind == 1 {
        parse_meshcore_frame(&frame_bytes)
    } else {
        None
    };
    let view = meshcore
        .as_ref()
        .map(|info| meshcore_view(info, &frame_bytes, keys, directory))
        .unwrap_or_default();
    // Decoded on every read, so frames stored by older builds gain it too.
    let announce = if kind == 2 {
        parse_reticulum_frame(&frame_bytes).and_then(|info| info.announce)
    } else {
        None
    };
    let rx_snr: Option<f64> = row.get(8)?;
    let rx_rssi: Option<i64> = row.get(7)?;
    let tag = firmware_tag(
        meshcore
            .as_ref()
            .and_then(|info| info.advert_feat2)
            .map(i64::from),
    );
    Ok(RawFrame {
        id: row.get(0)?,
        kind,
        kind_name: match kind {
            1 => "jencore",
            2 => "jenrnode",
            3 => "meshtastic",
            _ => "unknown",
        }
        .to_owned(),
        source: row.get(2)?,
        gateway: row.get(3)?,
        gateway_id: format!("!{:08x}", row.get::<_, i64>(3)? as u32),
        sequence: row.get(4)?,
        channel: row.get(5)?,
        rx_time: row.get(6)?,
        rx_rssi,
        rx_snr,
        frequency_error: row.get(9)?,
        coding_rate: row.get(10)?,
        sf_tier: row.get(26)?,
        frame_len: row.get(12)?,
        frame_hex: hex(&frame_bytes),
        route_type: row.get(13)?,
        payload_type: row.get(14)?,
        route_name: row.get(15)?,
        payload_name: row.get(16)?,
        path_hex: row.get(17)?,
        path_hash_size: meshcore.as_ref().and_then(meshcore_hash_size),
        payload_text: view
            .text
            .or_else(|| meshcore.as_ref().and_then(|info| info.payload_text.clone())),
        node_type: meshcore
            .as_ref()
            .and_then(|info| info.node_type)
            .map(i64::from),
        // Frames stored by an older build may lack hashes the parser reads now.
        sender_hash: row
            .get::<_, Option<String>>(18)?
            .or_else(|| meshcore.as_ref().and_then(|info| info.sender_hash.clone())),
        destination_hash: row.get::<_, Option<String>>(19)?.or_else(|| {
            meshcore
                .as_ref()
                .and_then(|info| info.destination_hash.clone())
        }),
        channel_hash: row.get(20)?,
        node_name: match &announce {
            Some(announce) => announce.name.clone(),
            None => row.get(21)?,
        },
        public_key: row.get::<_, Option<Vec<u8>>>(22)?.map(|key| hex(&key)),
        received_at: row.get(23)?,
        decrypted: row.get::<_, i64>(24)? != 0 || view.decrypted,
        packet_hash: row.get::<_, Option<Vec<u8>>>(25)?.map(|hash| hex(&hash)),
        path: view.path,
        sender: view.sender,
        destination: view.destination,
        region_code: view.region_code,
        region: view.region,
        channel_name: view.channel_name,
        channel_candidates: view.channel_candidates,
        sent_at: view.sent_at,
        trace_tag: view.trace_tag,
        trace: view.trace,
        latitude: view.latitude,
        longitude: view.longitude,
        advert_feat1: meshcore
            .as_ref()
            .and_then(|info| info.advert_feat1)
            .map(i64::from),
        advert_feat2: meshcore
            .as_ref()
            .and_then(|info| info.advert_feat2)
            .map(i64::from),
        advert_signature: meshcore
            .as_ref()
            .and_then(|info| info.advert_signature_valid(&frame_bytes)),
        firmware: tag.as_ref().map(|(label, _)| label.clone()),
        feat2_decoded: tag.map(|(_, explain)| explain),
        last_hop: meshcore
            .as_ref()
            .and_then(|info| last_hop_match(info, directory)),
        receptions: Vec::new(),
        reception_count: 1,
        gateway_count: 1,
        best_snr: rx_snr,
        best_rssi: rx_rssi,
        announce,
    })
}

/// Who transmitted a MeshCore frame copy, matched against known nodes.
fn last_hop_match(info: &MeshCoreInfo, directory: &MeshCoreDirectory) -> Option<LastHopMatch> {
    match info.last_hop()? {
        LastHop::Repeater(hash) => Some(LastHopMatch {
            node: directory.resolve(&hash, true),
            via: "repeater",
        }),
        LastHop::Sender(hash) => {
            let mut node = directory.resolve(&hash, false);
            // Adverts and discovery answers name the sender by full key;
            // a short prefix is enough to show.
            if node.hash.len() > 8 {
                node.hash.truncate(8);
            }
            Some(LastHopMatch {
                node,
                via: "sender",
            })
        }
    }
}

/// One copy of a MeshCore packet as heard: where, how well, and by which path.
fn frame_reception(frame: &RawFrame) -> FrameReception {
    FrameReception {
        id: frame.id,
        received_at: frame.received_at,
        rx_time: frame.rx_time,
        gateway_id: frame.gateway_id.clone(),
        source: frame.source.clone(),
        rx_snr: frame.rx_snr,
        rx_rssi: frame.rx_rssi,
        diagnostics: RxDiagnostics {
            rx_frequency_error: frame.frequency_error,
            rx_coding_rate: frame.coding_rate,
            rx_sf_tier: frame.sf_tier,
        },
        route_name: frame.route_name.clone(),
        path_hash_size: frame.path_hash_size,
        path: frame.path.clone(),
        trace: frame.trace.clone(),
        last_hop: frame.last_hop.clone(),
    }
}

/// `needle` is already lowercase.
fn reception_matches(reception: &FrameReception, needle: &str) -> bool {
    let hash = |found: &HashMatch| {
        contains_folded(&found.hash, needle)
            || found.names.iter().any(|name| contains_folded(name, needle))
    };
    contains_folded(&reception.gateway_id, needle)
        || reception.path.iter().any(hash)
        || reception.trace.iter().any(|hop| hash(&hop.node))
        || reception
            .last_hop
            .as_ref()
            .is_some_and(|hop| hash(&hop.node))
}

/// Filters that need the parsed frame. `search` is already lowercase.
struct ParsedFilter<'a> {
    decrypted: Option<bool>,
    region: Option<&'a str>,
    search: Option<String>,
}

impl<'a> ParsedFilter<'a> {
    fn new(filter: &'a RawFilter) -> Self {
        Self {
            decrypted: filter.decrypted,
            region: filter.region.as_deref().filter(|name| !name.is_empty()),
            search: filter
                .search
                .as_deref()
                .map(|text| text.trim().to_lowercase())
                .filter(|text| !text.is_empty()),
        }
    }

    fn active(&self) -> bool {
        self.decrypted.is_some() || self.region.is_some() || self.search.is_some()
    }

    fn matches(&self, frame: &RawFrame) -> bool {
        if self
            .decrypted
            .is_some_and(|wanted| frame.decrypted != wanted)
        {
            return false;
        }
        let region_matches = match self.region {
            None | Some("any") => true,
            Some("unknown") => frame.region.is_none(),
            Some(name) => frame.region.as_deref() == Some(name),
        };
        if !region_matches {
            return false;
        }
        match self.search.as_deref() {
            None => true,
            Some(needle) => {
                raw_frame_matches(frame, needle)
                    || frame
                        .receptions
                        .iter()
                        .any(|reception| reception_matches(reception, needle))
            }
        }
    }
}

/// SQL condition for the filters stored as columns; parameters ?3 to ?8.
const RAW_COLUMN_FILTERS: &str = "(?1 IS NULL OR kind = ?1)
    AND (?3 IS NULL OR payload_type = ?3)
    AND (?4 IS NULL OR route_type = ?4)
    AND (?5 IS NULL OR channel_hash = ?5)
    AND (?6 = 0 OR payload_type IN (5, 6))
    AND (?7 = 0 OR route_type IN (0, 3))
    AND (?8 IS NULL OR path_hash_size = ?8)";

fn raw_frames(
    connection: &Connection,
    filter: &RawFilter,
    limit: usize,
    keys: &MeshCoreKeys,
) -> Result<Vec<RawFrame>> {
    if filter.group && filter.kind == Some(1) {
        return meshcore_packets(connection, filter, limit, keys);
    }
    let limit = limit.clamp(1, 500);
    let parsed = ParsedFilter::new(filter);
    // Decryption state, region names and text are only known after parsing a
    // frame, so those filters read further back than `limit` rows.
    let scan = if parsed.active() {
        RAW_FILTER_SCAN
    } else {
        limit as i64
    };
    let directory = MeshCoreDirectory::load(connection)?;
    let mut statement = connection.prepare(&format!(
        "SELECT {RAW_FRAME_COLUMNS} FROM raw_frames
         WHERE {RAW_COLUMN_FILTERS}
         ORDER BY id DESC LIMIT ?2"
    ))?;
    let mut rows = statement.query(params![
        filter.kind,
        scan,
        filter.payload_type,
        filter.route_type,
        filter.channel_hash,
        parsed.decrypted.is_some(),
        parsed.region.is_some(),
        filter.path_hash_size,
    ])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let frame = raw_frame_from_row(row, keys, &directory)?;
        if !parsed.matches(&frame) {
            continue;
        }
        out.push(frame);
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

/// MeshCore packets, newest first, each listed once with every copy heard.
///
/// A flood reaches a gateway several times over different paths, and every
/// copy is stored. Copies share their packet hash; the first one heard stands
/// for the packet and all of them are listed as its receptions.
fn meshcore_packets(
    connection: &Connection,
    filter: &RawFilter,
    limit: usize,
    keys: &MeshCoreKeys,
) -> Result<Vec<RawFrame>> {
    let limit = limit.clamp(1, 500);
    let parsed = ParsedFilter::new(filter);
    // Packets are heard about three times on average; read enough frames to
    // fill the page, or much further back when a parsed filter thins it out.
    let scan = if parsed.active() {
        RAW_FILTER_SCAN
    } else {
        (limit as i64 * 16).min(RAW_FILTER_SCAN)
    };
    let directory = MeshCoreDirectory::load(connection)?;

    // Packets in the order their newest copy arrived.
    let mut candidates: Vec<(i64, Option<Vec<u8>>)> = Vec::new();
    {
        let mut statement = connection.prepare(&format!(
            "SELECT id, packet_hash FROM raw_frames
             WHERE {RAW_COLUMN_FILTERS}
             ORDER BY id DESC LIMIT ?2"
        ))?;
        let mut rows = statement.query(params![
            1,
            scan,
            filter.payload_type,
            filter.route_type,
            filter.channel_hash,
            parsed.decrypted.is_some(),
            parsed.region.is_some(),
            filter.path_hash_size,
        ])?;
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        while let Some(row) = rows.next()? {
            let hash: Option<Vec<u8>> = row.get(1)?;
            if hash.as_ref().is_some_and(|hash| !seen.insert(hash.clone())) {
                continue;
            }
            candidates.push((row.get(0)?, hash));
        }
    }

    let mut copies = connection.prepare_cached(&format!(
        "SELECT {RAW_FRAME_COLUMNS} FROM raw_frames
         WHERE kind = 1 AND packet_hash = ?1 ORDER BY id LIMIT ?2"
    ))?;
    let mut single = connection.prepare_cached(&format!(
        "SELECT {RAW_FRAME_COLUMNS} FROM raw_frames WHERE id = ?1"
    ))?;
    let mut out: Vec<RawFrame> = Vec::new();
    for (id, hash) in candidates {
        let mut frames = Vec::new();
        match &hash {
            Some(hash) => {
                let mut rows = copies.query(params![hash, MAX_PACKET_COPIES])?;
                while let Some(row) = rows.next()? {
                    frames.push(raw_frame_from_row(row, keys, &directory)?);
                }
            }
            None => {
                let mut rows = single.query(params![id])?;
                while let Some(row) = rows.next()? {
                    frames.push(raw_frame_from_row(row, keys, &directory)?);
                }
            }
        }
        let Some(mut packet) = (!frames.is_empty()).then(|| frames.remove(0)) else {
            continue;
        };
        let mut gateways: HashSet<i64> = HashSet::from([packet.gateway]);
        packet.receptions.push(frame_reception(&packet));
        for copy in &frames {
            gateways.insert(copy.gateway);
            packet.receptions.push(frame_reception(copy));
            packet.best_snr = match (packet.best_snr, copy.rx_snr) {
                (Some(best), Some(snr)) => Some(best.max(snr)),
                (best, snr) => best.or(snr),
            };
            packet.best_rssi = match (packet.best_rssi, copy.rx_rssi) {
                (Some(best), Some(rssi)) => Some(best.max(rssi)),
                (best, rssi) => best.or(rssi),
            };
        }
        packet.reception_count = packet.receptions.len() as i64;
        packet.gateway_count = gateways.len() as i64;
        if !parsed.matches(&packet) {
            continue;
        }
        out.push(packet);
        if out.len() >= limit {
            break;
        }
    }
    // Newest first by when each packet was first heard.
    out.sort_by_key(|packet| std::cmp::Reverse(packet.id));
    Ok(out)
}

fn channels(connection: &Connection) -> Result<Vec<ChannelInfo>> {
    let mut statement = connection.prepare(
        "SELECT MIN(p.channel) AS channel,
                CASE WHEN p.channel_name <> '' THEN p.channel_name ELSE '' END AS name,
                CASE WHEN p.channel_name <> '' THEN p.channel_name
                     ELSE '#' || p.channel END AS channel_key
         FROM packets p
         GROUP BY channel_key
         ORDER BY name, channel",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(ChannelInfo {
            channel: row.get(0)?,
            name: row.get(1)?,
            role: 0,
            key: row.get(2)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    if out.is_empty() {
        let mut fallback = connection.prepare(
            "SELECT idx, COALESCE(name, ''), COALESCE(role, 0) FROM channels ORDER BY idx",
        )?;
        let rows = fallback.query_map([], |row| {
            let channel: i64 = row.get(0)?;
            let name: String = row.get(1)?;
            let key = if name.is_empty() {
                format!("#{channel}")
            } else {
                name.clone()
            };
            Ok(ChannelInfo {
                channel,
                name,
                role: row.get(2)?,
                key,
            })
        })?;
        for row in rows {
            out.push(row?);
        }
    }
    Ok(out)
}

fn count(connection: &Connection, sql: &str, params: impl rusqlite::Params) -> Result<i64> {
    Ok(connection.query_row(sql, params, |row| row.get(0))?)
}

fn hardware_name(value: Option<i64>) -> String {
    value
        .and_then(|value| i32::try_from(value).ok())
        .and_then(|value| pb::HardwareModel::try_from(value).ok())
        .map(|model| model.as_str_name().to_owned())
        .unwrap_or_else(|| "UNKNOWN".to_owned())
}

pub(crate) fn portnum_label(value: i64) -> String {
    let Ok(value) = i32::try_from(value) else {
        return format!("UNKNOWN[{value}]");
    };
    pb::PortNum::try_from(value)
        .map(|portnum| portnum.as_str_name().to_owned())
        .unwrap_or_else(|_| format!("UNKNOWN[{value}]"))
}

fn transport_label(value: i64) -> String {
    let Ok(value) = i32::try_from(value) else {
        return value.to_string();
    };
    pb::mesh_packet::TransportMechanism::try_from(value)
        .map(|transport| transport.as_str_name().to_owned())
        .unwrap_or_else(|_| format!("UNKNOWN[{value}]"))
}

const HOURLY_WINDOW_SECS: i64 = 3_600;

#[derive(Debug, Clone, Serialize)]
pub struct Stats {
    pub totals: Totals,
    pub packets_per_hour: f64,
    pub bytes_per_hour: f64,
    pub window_secs: i64,
    pub hourly: Vec<HourBucket>,
    pub portnums: Vec<CountBucket>,
    pub channels: Vec<ChannelCount>,
    pub transports: Vec<CountBucket>,
    pub top_nodes: Vec<NodeCount>,
    pub channel_list: Vec<ChannelInfo>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Totals {
    pub packets: i64,
    pub packets_24h: i64,
    pub messages: i64,
    pub messages_24h: i64,
    pub nodes: i64,
    pub raw_frames: i64,
    pub jencore_frames: i64,
    pub jenrnode_frames: i64,
    pub meshtastic_frames: i64,
    pub via_mqtt: i64,
    pub mqtt_source: i64,
    pub receptions: i64,
    pub multi_heard: i64,
    pub bytes: i64,
    pub decoded_packets: i64,
    pub opaque_packets: i64,
    pub pki_packets: i64,
    pub decrypted: i64,
}

/// Counts per time bucket split by one property per chart
/// (`/api/hourly-breakdown`).
#[derive(Debug, Clone, Serialize)]
pub struct HourlyBreakdown {
    /// 0 Meshtastic packets, 1 MeshCore frames, 2 Reticulum frames.
    pub kind: i64,
    pub unit: &'static str,
    /// Window covered: `start` to `end` (exclusive), in `step`-second buckets.
    pub start: i64,
    pub end: i64,
    pub step: i64,
    /// Start of each bucket, oldest first.
    pub slots: Vec<i64>,
    /// Packets or frames per bucket, every property together.
    pub totals: Vec<i64>,
    pub charts: Vec<BreakdownChart>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BreakdownChart {
    pub key: &'static str,
    pub title: String,
    pub note: String,
    pub total: i64,
    /// Drawn bottom to top; `counts` lines up with [`HourlyBreakdown::slots`].
    pub series: Vec<BreakdownSeries>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BreakdownSeries {
    pub label: String,
    pub total: i64,
    pub counts: Vec<i64>,
    /// The folded remainder of the smaller series.
    pub other: bool,
    #[serde(skip)]
    order: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HourBucket {
    pub hour_start: i64,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountBucket {
    pub key: i64,
    pub label: String,
    pub count: i64,
    pub percent: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChannelCount {
    pub channel: i64,
    pub name: String,
    /// Channel name, or `#index` for an unnamed one (see `/api/channel-nodes`).
    pub key: String,
    pub count: i64,
    pub bytes: i64,
    pub packets_per_hour: f64,
    pub bytes_per_hour: f64,
    pub percent: f64,
    /// Distinct senders on the channel.
    pub node_count: i64,
    /// Not filled in by the stats query; see [`Database::query_channel_nodes`].
    pub nodes: Vec<ChannelNodeCount>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChannelNodeCount {
    pub num: i64,
    pub name: String,
    pub count: i64,
    pub bytes: i64,
    pub percent: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeCount {
    pub num: i64,
    pub name: String,
    pub count: i64,
    pub percent: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChannelInfo {
    pub channel: i64,
    pub name: String,
    pub role: i64,
    pub key: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Message {
    pub id: i64,
    pub packet_id: i64,
    pub from_num: i64,
    pub sender: String,
    pub channel: i64,
    pub channel_name: String,
    pub text: String,
    pub rx_time: i64,
    pub rx_snr: Option<f64>,
    pub rx_rssi: Option<i64>,
    pub rx_frequency_error: Option<f64>,
    pub rx_coding_rate: Option<i64>,
    /// Nexus `rx_sf_tier`: spreading factor in the low nibble, TIER detector
    /// in the high nibble.
    pub rx_sf_tier: Option<i64>,
    pub hop_limit: Option<i64>,
    pub hop_start: Option<i64>,
    pub via_mqtt: bool,
    pub source: String,
    pub received_at: i64,
    pub reception_count: i64,
    pub gateway_count: i64,
    pub best_snr: Option<f64>,
    pub best_rssi: Option<i64>,
    pub relay_node: i64,
    pub decrypted: bool,
    /// `meshtastic` or `meshcore`.
    pub network: &'static str,
    /// Sender's own clock (MeshCore group text only).
    pub sent_at: Option<i64>,
    /// Every time the message was heard as a MeshCore frame, oldest first,
    /// with the path each copy took. Also set on a bridged Meshtastic copy.
    pub meshcore_receptions: Vec<MeshCoreReception>,
    /// Scope code of a region-scoped MeshCore message.
    pub region_code: Option<i64>,
    /// The configured region whose key produces `region_code`.
    pub region: Option<String>,
}

/// Nexus receive diagnostics of one copy of a MeshCore frame, serialized
/// with the same names Meshtastic receptions use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct RxDiagnostics {
    /// Frequency error in Hz.
    pub rx_frequency_error: Option<f64>,
    /// Raw coding rate (1-7); the displayed denominator is raw + 4.
    pub rx_coding_rate: Option<i64>,
    /// Spreading factor (low nibble) and TIER detector (high nibble).
    pub rx_sf_tier: Option<i64>,
}

impl RxDiagnostics {
    /// Read from three consecutive `frequency_error, coding_rate, sf_tier`
    /// columns starting at `first`.
    fn from_row(row: &rusqlite::Row<'_>, first: usize) -> rusqlite::Result<Self> {
        Ok(Self {
            rx_frequency_error: row.get(first)?,
            rx_coding_rate: row.get(first + 1)?,
            rx_sf_tier: row.get(first + 2)?,
        })
    }
}

/// One MeshCore frame carrying a chat message.
#[derive(Debug, Clone, Serialize)]
pub struct MeshCoreReception {
    pub received_at: i64,
    pub gateway_id: String,
    pub rx_snr: Option<f64>,
    pub rx_rssi: Option<i64>,
    #[serde(flatten)]
    pub diagnostics: RxDiagnostics,
    pub route_name: &'static str,
    pub path_hash_size: i64,
    /// Repeaters the frame passed, in order, with the nodes they match.
    pub path: Vec<HashMatch>,
}

/// Activity summary of one raw feed (MeshCore or Reticulum).
#[derive(Debug, Clone, Serialize)]
pub struct JrawStats {
    pub kind: i64,
    pub cards: Vec<StatCard>,
    pub hourly: Vec<HourBucket>,
    pub tables: Vec<StatTable>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatCard {
    pub label: String,
    pub value: f64,
    /// How to format `value`: `count`, `bytes` or `decimal`.
    pub unit: &'static str,
    pub sub: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatTable {
    pub title: String,
    /// What the counts cover (period, unit).
    pub note: String,
    pub rows: Vec<CountBucket>,
    /// Sum over every group, including those beyond `rows`.
    pub total: i64,
    /// Whether the breakdown is a share of a whole worth drawing as a pie.
    pub pie: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricStats {
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub avg: Option<f64>,
    pub stddev: Option<f64>,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelayStats {
    pub relay_node: i64,
    pub packets: i64,
    pub rssi: MetricStats,
    pub snr: MetricStats,
    pub frequency_error: MetricStats,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelaySample {
    pub relay_node: i64,
    pub received_at: i64,
    pub rx_rssi: Option<f64>,
    pub rx_snr: Option<f64>,
    pub rx_frequency_error: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Reception {
    pub id: i64,
    pub packet_id: i64,
    pub from_num: i64,
    pub to_num: i64,
    pub relay_node: i64,
    pub channel: i64,
    pub receiver: String,
    pub source: String,
    pub via_mqtt: bool,
    pub rx_time: i64,
    pub rx_snr: Option<f64>,
    pub rx_rssi: Option<i64>,
    pub rx_frequency_error: Option<f64>,
    pub rx_coding_rate: Option<i64>,
    pub rx_sf_tier: Option<i64>,
    pub hop_limit: Option<i64>,
    pub hop_start: Option<i64>,
    pub received_at: i64,
    pub channel_name: String,
    pub decrypted: bool,
}

/// Which receiver heard which of the newest packets (`/api/reception-matrix`).
#[derive(Debug, Clone, Serialize)]
pub struct ReceptionMatrix {
    pub receivers: Vec<MatrixReceiver>,
    /// Newest first.
    pub packets: Vec<MatrixPacket>,
}

/// One matrix column: a receiver as seen through one source.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MatrixReceiver {
    pub receiver: String,
    pub source: String,
    /// How many of the packets shown it heard (its own packets excluded).
    pub packets: i64,
}

/// One matrix row. Meshtastic rows fill the packet fields; MeshCore and
/// Reticulum rows (`network`) describe themselves with the `*_label` fields
/// instead and use the first copy's `raw_frames` id as `packet_id`.
#[derive(Debug, Clone, Serialize)]
pub struct MatrixPacket {
    /// `meshtastic`, `meshcore` or `reticulum`.
    pub network: &'static str,
    /// Sender name or hash (MeshCore, Reticulum).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_label: Option<String>,
    /// Payload type (MeshCore) or packet type and context (Reticulum).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_label: Option<String>,
    /// Group channel (MeshCore), or its hash when no key opens it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_label: Option<String>,
    /// Destination hash (Reticulum).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// Identity shared by every copy (MeshCore, Reticulum), hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet_hash: Option<String>,
    pub packet_id: i64,
    pub from_num: i64,
    pub to_num: i64,
    pub portnum: Option<i64>,
    pub portnum_name: Option<String>,
    pub channel: i64,
    pub channel_name: String,
    pub decrypted: bool,
    /// When the first copy arrived from any receiver.
    pub received_at: i64,
    /// One per receiver that heard it, in the order they first heard it.
    pub cells: Vec<MatrixCell>,
}

/// The first copy of a packet one receiver heard, plus its copy count.
#[derive(Debug, Clone, Serialize)]
pub struct MatrixCell {
    pub receiver: String,
    pub source: String,
    pub copies: i64,
    pub received_at: i64,
    pub rx_time: i64,
    pub rx_snr: Option<f64>,
    pub rx_rssi: Option<i64>,
    #[serde(flatten)]
    pub diagnostics: RxDiagnostics,
    pub hop_start: Option<i64>,
    pub hop_limit: Option<i64>,
    /// Last byte of the Meshtastic node that relayed this copy (0: none).
    pub relay_node: i64,
    pub via_mqtt: bool,
    /// Hops this copy travelled (MeshCore path length, Reticulum hops byte).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hops: Option<i64>,
    /// The MeshCore node that transmitted this copy, when the frame tells.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_hop: Option<LastHopMatch>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MqttGateway {
    pub receiver: String,
    pub num: Option<i64>,
    pub node_id: Option<String>,
    pub long_name: Option<String>,
    pub short_name: Option<String>,
    pub hardware: String,
    pub packets: i64,
    pub last_heard: i64,
}

#[derive(Debug, Clone, Default)]
pub struct PacketFilter {
    pub portnum: Option<i64>,
    pub gateway: Option<String>,
    pub channel: Option<String>,
    pub source: Option<String>,
    pub decrypted: Option<bool>,
    /// `yes`, `no`, `unset` or `unknown` (encrypted).
    pub ok_to_mqtt: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PacketListEntry {
    pub id: i64,
    pub packet_id: i64,
    pub from_num: i64,
    pub from_name: String,
    pub to_num: i64,
    pub to_name: String,
    pub relay_node: i64,
    pub channel: i64,
    pub channel_name: String,
    pub portnum: Option<i64>,
    pub portnum_name: String,
    pub contents: String,
    pub bytes: i64,
    pub transport: i64,
    pub transport_name: String,
    pub via_mqtt: bool,
    pub source: String,
    pub decrypted: bool,
    pub rx_time: i64,
    pub rx_snr: Option<f64>,
    pub rx_rssi: Option<i64>,
    pub received_at: i64,
    pub reception_count: i64,
    pub gateway_count: i64,
    pub gateways: String,
    /// The sender's OK to MQTT flag: `yes`, `no`, `unset` (no bitfield) or
    /// null when the packet stayed encrypted.
    pub ok_to_mqtt: Option<&'static str>,
    /// Nodes that relayed it, as announced over UDP (`!id`, or the IP address
    /// of a sender not identified yet), comma separated.
    pub relayed_by: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeName {
    pub num: i64,
    pub node_id: Option<String>,
    pub long_name: Option<String>,
    pub short_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JrawNode {
    pub kind: i64,
    pub kind_name: String,
    pub node_hash: String,
    pub name: Option<String>,
    pub node_type: Option<i64>,
    pub public_key: Option<String>,
    pub first_heard: i64,
    pub last_heard: i64,
    pub frames: i64,
    pub gateway: i64,
    pub gateway_id: String,
    pub gateway_name: String,
    /// Advertised position in degrees (MeshCore adverts only).
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// SF/TIER of the last advert heard directly (empty path) from the node.
    pub sf_tier: Option<i64>,
    /// Destination type a Reticulum announce named, as a label.
    pub app: Option<&'static str>,
    /// Full Reticulum destination name, e.g. `lxmf.delivery`.
    pub aspect: Option<String>,
    /// Reticulum announces RNS would reject (bad signature or hash).
    pub bad_announces: i64,
    /// FEAT1/FEAT2 of the node's latest MeshCore advert, as sent.
    pub advert_feat1: Option<i64>,
    pub advert_feat2: Option<i64>,
    /// Firmware FEAT2 names (`ZephCore 1.19.1`, `OxiMesh 0.2.0`,
    /// `Nexus build 302`), when it is a known tag.
    pub firmware: Option<String>,
    /// How that FEAT2 decodes (`'Z' · 0x99 = minor 19, patch 1`).
    pub feat2_decoded: Option<String>,
    /// What the node's signed adverts say over time (MeshCore only).
    pub advert: Option<AdvertStats>,
}

/// What a MeshCore node's adverts (only those with a valid signature) say
/// over time. Kept as running counts: the raw frames behind them expire.
#[derive(Debug, Clone, Serialize)]
pub struct AdvertStats {
    /// The node's own clock in its newest advert (Unix seconds).
    pub sent_at: Option<i64>,
    /// When that advert was first heard.
    pub heard_at: Option<i64>,
    /// `sent_at - heard_at`: how far the node's clock is off (seconds).
    pub clock_offset: Option<i64>,
    /// Distinct adverts heard (copies of one advert count once).
    pub count: i64,
    /// Average time between them, in seconds.
    pub interval: Option<i64>,
    /// Fewest hops any copy took to reach a gateway (0 = heard directly).
    pub min_hops: Option<i64>,
    /// Path hash size (bytes) of the node's newest flood advert.
    pub hash_size: Option<i64>,
    /// Region scope code of the newest advert, and its configured name.
    pub region_code: Option<i64>,
    pub region: Option<String>,
    #[serde(skip)]
    frame_id: Option<i64>,
    /// The newest advert filled all 32 bytes of app data: a long name was
    /// cut by the sender.
    pub name_cut: bool,
    /// Late copies of an advert older than the node's newest one.
    pub stale: i64,
    /// New adverts whose clock was behind the previous one.
    pub clock_backsteps: i64,
    /// Adverts whose position differed from the one before.
    pub position_changes: i64,
}

/// The label and decoding of a FEAT2 value that is a known firmware tag.
fn firmware_tag(feat2: Option<i64>) -> Option<(String, String)> {
    let feat2 = u16::try_from(feat2?).ok()?;
    FirmwareTag::from_feat2(feat2).map(|tag| (tag.label(), tag.explain(feat2)))
}

#[derive(Debug, Clone, Serialize)]
pub struct PacketFilterOption {
    pub value: String,
    pub label: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct PacketFilterOptions {
    pub portnums: Vec<PacketFilterOption>,
    pub gateways: Vec<PacketFilterOption>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectNode {
    pub num: i64,
    pub node_id: Option<String>,
    pub long_name: Option<String>,
    pub short_name: Option<String>,
    pub hardware: String,
    pub role: Option<i64>,
    pub snr: Option<f64>,
    pub rssi: Option<i64>,
    pub packets: i64,
    pub last_heard: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Traceroute {
    pub id: i64,
    pub packet_id: i64,
    pub from_num: i64,
    pub to_num: i64,
    pub channel: i64,
    pub request_id: i64,
    pub rx_time: i64,
    pub route: Vec<u32>,
    pub snr_towards: Vec<i32>,
    pub route_back: Vec<u32>,
    pub snr_back: Vec<i32>,
    pub source: String,
    pub receiver: Option<String>,
    pub received_at: i64,
    pub decrypted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PacketRow {
    pub id: i64,
    pub packet_id: i64,
    pub from_num: i64,
    pub to_num: i64,
    pub relay_node: i64,
    pub channel: i64,
    pub channel_name: String,
    pub portnum: Option<i64>,
    pub portnum_name: String,
    pub bytes: i64,
    pub transport: i64,
    pub transport_name: String,
    pub rx_time: i64,
    pub rx_snr: Option<f64>,
    pub rx_rssi: Option<i64>,
    pub via_mqtt: bool,
    pub source: String,
    pub received_at: i64,
    pub decrypted: bool,
    pub hop_start: Option<i64>,
    pub hop_limit: Option<i64>,
    /// Message text for text packets, empty otherwise.
    pub contents: String,
    /// See [`PacketListEntry::ok_to_mqtt`].
    pub ok_to_mqtt: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Node {
    pub num: i64,
    pub node_id: Option<String>,
    pub long_name: Option<String>,
    pub short_name: Option<String>,
    pub hw_model: Option<i64>,
    pub hardware: String,
    pub role: Option<i64>,
    pub last_heard: i64,
    pub snr: Option<f64>,
    pub hops_away: Option<i64>,
    pub via_mqtt: bool,
    pub battery_level: Option<i64>,
    pub voltage: Option<f64>,
    pub channel_utilization: Option<f64>,
    pub air_util_tx: Option<f64>,
    pub latitude_i: Option<i64>,
    pub longitude_i: Option<i64>,
    pub altitude: Option<i64>,
    pub public_key: Option<String>,
    /// The NodeNum Meshtastic 2.8+ gives this public key (crc32 of it).
    pub key_num: Option<i64>,
    /// `2.8` when the NodeNum is crc32(public key), `legacy` when it is not
    /// (older firmware took it from the MAC), `unknown` without a key.
    pub id_kind: &'static str,
    /// Other NodeNums heard with the same public key (left out when none).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub key_twins: Vec<i64>,
    /// The key is used by NodeNums that are not one node's old and 2.8+
    /// numbers: copied keys (left out when false).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub key_shared: bool,
    pub updated_at: i64,
    pub source: String,
    pub channel: Option<i64>,
    pub channel_name: String,
    pub hop_start: Option<i64>,
    pub hop_limit: Option<i64>,
    pub gateways: String,
    /// SF/TIER (`rx_sf_tier` layout) of the last packet heard directly from
    /// this node, and when; relayed copies carry the relay's SF instead.
    pub sf_tier: Option<i64>,
    pub sf_heard_at: Option<i64>,
    /// The node's OK to MQTT setting, from the last packet it sent that
    /// carries the flag (NodeInfo replies excepted); left out when unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok_to_mqtt: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok_to_mqtt_at: Option<i64>,
    /// How often that setting changed between packets (left out when 0).
    #[serde(skip_serializing_if = "is_zero")]
    pub ok_to_mqtt_changes: i64,
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct RawFrame {
    pub id: i64,
    pub kind: i64,
    pub kind_name: String,
    pub source: String,
    pub gateway: i64,
    pub gateway_id: String,
    pub sequence: i64,
    pub channel: i64,
    pub rx_time: i64,
    pub rx_rssi: Option<i64>,
    pub rx_snr: Option<f64>,
    pub frequency_error: Option<f64>,
    pub coding_rate: Option<i64>,
    /// Nexus `rx_sf_tier` of the JRAW chunk that carried the frame.
    pub sf_tier: Option<i64>,
    pub frame_len: i64,
    pub frame_hex: String,
    pub route_type: Option<i64>,
    pub route_name: Option<String>,
    pub payload_type: Option<i64>,
    pub payload_name: Option<String>,
    pub path_hex: Option<String>,
    pub path_hash_size: Option<i64>,
    pub payload_text: Option<String>,
    pub node_type: Option<i64>,
    pub sender_hash: Option<String>,
    pub destination_hash: Option<String>,
    pub channel_hash: Option<i64>,
    pub node_name: Option<String>,
    pub public_key: Option<String>,
    pub received_at: i64,
    pub decrypted: bool,
    /// MeshCore path entries in on-air order, with the repeaters they match.
    pub path: Vec<HashMatch>,
    pub sender: Option<HashMatch>,
    pub destination: Option<HashMatch>,
    /// Scope code of a region-scoped (transport) frame.
    pub region_code: Option<i64>,
    /// The configured region whose key produces `region_code`.
    pub region: Option<String>,
    /// Channel whose key decrypted this frame.
    pub channel_name: Option<String>,
    /// Known channels sharing the frame's hash when none of them decrypted it.
    pub channel_candidates: Vec<String>,
    /// Sender's own clock for adverts and decrypted group text.
    pub sent_at: Option<i64>,
    pub trace_tag: Option<i64>,
    /// Requested route of a TRACE frame with the SNR each hop recorded.
    pub trace: Vec<TraceHop>,
    /// Position carried by an advert, in degrees, exactly as sent.
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// The advert's reserved FEAT1/FEAT2 fields, as sent.
    pub advert_feat1: Option<i64>,
    pub advert_feat2: Option<i64>,
    /// Whether a MeshCore advert's signature checks out.
    pub advert_signature: Option<bool>,
    /// Firmware FEAT2 names, and how it decodes ([`JrawNode::firmware`]).
    pub firmware: Option<String>,
    pub feat2_decoded: Option<String>,
    /// MeshCore packet identity shared by every copy (hex).
    pub packet_hash: Option<String>,
    /// The node that transmitted this copy, when the frame tells.
    pub last_hop: Option<LastHopMatch>,
    /// Every copy heard, oldest first (grouped MeshCore listing only).
    pub receptions: Vec<FrameReception>,
    pub reception_count: i64,
    pub gateway_count: i64,
    pub best_snr: Option<f64>,
    pub best_rssi: Option<i64>,
    /// What a Reticulum announce says about its destination.
    pub announce: Option<ReticulumAnnounce>,
}

/// The node a MeshCore copy was heard from.
#[derive(Debug, Clone, Serialize)]
pub struct LastHopMatch {
    pub node: HashMatch,
    /// `repeater` (last hop of the path) or `sender` (heard with no repeater).
    pub via: &'static str,
}

/// One copy of a MeshCore packet.
#[derive(Debug, Clone, Serialize)]
pub struct FrameReception {
    pub id: i64,
    pub received_at: i64,
    /// The gateway's own clock when it heard this copy.
    pub rx_time: i64,
    pub gateway_id: String,
    pub source: String,
    pub rx_snr: Option<f64>,
    pub rx_rssi: Option<i64>,
    #[serde(flatten)]
    pub diagnostics: RxDiagnostics,
    pub route_name: Option<String>,
    pub path_hash_size: Option<i64>,
    pub path: Vec<HashMatch>,
    pub trace: Vec<TraceHop>,
    pub last_hop: Option<LastHopMatch>,
}

/// A MeshCore TRACE packet or node discovery round.
#[derive(Debug, Clone, Serialize)]
pub struct MeshCoreTraceEntry {
    /// `trace` or `discover`.
    pub kind: &'static str,
    pub tag: String,
    pub first_heard: i64,
    pub last_heard: i64,
    /// Requested route of a trace.
    pub route: Vec<HashMatch>,
    /// Bytes per route hash of a trace.
    pub hash_width: Option<i64>,
    /// Every copy of a trace heard, oldest first.
    pub copies: Vec<TraceCopy>,
    /// Discovery requests heard (normally one).
    pub requests: Vec<DiscoverRequest>,
    /// Discovery answers heard, oldest first.
    pub responses: Vec<DiscoverResponse>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TraceCopy {
    pub received_at: i64,
    pub gateway_id: String,
    pub rx_snr: Option<f64>,
    pub rx_rssi: Option<i64>,
    #[serde(flatten)]
    pub diagnostics: RxDiagnostics,
    /// SNR in dB each hop measured so far, in route order.
    pub snrs: Vec<f64>,
    pub last_hop: Option<LastHopMatch>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoverRequest {
    pub received_at: i64,
    pub gateway_id: String,
    pub rx_snr: Option<f64>,
    pub rx_rssi: Option<i64>,
    #[serde(flatten)]
    pub diagnostics: RxDiagnostics,
    /// Node types asked for, as a bit set (`1 << type`).
    pub filter: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoverResponse {
    pub received_at: i64,
    pub gateway_id: String,
    pub rx_snr: Option<f64>,
    pub rx_rssi: Option<i64>,
    #[serde(flatten)]
    pub diagnostics: RxDiagnostics,
    /// The answering node, matched by its public key.
    pub node: Option<HashMatch>,
    pub node_type: Option<i64>,
    /// SNR in dB at which the answering node heard the request.
    pub snr_at_node: Option<f64>,
    /// The answer carried only an 8-byte key prefix.
    pub prefix_only: bool,
}

/// Last hops one gateway hears MeshCore frames from.
#[derive(Debug, Clone, Serialize)]
pub struct MeshCoreRelayStats {
    /// Frames examined (the gateway's newest).
    pub frames: i64,
    /// Frames whose last hop the frame does not tell.
    pub unattributed: i64,
    /// Receive time of the oldest frame examined.
    pub since: Option<i64>,
    pub relays: Vec<MeshCoreRelay>,
    pub series: Vec<MeshCoreRelaySample>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MeshCoreRelay {
    pub key: String,
    /// `repeater` or `sender` (heard with no repeater in between).
    pub via: &'static str,
    pub node: HashMatch,
    pub frames: i64,
    pub rssi: MetricStats,
    pub snr: MetricStats,
    pub frequency_error: MetricStats,
}

#[derive(Debug, Clone, Serialize)]
pub struct MeshCoreRelaySample {
    pub key: String,
    pub received_at: i64,
    pub rx_rssi: Option<f64>,
    pub rx_snr: Option<f64>,
    pub rx_frequency_error: Option<f64>,
}

/// A short node hash and the known nodes it could belong to.
#[derive(Debug, Clone, Serialize)]
pub struct HashMatch {
    pub hash: String,
    /// Up to four matching node names, most recently heard first.
    pub names: Vec<String>,
    /// How many known nodes match; above one the hash is ambiguous.
    pub candidates: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct TraceHop {
    pub node: HashMatch,
    /// SNR in dB this hop measured; absent while the trace has not reached it.
    pub snr: Option<f64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use muxtastic_core::raw_tunnel::RawTunnelSource;

    fn database() -> Arc<Database> {
        let (db, _rx) = Database::open(":memory:").expect("open in-memory db");
        db
    }

    fn text_packet(id: u32, from: u32, channel: u32, text: &str) -> pb::FromRadio {
        let data = pb::Data {
            portnum: pb::PortNum::TextMessageApp as i32,
            payload: text.as_bytes().to_vec(),
            ..Default::default()
        };
        let packet = pb::MeshPacket {
            id,
            from,
            to: 0xFFFF_FFFF,
            relay_node: 0xABCD_0002,
            channel,
            rx_time: 100,
            rx_snr: 6.5,
            rx_rssi: -70,
            hop_limit: 2,
            hop_start: 3,
            transport_mechanism: pb::mesh_packet::TransportMechanism::TransportLora as i32,
            payload_variant: Some(pb::mesh_packet::PayloadVariant::Decoded(data)),
            ..Default::default()
        };
        pb::FromRadio {
            id: 0,
            payload_variant: Some(from_radio::PayloadVariant::Packet(packet)),
        }
    }

    fn write(frame: pb::FromRadio, source: DbSource) -> DbWrite {
        DbWrite::Frame {
            frame: Box::new(frame),
            diagnostics: None,
            source,
            receiver: None,
            channel_name: None,
        }
    }

    fn write_with_diagnostics(
        frame: pb::FromRadio,
        diagnostics: NexusDiagnostics,
        source: DbSource,
    ) -> DbWrite {
        DbWrite::Frame {
            frame: Box::new(frame),
            diagnostics: Some(diagnostics),
            source,
            receiver: None,
            channel_name: None,
        }
    }

    fn write_reception(
        frame: pb::FromRadio,
        diagnostics: Option<NexusDiagnostics>,
        source: DbSource,
        receiver: &str,
    ) -> DbWrite {
        DbWrite::Frame {
            frame: Box::new(frame),
            diagnostics,
            source,
            receiver: Some(receiver.to_owned()),
            channel_name: None,
        }
    }

    #[test]
    fn records_messages_nodes_and_channels() {
        let db = database();
        let channel = pb::Channel {
            index: 0,
            role: pb::channel::Role::Primary as i32,
            settings: Some(pb::ChannelSettings {
                name: "LongFast".into(),
                uplink_enabled: true,
                ..Default::default()
            }),
        };
        db.apply(write(
            pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::Channel(channel)),
            },
            DbSource::Physical,
        ))
        .unwrap();

        let user = pb::User {
            id: "!0000002a".into(),
            long_name: "Alice".into(),
            short_name: "ALI".into(),
            hw_model: 4,
            role: pb::config::device_config::Role::Client as i32,
            ..Default::default()
        };
        let node = pb::NodeInfo {
            num: 42,
            user: Some(user),
            last_heard: 99,
            snr: 7.0,
            hops_away: Some(1),
            ..Default::default()
        };
        db.apply(write(
            pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::NodeInfo(node)),
            },
            DbSource::Physical,
        ))
        .unwrap();

        db.apply(write(text_packet(10, 42, 0, "hello"), DbSource::Physical))
            .unwrap();
        db.apply(write(text_packet(10, 42, 0, "hello"), DbSource::Physical))
            .unwrap();

        let stats = db.query_stats().unwrap();
        assert_eq!(stats.totals.packets, 1);
        assert_eq!(stats.totals.messages, 1); // duplicate packet deduped
        assert_eq!(stats.totals.nodes, 1);
        assert_eq!(stats.totals.bytes, 5);
        assert!(stats.packets_per_hour > 0.0);
        assert!(stats.bytes_per_hour > 0.0);
        assert_eq!(stats.channels[0].bytes, 5);
        assert_eq!(stats.channels[0].percent, 100.0);
        let nodes = db.query_channel_nodes(&stats.channels[0].key).unwrap();
        assert_eq!(nodes[0].name, "Alice");
        assert_eq!(nodes[0].percent, 100.0);
        assert_eq!(stats.top_nodes[0].percent, 100.0);
        assert_eq!(stats.channel_list[0].name, "LongFast");

        let messages = db.query_messages(None, 50).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].text, "hello");
        assert_eq!(messages[0].sender, "Alice");
        assert_eq!(messages[0].channel_name, "LongFast");
        assert_eq!(messages[0].source, "physical");
        assert_eq!(messages[0].relay_node, 0xABCD_0002);
        assert_eq!(stats.totals.mqtt_source, 0);
        assert!(db.query_messages(Some("#1"), 50).unwrap().is_empty());

        let nodes = db.query_nodes().unwrap();
        assert_eq!(nodes[0].long_name.as_deref(), Some("Alice"));
        assert_eq!(nodes[0].hops_away, Some(1));
    }

    #[test]
    fn decrypts_an_extra_channel_packet_before_storing_it() {
        let channel = ExtraChannel::parse("*", "AQ==").expect("extra channel");
        let (db, _rx) =
            Database::open_with_channels(":memory:", vec![channel]).expect("open in-memory db");
        let packet = pb::MeshPacket {
            id: 0x0506_0708,
            from: 0x1122_3344,
            to: 0xFFFF_FFFF,
            channel: 0x99,
            transport_mechanism: pb::mesh_packet::TransportMechanism::TransportLora as i32,
            payload_variant: Some(pb::mesh_packet::PayloadVariant::Encrypted(vec![
                0x4f, 0x19, 0xcd, 0xee, 0x8d, 0x6f,
            ])),
            ..Default::default()
        };
        db.apply(write_reception(
            pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::Packet(packet)),
            },
            None,
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();

        let messages = db.query_messages(None, 10).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].text, "hi");
        assert_eq!(messages[0].channel_name, "*-0x01");
        assert!(messages[0].decrypted);

        let receptions = db.query_receptions(0x1122_3344, 0x0506_0708).unwrap();
        assert_eq!(receptions.len(), 1);
        assert!(receptions[0].decrypted);

        let raw = db.query_raw_frames(Some(3), 10).unwrap();
        assert_eq!(raw.len(), 1);
        assert!(raw[0].decrypted);
        assert_eq!(db.query_stats().unwrap().totals.decrypted, 1);
    }

    /// "hi" from 0x11223344 on a default-key channel, relayed over UDP by a
    /// node ending in 0xbb that heard it over LoRa.
    fn udp_relay(sender_num: Option<u32>, local: bool) -> crate::udp_db::UdpPacket {
        crate::udp_db::UdpPacket {
            packet: pb::MeshPacket {
                id: 0x0506_0708,
                from: 0x1122_3344,
                to: 0xFFFF_FFFF,
                channel: 0x99,
                hop_start: 5,
                hop_limit: 4,
                relay_node: 0xBB,
                rx_rssi: -80,
                rx_snr: 9.5,
                transport_mechanism: pb::mesh_packet::TransportMechanism::TransportLora as i32,
                payload_variant: Some(pb::mesh_packet::PayloadVariant::Encrypted(vec![
                    0x4f, 0x19, 0xcd, 0xee, 0x8d, 0x6f,
                ])),
                ..Default::default()
            },
            diagnostics: None,
            sender_ip: "192.0.2.2".to_owned(),
            sender_num,
            own: false,
            local,
            learned: false,
        }
    }

    fn udp_database() -> Arc<Database> {
        let channel = ExtraChannel::parse("*", "AQ==").expect("extra channel");
        Database::open_with_channels(":memory:", vec![channel])
            .expect("open in-memory db")
            .0
    }

    #[test]
    fn a_udp_relay_is_a_reception_of_the_node_that_sent_it() {
        let db = udp_database();
        let bravo = 0x2222_22BB;
        db.apply(DbWrite::Udp(Box::new(udp_relay(Some(bravo), false))))
            .unwrap();

        assert_eq!(db.query_messages(None, 10).unwrap()[0].text, "hi");
        let receptions = db.query_receptions(0x1122_3344, 0x0506_0708).unwrap();
        assert_eq!(receptions.len(), 1);
        assert_eq!(receptions[0].source, "udp");
        assert_eq!(receptions[0].receiver, "!222222bb");
        assert_eq!(receptions[0].rx_rssi, Some(-80));
        // Not its own byte: who the relay heard is unknown.
        assert_eq!(receptions[0].relay_node, 0);
        assert!(db.query_direct_nodes("!222222bb", 10).unwrap().is_empty());

        let packets = db.query_packets(&PacketFilter::default()).unwrap();
        assert_eq!(packets[0].relayed_by, "!222222bb");
        let udp = db.query_udp(10).unwrap();
        assert_eq!(udp.transmissions[0].relay_node, 0xBB);
        assert_eq!(udp.transmissions[0].portnum_name, packets[0].portnum_name);
        assert_eq!((udp.senders[0].relayed, udp.senders[0].own), (1, 0));
    }

    #[test]
    fn a_udp_relay_by_a_connected_node_adds_no_second_reception() {
        let db = udp_database();
        let udp = udp_relay(Some(0x2222_22BB), true);
        // The same reception, as the node's own connection reports it.
        let heard = pb::MeshPacket {
            hop_limit: 5,
            relay_node: 0x44,
            ..udp.packet.clone()
        };
        db.apply(write_reception(
            pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::Packet(heard)),
            },
            None,
            DbSource::Physical,
            "!222222bb",
        ))
        .unwrap();
        db.apply(DbWrite::Udp(Box::new(udp))).unwrap();

        let packets = db.query_packets(&PacketFilter::default()).unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].reception_count, 1);
        assert_eq!(packets[0].source, "physical");
        assert_eq!(packets[0].relayed_by, "!222222bb");
        assert_eq!(db.query_raw_frames(Some(3), 10).unwrap().len(), 1);
    }

    #[test]
    fn an_unidentified_udp_sender_is_named_once_known() {
        let db = udp_database();
        db.apply(DbWrite::Udp(Box::new(udp_relay(None, false))))
            .unwrap();
        // The packet is kept, but nobody is credited with hearing it.
        assert!(db
            .query_receptions(0x1122_3344, 0x0506_0708)
            .unwrap()
            .is_empty());
        assert_eq!(db.query_raw_frames(Some(3), 10).unwrap()[0].gateway, 0);
        let filter = PacketFilter {
            limit: 10,
            ..PacketFilter::default()
        };
        let relayed_by = || {
            let packets = db.query_packets(&filter).unwrap();
            let relay = packets.iter().find(|p| p.from_num == 0x1122_3344).unwrap();
            relay.relayed_by.clone()
        };
        assert_eq!(relayed_by(), "192.0.2.2");

        let mut own = udp_relay(Some(0x2222_22BB), false);
        own.packet.from = 0x2222_22BB;
        own.packet.id = 9;
        own.packet.hop_limit = 5;
        own.packet.transport_mechanism = 0;
        own.own = true;
        own.learned = true;
        db.apply(DbWrite::Udp(Box::new(own))).unwrap();
        assert_eq!(relayed_by(), "!222222bb");
        // Its own packet is listed, but it neither received nor relayed it.
        let packets = db.query_packets(&filter).unwrap();
        let own = packets.iter().find(|p| p.packet_id == 9).unwrap();
        assert_eq!((own.reception_count, own.relayed_by.as_str()), (0, ""));
        let udp = db.query_udp(10).unwrap();
        assert_eq!(udp.senders.len(), 1);
        assert_eq!((udp.senders[0].relayed, udp.senders[0].own), (1, 1));
        // Remembered across restarts.
        assert_eq!(
            db.known_udp_senders().unwrap(),
            [("192.0.2.2".to_owned(), 0x2222_22BB)]
        );
        // No RSSI for what was not heard over the air.
        assert_eq!(udp.transmissions[0].rx_rssi, None);
    }

    #[test]
    fn records_ingestion_source_without_touching_via_mqtt() {
        let db = database();
        db.apply(write(text_packet(21, 42, 0, "from broker"), DbSource::Mqtt))
            .unwrap();

        let messages = db.query_messages(None, 10).unwrap();
        assert_eq!(messages[0].source, "mqtt");
        assert!(!messages[0].via_mqtt);
        let stats = db.query_stats().unwrap();
        assert_eq!(stats.totals.mqtt_source, 1);
        assert_eq!(stats.totals.via_mqtt, 0);
    }

    fn with_snr(mut frame: pb::FromRadio, snr: f32) -> pb::FromRadio {
        if let Some(from_radio::PayloadVariant::Packet(packet)) = &mut frame.payload_variant {
            packet.rx_snr = snr;
        }
        frame
    }

    fn with_transport(
        mut frame: pb::FromRadio,
        transport: pb::mesh_packet::TransportMechanism,
    ) -> pb::FromRadio {
        if let Some(from_radio::PayloadVariant::Packet(packet)) = &mut frame.payload_variant {
            packet.transport_mechanism = transport as i32;
        }
        frame
    }

    fn with_hops(mut frame: pb::FromRadio, hop_start: u32, hop_limit: u32) -> pb::FromRadio {
        if let Some(from_radio::PayloadVariant::Packet(packet)) = &mut frame.payload_variant {
            packet.hop_start = hop_start;
            packet.hop_limit = hop_limit;
        }
        frame
    }

    fn sf(sf_tier: u8) -> Option<NexusDiagnostics> {
        Some(NexusDiagnostics {
            frequency_error: None,
            coding_rate: None,
            sf_tier: Some(sf_tier),
        })
    }

    #[test]
    fn node_sf_comes_only_from_direct_receptions() {
        let db = database();
        // A relayed copy (1 of 3 hops used) carries the relay's SF: ignored.
        db.apply(write_reception(
            text_packet(1, 42, 0, "relayed"),
            sf(0x0C),
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();
        let node = |db: &Database| {
            db.query_nodes()
                .unwrap()
                .into_iter()
                .find(|node| node.num == 42)
        };
        db.apply(write(
            pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::NodeInfo(pb::NodeInfo {
                    num: 42,
                    last_heard: 99,
                    ..Default::default()
                })),
            },
            DbSource::Physical,
        ))
        .unwrap();
        assert_eq!(node(&db).unwrap().sf_tier, None);

        // Heard directly: the SF is the node's own.
        db.apply(write_reception(
            with_hops(text_packet(2, 42, 0, "direct"), 3, 3),
            sf(0x29),
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();
        let direct = node(&db).unwrap();
        assert_eq!(direct.sf_tier, Some(0x29));
        assert!(direct.sf_heard_at.is_some());

        // A later relayed copy does not overwrite it.
        db.apply(write_reception(
            text_packet(3, 42, 0, "relayed again"),
            sf(0x07),
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();
        assert_eq!(node(&db).unwrap().sf_tier, Some(0x29));
    }

    #[test]
    fn migration_v19_fills_node_sf_from_stored_receptions() {
        let connection = Connection::open_in_memory().unwrap();
        init_schema(&connection).unwrap();
        connection
            .execute_batch(
                "INSERT INTO packet_receptions
                    (packet_id, from_num, to_num, channel, receiver, source, via_mqtt,
                     rx_time, rx_sf_tier, hop_limit, hop_start, received_at)
                 VALUES
                    (1, 42, 0, 0, '!1', 'physical', 0, 100, 0x0B, 3, 3, 100),
                    (2, 42, 0, 0, '!1', 'physical', 0, 100, 0x29, 3, 3, 200),
                    (3, 42, 0, 0, '!1', 'physical', 0, 100, 0x07, 2, 3, 300),
                    (4, 43, 0, 0, '!1', 'physical', 0, 100, 0x07, 1, 3, 300);
                 DELETE FROM node_sf;
                 PRAGMA user_version = 18;",
            )
            .unwrap();
        init_schema(&connection).unwrap();
        let rows: Vec<(i64, i64, i64)> = connection
            .prepare("SELECT num, sf_tier, heard_at FROM node_sf ORDER BY num")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        // Node 42's newest direct reception wins; node 43 was only relayed.
        assert_eq!(rows, vec![(42, 0x29, 200)]);
    }

    #[test]
    fn meshcore_node_sf_comes_only_from_direct_adverts() {
        let db = database();
        let with_sf = |write: DbWrite, value: u8| match write {
            DbWrite::Raw(mut raw) => {
                raw.sf_tier = Some(value);
                DbWrite::Raw(raw)
            }
            other => other,
        };
        // Relayed once: path length 1, one hash byte.
        let mut relayed = meshcore_advert([0x20, 0x0f], 2, "Rep One");
        relayed[1] = 0x01;
        relayed.insert(2, 0xAB);
        db.apply(with_sf(meshcore_raw(relayed), 0x0C)).unwrap();
        let nodes = db.query_jraw_nodes(Some(1), 10).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].sf_tier, None);

        db.apply(with_sf(
            meshcore_raw(meshcore_advert([0x20, 0x0f], 2, "Rep One")),
            0x08,
        ))
        .unwrap();
        let nodes = db.query_jraw_nodes(Some(1), 10).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].sf_tier, Some(0x08));
    }

    #[test]
    fn reception_matrix_keeps_the_first_copy_per_receiver() {
        let db = database();
        let reception = |id, snr, source, receiver: &str| {
            write_reception(
                with_snr(text_packet(id, 42, 0, "m"), snr),
                sf(0x0B),
                source,
                receiver,
            )
        };
        db.apply(reception(1, 4.0, DbSource::Physical, "!00000001"))
            .unwrap();
        db.apply(reception(1, 9.0, DbSource::Physical, "!00000001"))
            .unwrap();
        db.apply(reception(1, -3.0, DbSource::Mqtt, "!00000002"))
            .unwrap();
        db.apply(reception(2, 1.0, DbSource::Mqtt, "!00000002"))
            .unwrap();
        // Node 42 reporting its own packet: a cell, but not counted as heard.
        db.apply(reception(2, 0.0, DbSource::Physical, "!0000002a"))
            .unwrap();

        let matrix = db
            .query_reception_matrix(MatrixNetworks::default(), 10)
            .unwrap();
        assert_eq!(
            matrix.receivers,
            vec![
                MatrixReceiver {
                    receiver: "!00000001".to_owned(),
                    source: "physical".to_owned(),
                    packets: 1,
                },
                MatrixReceiver {
                    receiver: "!0000002a".to_owned(),
                    source: "physical".to_owned(),
                    packets: 0,
                },
                MatrixReceiver {
                    receiver: "!00000002".to_owned(),
                    source: "mqtt".to_owned(),
                    packets: 2,
                },
            ]
        );
        assert_eq!(matrix.packets.len(), 2);
        assert_eq!(matrix.packets[0].packet_id, 2);
        assert_eq!(matrix.packets[0].cells.len(), 2);
        let first = &matrix.packets[1];
        assert_eq!(first.packet_id, 1);
        assert_eq!(first.portnum_name.as_deref(), Some("TEXT_MESSAGE_APP"));
        assert_eq!(first.cells.len(), 2);
        let lora = &first.cells[0];
        assert_eq!(lora.receiver, "!00000001");
        assert_eq!(lora.copies, 2);
        assert_eq!(lora.rx_snr, Some(4.0), "the first copy, not the best one");
        assert_eq!(lora.diagnostics.rx_sf_tier, Some(0x0B));
        assert_eq!((lora.hop_start, lora.hop_limit), (Some(3), Some(2)));
        assert_eq!(first.cells[1].source, "mqtt");
        assert_eq!(first.cells[1].copies, 1);

        let json = serde_json::to_value(lora).unwrap();
        assert_eq!(json["rx_sf_tier"], 0x0B);
        assert!(db
            .query_reception_matrix(MatrixNetworks::default(), 10)
            .is_ok());
    }

    #[test]
    fn aggregates_receptions_across_gateways() {
        let db = database();
        db.apply(write_reception(
            with_snr(text_packet(30, 42, 0, "multi"), 4.0),
            Some(NexusDiagnostics {
                frequency_error: Some(-100.0),
                coding_rate: Some(2),
                sf_tier: Some(0x07),
            }),
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();
        db.apply(write_reception(
            with_snr(text_packet(30, 42, 0, "multi"), 9.0),
            Some(NexusDiagnostics {
                frequency_error: Some(-50.0),
                coding_rate: Some(3),
                sf_tier: Some(0x2B),
            }),
            DbSource::Mqtt,
            "!00000002",
        ))
        .unwrap();
        // A repeat from the same receiver is another reception.
        db.apply(write_reception(
            with_snr(text_packet(30, 42, 0, "multi"), 1.0),
            None,
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();

        let stats = db.query_stats().unwrap();
        assert_eq!(stats.totals.packets, 1);
        assert_eq!(stats.totals.receptions, 3);
        assert_eq!(stats.totals.multi_heard, 1);

        let messages = db.query_messages(None, 10).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].reception_count, 3);
        assert_eq!(messages[0].gateway_count, 2);
        assert_eq!(messages[0].best_snr, Some(9.0));
        assert_eq!(messages[0].relay_node, 0xABCD_0002);

        let receptions = db.query_receptions(42, 30).unwrap();
        assert_eq!(receptions.len(), 3);
        assert_eq!(receptions[0].rx_sf_tier, Some(0x2B));
        assert_eq!(receptions[1].rx_sf_tier, Some(0x07));
        assert_eq!(receptions[2].rx_sf_tier, None);
        assert_eq!(receptions[0].receiver, "!00000002");
        assert_eq!(receptions[0].relay_node, 0xABCD_0002);
        assert_eq!(receptions[0].rx_snr, Some(9.0));
        assert_eq!(receptions[0].rx_frequency_error, Some(-50.0));
        assert_eq!(receptions[0].rx_coding_rate, Some(3));
        assert_eq!(receptions[1].receiver, "!00000001");
        assert_eq!(receptions[1].rx_snr, Some(4.0));
        assert_eq!(receptions[1].rx_frequency_error, Some(-100.0));
        assert_eq!(receptions[1].rx_coding_rate, Some(2));
        assert_eq!(receptions[2].receiver, "!00000001");
        assert_eq!(receptions[2].rx_snr, Some(1.0));
        assert!(receptions[2].rx_frequency_error.is_none());

        let by_node = db.query_node_receptions(42, 10).unwrap();
        assert_eq!(by_node.len(), 3);

        let relays = db.query_relay_stats("!00000001", 10).unwrap();
        assert_eq!(relays.len(), 1);
        assert_eq!(relays[0].relay_node, 2);
        assert_eq!(relays[0].packets, 2);
        assert_eq!(relays[0].rssi.min, Some(-70.0));
        assert_eq!(relays[0].rssi.max, Some(-70.0));
        assert_eq!(relays[0].rssi.avg, Some(-70.0));
        assert_eq!(relays[0].snr.count, 2);
        assert_eq!(relays[0].snr.avg, Some(2.5));
        assert_eq!(relays[0].snr.stddev, Some(1.5));
        assert_eq!(relays[0].frequency_error.count, 1);

        let series = db.query_relay_series("!00000001", 10).unwrap();
        assert_eq!(series.len(), 2);
        assert!(series.iter().all(|sample| sample.relay_node == 2));
    }

    fn channel_frame(index: i32, name: &str) -> pb::FromRadio {
        pb::FromRadio {
            id: 0,
            payload_variant: Some(from_radio::PayloadVariant::Channel(pb::Channel {
                index,
                role: pb::channel::Role::Secondary as i32,
                settings: Some(pb::ChannelSettings {
                    name: name.into(),
                    ..Default::default()
                }),
            })),
        }
    }

    #[test]
    fn resolves_channel_names_per_receiving_gateway() {
        let db = database();
        db.apply(write_reception(
            channel_frame(0, "Alpha"),
            None,
            DbSource::Physical,
            "!000000a1",
        ))
        .unwrap();
        db.apply(write_reception(
            channel_frame(0, "Beta"),
            None,
            DbSource::Physical,
            "!000000b2",
        ))
        .unwrap();

        db.apply(write_reception(
            text_packet(70, 42, 0, "from alpha"),
            None,
            DbSource::Physical,
            "!000000a1",
        ))
        .unwrap();
        db.apply(write_reception(
            text_packet(71, 43, 0, "from beta"),
            None,
            DbSource::Physical,
            "!000000b2",
        ))
        .unwrap();

        let messages = db.query_messages(None, 10).unwrap();
        assert_eq!(messages[0].text, "from beta");
        assert_eq!(messages[0].channel_name, "Beta");
        assert_eq!(messages[1].text, "from alpha");
        assert_eq!(messages[1].channel_name, "Alpha");
        let alpha = db.query_messages(Some("Alpha"), 10).unwrap();
        assert_eq!(alpha.len(), 1);
        assert_eq!(alpha[0].text, "from alpha");

        let packets = db.query_node_packets(42, 10).unwrap();
        assert_eq!(packets[0].channel_name, "Alpha");
        assert_eq!(packets[0].contents, "from alpha");
        assert_eq!(packets[0].hop_start, Some(3));
        assert_eq!(packets[0].hop_limit, Some(2));

        let receptions = db.query_receptions(43, 71).unwrap();
        assert_eq!(receptions[0].channel_name, "Beta");

        let stats = db.query_stats().unwrap();
        assert_eq!(stats.channels.len(), 2);
        assert!(stats
            .channels
            .iter()
            .any(|channel| channel.name == "Alpha" && channel.count == 1));
        assert!(stats
            .channels
            .iter()
            .any(|channel| channel.name == "Beta" && channel.count == 1));
        assert!(stats
            .channel_list
            .iter()
            .any(|channel| channel.key == "Alpha"));
        assert!(stats
            .channel_list
            .iter()
            .any(|channel| channel.key == "Beta"));
    }

    #[test]
    fn merges_the_same_channel_name_across_gateway_indexes() {
        let db = database();
        db.apply(write_reception(
            channel_frame(0, "Alpha"),
            None,
            DbSource::Physical,
            "!000000a1",
        ))
        .unwrap();
        db.apply(write_reception(
            channel_frame(1, "Alpha"),
            None,
            DbSource::Physical,
            "!000000b2",
        ))
        .unwrap();
        db.apply(write_reception(
            text_packet(73, 42, 0, "index zero"),
            None,
            DbSource::Physical,
            "!000000a1",
        ))
        .unwrap();
        db.apply(write_reception(
            text_packet(74, 43, 1, "index one"),
            None,
            DbSource::Physical,
            "!000000b2",
        ))
        .unwrap();

        let stats = db.query_stats().unwrap();
        assert_eq!(stats.channels.len(), 1);
        assert_eq!(stats.channels[0].name, "Alpha");
        assert_eq!(stats.channels[0].count, 2);
        assert_eq!(stats.channel_list.len(), 1);
        assert_eq!(stats.channel_list[0].key, "Alpha");
    }

    #[test]
    fn lists_packets_with_filters_and_contents() {
        let db = database();
        let user = pb::User {
            id: "!0000002a".into(),
            long_name: "Alice".into(),
            short_name: "ALI".into(),
            ..Default::default()
        };
        db.apply(write(
            pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::NodeInfo(pb::NodeInfo {
                    num: 42,
                    user: Some(user),
                    last_heard: 99,
                    ..Default::default()
                })),
            },
            DbSource::Physical,
        ))
        .unwrap();
        db.apply(write_reception(
            channel_frame(0, "Alpha"),
            None,
            DbSource::Physical,
            "!0000002a",
        ))
        .unwrap();
        db.apply(write_reception(
            text_packet(75, 42, 0, "hello packets"),
            None,
            DbSource::Physical,
            "!0000002a",
        ))
        .unwrap();

        let filter = PacketFilter {
            limit: 10,
            ..Default::default()
        };
        let packets = db.query_packets(&filter).unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].from_name, "Alice");
        assert_eq!(packets[0].to_name, "broadcast");
        assert_eq!(packets[0].channel_name, "Alpha");
        assert_eq!(packets[0].portnum_name, "TEXT_MESSAGE_APP");
        assert_eq!(packets[0].contents, "hello packets");
        assert_eq!(packets[0].gateways, "!0000002a");
        assert!(!packets[0].decrypted);

        let by_gateway = db
            .query_packets(&PacketFilter {
                gateway: Some("!0000002a".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_gateway.len(), 1);
        let by_channel = db
            .query_packets(&PacketFilter {
                channel: Some("Alpha".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_channel.len(), 1);
        let by_port = db
            .query_packets(&PacketFilter {
                portnum: Some(pb::PortNum::TextMessageApp as i64),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_port.len(), 1);

        let filters = db.query_packet_filters().unwrap();
        assert!(filters
            .portnums
            .iter()
            .any(|option| option.label == "TEXT_MESSAGE_APP" && option.count == 1));
        assert!(filters
            .gateways
            .iter()
            .any(|option| option.value == "!0000002a" && option.label == "Alice"));
    }

    #[test]
    fn lists_mqtt_gateways_from_received_packets() {
        let db = database();
        let user = pb::User {
            id: "!0000002a".into(),
            long_name: "Alice".into(),
            short_name: "ALI".into(),
            ..Default::default()
        };
        db.apply(write(
            pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::NodeInfo(pb::NodeInfo {
                    num: 42,
                    user: Some(user),
                    last_heard: 99,
                    ..Default::default()
                })),
            },
            DbSource::Mqtt,
        ))
        .unwrap();
        db.apply(write_reception(
            text_packet(72, 42, 0, "over mqtt"),
            None,
            DbSource::Mqtt,
            "!0000002a",
        ))
        .unwrap();

        let gateways = db.query_mqtt_gateways(10).unwrap();
        assert_eq!(gateways.len(), 1);
        assert_eq!(gateways[0].receiver, "!0000002a");
        assert_eq!(gateways[0].num, Some(42));
        assert_eq!(gateways[0].long_name.as_deref(), Some("Alice"));
        assert_eq!(gateways[0].packets, 1);
    }

    #[test]
    fn channel_stats_group_by_channel_and_node() {
        let db = database();
        for (id, from, channel, text) in [(40, 42, 0, "a"), (41, 43, 0, "bb"), (42, 44, 1, "ccc")] {
            db.apply(write_reception(
                text_packet(id, from, channel, text),
                None,
                DbSource::Physical,
                "!00000001",
            ))
            .unwrap();
        }

        let stats = db.query_stats().unwrap();
        assert_eq!(stats.totals.bytes, 6);
        assert_eq!(stats.channels.len(), 2);
        assert_eq!(stats.channels[0].channel, 0);
        assert_eq!(stats.channels[0].count, 2);
        assert_eq!(stats.channels[0].bytes, 3);
        assert_eq!(stats.channels[0].node_count, 2);
        assert_eq!(stats.channels[0].key, "#0");
        let first = db.query_channel_nodes(&stats.channels[0].key).unwrap();
        assert_eq!(first.len(), 2);
        assert_eq!(first[1].count, 1);
        assert_eq!(first[0].percent, 50.0);
        assert_eq!(stats.channels[1].channel, 1);
        let second = db.query_channel_nodes(&stats.channels[1].key).unwrap();
        assert_eq!(second[0].num, 44);
        assert_eq!(second[0].percent, 100.0);
    }

    #[test]
    fn physical_reception_replaces_a_client_echo() {
        let db = database();
        db.apply(write(text_packet(31, 42, 0, "echo"), DbSource::Client))
            .unwrap();
        db.apply(write_reception(
            with_snr(text_packet(31, 42, 0, "echo"), 7.5),
            None,
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();

        let messages = db.query_messages(None, 10).unwrap();
        assert_eq!(messages[0].source, "physical");
        assert_eq!(messages[0].rx_snr, Some(7.5));
        assert_eq!(messages[0].reception_count, 1);
    }

    #[test]
    fn internal_transport_is_excluded_from_stats_except_transports() {
        let db = database();
        db.apply(write_reception(
            with_transport(
                text_packet(50, 42, 0, "internal"),
                pb::mesh_packet::TransportMechanism::TransportInternal,
            ),
            None,
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();
        db.apply(write_reception(
            text_packet(51, 42, 0, "lora"),
            None,
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();

        let stats = db.query_stats().unwrap();
        assert_eq!(stats.totals.packets, 1);
        assert_eq!(stats.totals.messages, 1);
        assert_eq!(stats.totals.bytes, 4);
        assert_eq!(stats.channels[0].node_count, 1);
        let nodes = db.query_channel_nodes(&stats.channels[0].key).unwrap();
        assert_eq!(nodes[0].count, 1);
        let transports: Vec<(String, i64)> = stats
            .transports
            .iter()
            .map(|bucket| (bucket.label.clone(), bucket.count))
            .collect();
        assert!(transports.contains(&("TRANSPORT_INTERNAL".into(), 1)));
        assert!(transports.contains(&("TRANSPORT_LORA".into(), 1)));
    }

    #[test]
    fn records_traceroutes_and_meshtastic_raw_feed() {
        let db = database();
        let discovery = pb::RouteDiscovery {
            route: vec![0xABCD_0002, 0xABCD_0003],
            snr_towards: vec![24, 28],
            route_back: vec![0xABCD_0003, 0xABCD_0002],
            snr_back: vec![20, 16],
        };
        let packet = pb::MeshPacket {
            id: 60,
            from: 0xABCD_0001,
            to: 0xABCD_0004,
            channel: 0,
            rx_time: 100,
            transport_mechanism: pb::mesh_packet::TransportMechanism::TransportLora as i32,
            payload_variant: Some(pb::mesh_packet::PayloadVariant::Decoded(pb::Data {
                portnum: pb::PortNum::TracerouteApp as i32,
                payload: discovery.encode_to_vec(),
                request_id: 60,
                ..Default::default()
            })),
            ..Default::default()
        };
        db.apply(write_reception(
            pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::Packet(packet)),
            },
            None,
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();

        let traces = db.query_traceroutes(10).unwrap();
        assert_eq!(traces.len(), 1);
        assert_eq!(traces[0].route, vec![0xABCD_0002, 0xABCD_0003]);
        assert_eq!(traces[0].route_back, vec![0xABCD_0003, 0xABCD_0002]);
        assert_eq!(traces[0].snr_towards, vec![24, 28]);

        let raw = db.query_raw_frames(Some(3), 10).unwrap();
        assert_eq!(raw.len(), 1);
        assert_eq!(raw[0].kind_name, "meshtastic");
        assert_eq!(raw[0].payload_name.as_deref(), Some("TRACEROUTE_APP"));
    }

    #[test]
    fn node_detail_includes_hardware_and_packets() {
        let db = database();
        db.apply(write(
            pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::NodeInfo(pb::NodeInfo {
                    num: 42,
                    user: Some(pb::User {
                        id: "!0000002a".into(),
                        long_name: "Alice".into(),
                        short_name: "ALI".into(),
                        hw_model: pb::HardwareModel::HeltecV3 as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            },
            DbSource::Physical,
        ))
        .unwrap();
        db.apply(write_reception(
            text_packet(70, 42, 0, "hello"),
            None,
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();
        let node = db.query_node(42).unwrap().expect("node row");
        assert!(!node.hardware.is_empty());
        let packets = db.query_node_packets(42, 10).unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].portnum_name, "TEXT_MESSAGE_APP");
        assert_eq!(packets[0].transport_name, "TRANSPORT_LORA");
    }

    #[test]
    fn classifies_opaque_and_pki_channels() {
        let db = database();
        db.apply(write_reception(
            text_packet(80, 42, 2, "decoded"),
            None,
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();
        for (id, to, channel) in [(81, 0xFFFF_FFFF, 0), (82, 77, 0)] {
            let packet = pb::MeshPacket {
                id,
                from: 43,
                to,
                channel,
                transport_mechanism: pb::mesh_packet::TransportMechanism::TransportLora as i32,
                payload_variant: Some(pb::mesh_packet::PayloadVariant::Encrypted(vec![1, 2])),
                ..Default::default()
            };
            db.apply(write_reception(
                pb::FromRadio {
                    id: 0,
                    payload_variant: Some(from_radio::PayloadVariant::Packet(packet)),
                },
                None,
                DbSource::Physical,
                "!00000001",
            ))
            .unwrap();
        }

        let stats = db.query_stats().unwrap();
        assert_eq!(stats.totals.decoded_packets, 1);
        assert_eq!(stats.totals.opaque_packets, 2);
        assert_eq!(stats.totals.pki_packets, 1);
        let channels: Vec<(i64, i64)> = stats
            .channels
            .iter()
            .map(|channel| (channel.channel, channel.count))
            .collect();
        assert!(channels.contains(&(2, 1)));
        assert!(channels.contains(&(256, 1)));
        assert!(channels.contains(&(512, 1)));
    }

    #[test]
    fn cleanup_removes_old_packets_but_keeps_nodes() {
        let db = database();
        db.apply(write(
            pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::NodeInfo(pb::NodeInfo {
                    num: 42,
                    user: Some(pb::User {
                        id: "!0000002a".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            },
            DbSource::Physical,
        ))
        .unwrap();
        db.apply(write(text_packet(90, 42, 0, "old"), DbSource::Physical))
            .unwrap();
        db.apply(write(text_packet(91, 42, 0, "new"), DbSource::Physical))
            .unwrap();

        let old = 100_i64;
        {
            let connection = db.conn.lock().unwrap();
            connection
                .execute(
                    "UPDATE packets SET received_at = ?1 WHERE packet_id = 90",
                    params![old],
                )
                .unwrap();
            connection
                .execute(
                    "UPDATE messages SET received_at = ?1 WHERE packet_id = 90",
                    params![old],
                )
                .unwrap();
        }
        let removed = db.cleanup_older_than(7).unwrap();
        assert!(removed >= 2);
        assert_eq!(db.query_stats().unwrap().totals.packets, 1);
        assert_eq!(db.query_stats().unwrap().totals.messages, 1);
        assert_eq!(db.query_nodes().unwrap().len(), 1);
    }

    fn adsb_batch(gateway: u32, entries: &[(u16, i8, &str)]) -> DbWrite {
        let mut frame = Vec::new();
        for (offset, rssi, hex) in entries {
            frame.extend_from_slice(&offset.to_le_bytes());
            frame.push(*rssi as u8);
            for index in 0..14 {
                frame.push(u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap());
            }
        }
        DbWrite::Raw(Box::new(RawTunnelFrame {
            kind: RawTunnelKind::Adsb,
            source: RawTunnelSource::Physical,
            sequence: 1,
            frame,
            gateway,
            channel: 0,
            rx_time: 0,
            rssi: None,
            snr: None,
            frequency_error: None,
            coding_rate: None,
            sf_tier: None,
        }))
    }

    #[test]
    fn adsb_batches_become_aircraft_and_keep_bad_frames() {
        let db = database();
        // Receiver near the example aircraft (the 1090 Riddle's frames).
        db.set_adsb_reference(Some((52.3, 4.0)));
        let mut feed = db.subscribe_adsb();
        let mut bad = String::from("8D4840D6202CC371C32CE0576098");
        bad.replace_range(12..13, "F"); // a flipped nibble: parity fails
        db.apply(adsb_batch(
            0x1234_abcd,
            &[
                (0, -70, "8D4840D6202CC371C32CE0576098"),
                (100, -71, "8D40621D58C386435CC412692AD6"),
                (300, -72, "8D40621D58C382D690C8AC2863A7"),
                (400, -73, &bad),
                (500, -74, "A0000000000000000000000000000000"),
            ],
        ))
        .unwrap();
        // The same identification again from a second receiver: stored,
        // counted once.
        db.apply(adsb_batch(
            0x1122_3344,
            &[(0, -90, "8D4840D6202CC371C32CE0576098")],
        ))
        .unwrap();
        // The same receiver hearing the same bytes again is a new message
        // (aircraft repeat unchanged identification): counted.
        db.apply(adsb_batch(
            0x1234_abcd,
            &[(0, -70, "8D4840D6202CC371C32CE0576098")],
        ))
        .unwrap();
        // A batch that is not whole entries.
        let DbWrite::Raw(mut broken) =
            adsb_batch(0x1234_abcd, &[(0, -70, "8D4840D6202CC371C32CE0576098")])
        else {
            unreachable!()
        };
        broken.frame.truncate(10);
        db.apply(DbWrite::Raw(broken)).unwrap();

        let aircraft = db.query_adsb_aircraft(3600).unwrap();
        let klm = aircraft.iter().find(|a| a.icao == "4840D6").unwrap();
        assert_eq!(klm.callsign.as_deref(), Some("KLM1023"));
        assert_eq!(
            klm.messages, 2,
            "the other receiver's copy is not counted, the repeat is"
        );
        let other = aircraft.iter().find(|a| a.icao == "40621D").unwrap();
        assert_eq!(other.altitude_ft, Some(38_000));
        assert_eq!(other.position_quality.as_deref(), Some("global"));
        let (lat, lon) = (other.latitude.unwrap(), other.longitude.unwrap());
        assert!((lat - 52.2572).abs() < 0.0001 && (lon - 3.91937).abs() < 0.0001);
        assert_eq!(
            other.trail.len(),
            2,
            "receiver-relative fix, then the global one"
        );
        assert_eq!(
            aircraft.len(),
            2,
            "bad and non-ADS-B frames make no aircraft"
        );

        let frames = db.query_adsb_frames(None, 50).unwrap();
        let statuses: Vec<&str> = frames.iter().rev().map(|f| f.status.as_str()).collect();
        assert_eq!(
            statuses,
            [
                "ok",
                "ok",
                "ok",
                "crc",
                "not_adsb",
                "duplicate",
                "ok",
                "bad_batch"
            ]
        );
        assert_eq!(frames.iter().next_back().unwrap().rssi, Some(-70));
        assert!(frames.iter().any(|f| f.summary.contains("KLM1023")));

        let stats = db.query_adsb_stats().unwrap();
        assert_eq!(stats.frames_hour, 8);
        assert_eq!(stats.aircraft_hour, 2);

        let chart = db.query_hourly_breakdown(BREAKDOWN_ADSB).unwrap();
        assert_eq!(chart.totals.iter().sum::<i64>(), 8);
        let status = chart.charts.iter().find(|c| c.key == "status").unwrap();
        let crc = status.series.iter().find(|s| s.label == "crc").unwrap();
        assert_eq!(crc.total, 1, "bad frames are charted, not dropped");

        // Every stored frame reached the feed, the repeat marked as such.
        let mut fed = Vec::new();
        while let Ok(frame) = feed.try_recv() {
            fed.push(frame.first_copy);
        }
        assert_eq!(fed, [true, true, true, true, true, false, true]);

        // Cleanup with 0 hours keeps everything; frames from the future of
        // the cutoff are kept too.
        assert_eq!(db.cleanup_adsb(0, 0).unwrap(), 0);
        assert_eq!(db.cleanup_adsb(24, 7).unwrap(), 0);
        assert_eq!(db.query_adsb_frames(None, 50).unwrap().len(), 8);

        // Age everything by two days: 24 h removes frames and tracks, the
        // aircraft stay until the 7-day history limit.
        {
            let connection = db.conn.lock().unwrap();
            connection
                .execute_batch(
                    "UPDATE adsb_frames SET received_at = received_at - 172800;
                     UPDATE adsb_positions SET received_at = received_at - 172800;
                     UPDATE adsb_aircraft SET last_seen = last_seen - 172800;",
                )
                .unwrap();
        }
        assert_eq!(
            db.cleanup_adsb(24, 7).unwrap(),
            10,
            "8 frames + 2 track points"
        );
        assert!(db.query_adsb_frames(None, 50).unwrap().is_empty());
        assert_eq!(db.query_adsb_aircraft(7 * 86_400).unwrap().len(), 2);
        assert_eq!(
            db.cleanup_adsb(24, 1).unwrap(),
            2,
            "now the aircraft go too"
        );
    }

    #[test]
    fn records_reassembled_raw_frames() {
        let db = database();
        let frame = vec![0x09, 0x00, 0xAA, 0xBB, b'h', b'i'];
        db.apply(DbWrite::Raw(Box::new(RawTunnelFrame {
            kind: RawTunnelKind::MeshCore,
            source: RawTunnelSource::Physical,
            sequence: 3,
            frame,
            gateway: 0x1122_3344,
            channel: 0,
            rx_time: 100,
            rssi: Some(-60),
            snr: Some(5.0),
            frequency_error: None,
            coding_rate: None,
            sf_tier: None,
        })))
        .unwrap();

        let raw = db.query_raw_frames(Some(1), 50).unwrap();
        assert_eq!(raw.len(), 1);
        assert_eq!(raw[0].gateway_id, "!11223344");
        assert_eq!(raw[0].kind_name, "jencore");
        assert_eq!(raw[0].source, "physical");
        assert_eq!(raw[0].rx_rssi, Some(-60));
        assert_eq!(raw[0].payload_name.as_deref(), Some("TXT_MSG"));
        assert_eq!(raw[0].frame_hex, "0900aabb6869");
        assert!(db.query_raw_frames(Some(2), 50).unwrap().is_empty());
        assert_eq!(db.query_stats().unwrap().totals.jencore_frames, 1);
    }

    fn meshcore_raw(frame: Vec<u8>) -> DbWrite {
        DbWrite::Raw(Box::new(RawTunnelFrame {
            kind: RawTunnelKind::MeshCore,
            source: RawTunnelSource::Physical,
            sequence: 1,
            frame,
            gateway: 0x1122_3344,
            channel: 0,
            rx_time: 100,
            rssi: Some(-60),
            snr: Some(5.0),
            frequency_error: Some(-321.0),
            coding_rate: Some(1),
            sf_tier: Some(0x1A),
        }))
    }

    fn reticulum_raw(frame: Vec<u8>, gateway: u32, snr: f32) -> DbWrite {
        DbWrite::Raw(Box::new(RawTunnelFrame {
            kind: RawTunnelKind::RNode,
            source: RawTunnelSource::Physical,
            sequence: 1,
            frame,
            gateway,
            channel: 0,
            rx_time: 100,
            rssi: Some(-90),
            snr: Some(snr),
            frequency_error: None,
            coding_rate: None,
            sf_tier: None,
        }))
    }

    /// A zero-hop Public group text frame, as `path` hashes relayed it.
    fn meshcore_public_text(path: &[u8], text: &str) -> DbWrite {
        use muxtastic_core::meshcore::MeshCoreChannel;
        let mut plain = 1_700_000_123u32.to_le_bytes().to_vec();
        plain.push(0);
        plain.extend_from_slice(text.as_bytes());
        let payload = MeshCoreChannel::public().seal(&plain);
        let mut frame = vec![(5 << 2) | 1];
        frame.push(path.len() as u8);
        frame.extend_from_slice(path);
        frame.extend_from_slice(&payload);
        meshcore_raw(frame)
    }

    fn rns_vector(name: &str) -> Vec<u8> {
        let text = match name {
            "lxmf_delivery" => {
                include_str!("../../muxtastic-core/tests/vectors/rns_lxmf_delivery.hex")
            }
            "nomadnet" => include_str!("../../muxtastic-core/tests/vectors/rns_nomadnet.hex"),
            "nomadnet_badsig" => {
                include_str!("../../muxtastic-core/tests/vectors/rns_nomadnet_badsig.hex")
            }
            other => panic!("no vector {other}"),
        };
        let text = text.trim();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn reticulum_announces_name_their_destinations_only_when_valid() {
        let db = database();
        // A signed LXMF delivery announce (msgpack app data, ratchet).
        db.apply(reticulum_raw(rns_vector("lxmf_delivery"), 5, 1.0))
            .unwrap();
        // A forged Nomad Network announce first, then the genuine one.
        db.apply(reticulum_raw(rns_vector("nomadnet_badsig"), 5, 1.0))
            .unwrap();
        let nodes = db.query_jraw_nodes(Some(2), 10).unwrap();
        let nomad = nodes
            .iter()
            .find(|node| node.aspect.is_none())
            .expect("nomad node");
        assert_eq!(nomad.name, None, "a forged announce must not name the node");
        assert_eq!(nomad.public_key, None);
        assert_eq!(nomad.bad_announces, 1);
        db.apply(reticulum_raw(rns_vector("nomadnet"), 5, 1.0))
            .unwrap();

        let check = |db: &Database| {
            let nodes = db.query_jraw_nodes(Some(2), 10).unwrap();
            assert_eq!(nodes.len(), 2);
            let lxmf = nodes
                .iter()
                .find(|node| node.aspect.as_deref() == Some("lxmf.delivery"))
                .expect("lxmf node");
            assert_eq!(lxmf.name.as_deref(), Some("Test Peer"));
            assert_eq!(lxmf.app, Some("LXMF delivery"));
            assert_eq!(lxmf.bad_announces, 0);
            let nomad = nodes
                .iter()
                .find(|node| node.aspect.as_deref() == Some("nomadnetwork.node"))
                .expect("nomad node");
            assert_eq!(nomad.name.as_deref(), Some("Test Node"));
            assert_eq!(nomad.app, Some("Nomad Network node"));
            assert_eq!(nomad.bad_announces, 1);
            assert_eq!(nomad.frames, 2);
        };
        check(&db);

        let frames = db.query_raw_frames(Some(2), 10).unwrap();
        let bad = frames
            .iter()
            .find(|frame| frame.announce.as_ref().is_some_and(|a| !a.signature_valid))
            .expect("forged frame stays listed");
        // Its own (tampered) name is still shown on the frame, flagged.
        assert_eq!(bad.node_name.as_deref(), Some("Test Nodd"));
        let lxmf = frames
            .iter()
            .find(|frame| frame.node_name.as_deref() == Some("Test Peer"))
            .expect("lxmf frame");
        let announce = lxmf.announce.as_ref().unwrap();
        assert_eq!(announce.app, Some("LXMF delivery"));
        assert_eq!(announce.emitted_at, 1_765_000_000);

        // Rows written by an older build: no LXMF name, no aspect, no count.
        // Version 20 replays the stored announces and restores them.
        {
            let connection = db.conn.lock().unwrap();
            connection
                .execute_batch(
                    "UPDATE jraw_nodes SET name = NULL, aspect = NULL, bad_announces = 0;
                     UPDATE raw_frames SET node_name = NULL;",
                )
                .unwrap();
            migrate_v20(&connection).unwrap();
            let named: i64 = connection
                .query_row(
                    "SELECT COUNT(*) FROM raw_frames WHERE kind = 2 AND node_name IS NOT NULL",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(named, 3);
        }
        check(&db);
    }

    #[test]
    fn matrix_networks_parse_lists() {
        let all = MatrixNetworks::parse("meshtastic, meshcore,reticulum");
        assert!(all.meshtastic && all.meshcore && all.reticulum);
        let core = MatrixNetworks::parse("mc");
        assert!(!core.meshtastic && core.meshcore && !core.reticulum);
        assert_eq!(MatrixNetworks::parse(""), MatrixNetworks::default());
        assert_eq!(MatrixNetworks::parse("bogus"), MatrixNetworks::default());
    }

    #[test]
    fn reception_matrix_covers_meshcore_and_reticulum() {
        let db = database();
        db.apply(write_reception(
            text_packet(7, 42, 0, "mt"),
            None,
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();
        // A MeshCore flood heard twice by one gateway: straight from the
        // sender, then via repeater 0x20 (named by its advert).
        db.apply(meshcore_raw(meshcore_advert([0x20, 0x0f], 2, "Rep One")))
            .unwrap();
        db.apply(meshcore_public_text(&[], "Ana: hola")).unwrap();
        db.apply(meshcore_public_text(&[0x20], "Ana: hola"))
            .unwrap();
        // A Reticulum packet heard directly by one gateway and after a
        // transport hop by another.
        let mut direct = vec![0x00, 0];
        direct.extend_from_slice(&[0xAB; 16]);
        direct.push(0x00);
        direct.extend_from_slice(b"payload");
        let mut relayed = vec![0x50, 1];
        relayed.extend_from_slice(&[0xCD; 16]);
        relayed.extend_from_slice(&direct[2..]);
        db.apply(reticulum_raw(direct, 0x0000_0005, 3.0)).unwrap();
        db.apply(reticulum_raw(relayed, 0x0000_0006, -2.0)).unwrap();

        let meshcore = db
            .query_reception_matrix(MatrixNetworks::parse("meshcore"), 10)
            .unwrap();
        let text = meshcore
            .packets
            .iter()
            .find(|packet| packet.type_label.as_deref() == Some("GRP_TXT"))
            .expect("group text row");
        assert_eq!(text.network, "meshcore");
        assert_eq!(text.channel_label.as_deref(), Some("Public"));
        assert!(text.decrypted);
        assert_eq!(text.cells.len(), 1);
        let cell = &text.cells[0];
        assert_eq!(cell.receiver, "!11223344");
        assert_eq!(cell.copies, 2);
        assert_eq!(
            cell.hops,
            Some(0),
            "the first copy came straight from the sender"
        );
        assert_eq!(cell.diagnostics.rx_sf_tier, Some(0x1A));
        let advert = meshcore
            .packets
            .iter()
            .find(|packet| packet.type_label.as_deref() == Some("ADVERT"))
            .expect("advert row");
        assert_eq!(advert.from_label.as_deref(), Some("Rep One"));
        assert_eq!(
            meshcore.receivers,
            vec![MatrixReceiver {
                receiver: "!11223344".to_owned(),
                source: "physical".to_owned(),
                packets: 2,
            }]
        );

        let reticulum = db
            .query_reception_matrix(MatrixNetworks::parse("reticulum"), 10)
            .unwrap();
        assert_eq!(reticulum.packets.len(), 1, "both copies are one packet");
        let packet = &reticulum.packets[0];
        assert_eq!(packet.network, "reticulum");
        assert_eq!(packet.type_label.as_deref(), Some("DATA"));
        assert_eq!(
            packet.destination.as_deref(),
            Some("abababababababababababababababab")
        );
        let hops: Vec<(String, Option<i64>, Option<f64>)> = packet
            .cells
            .iter()
            .map(|cell| (cell.receiver.clone(), cell.hops, cell.rx_snr))
            .collect();
        assert_eq!(
            hops,
            vec![
                ("!00000005".to_owned(), Some(0), Some(3.0)),
                ("!00000006".to_owned(), Some(1), Some(-2.0)),
            ]
        );

        let all = db
            .query_reception_matrix(MatrixNetworks::parse("meshtastic,meshcore,reticulum"), 10)
            .unwrap();
        let mut networks: Vec<&str> = all.packets.iter().map(|packet| packet.network).collect();
        networks.sort_unstable();
        networks.dedup();
        assert_eq!(networks, vec!["meshcore", "meshtastic", "reticulum"]);
        assert_eq!(all.packets.len(), 4);
        let columns: HashSet<&str> = all.receivers.iter().map(|r| r.receiver.as_str()).collect();
        for receiver in ["!00000001", "!11223344", "!00000005", "!00000006"] {
            assert!(columns.contains(receiver), "{receiver} has a column");
        }
        // Raw-only fields stay out of Meshtastic rows.
        let json = serde_json::to_value(&all).unwrap();
        let mt = json["packets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|packet| packet["network"] == "meshtastic")
            .unwrap();
        assert!(mt.get("type_label").is_none());
        assert!(mt["cells"][0].get("hops").is_none());
        assert_eq!(mt["cells"][0]["relay_node"], 0xABCD_0002u32);

        // Asking for fewer rows than the merge holds keeps the newest.
        let one = db
            .query_reception_matrix(MatrixNetworks::parse("meshtastic,meshcore,reticulum"), 1)
            .unwrap();
        assert_eq!(one.packets.len(), 1);
    }

    #[test]
    fn hourly_breakdown_splits_packets_and_frames() {
        let db = database();
        let reception = |id, hop_start, hop_limit, source| {
            write_reception(
                with_hops(text_packet(id, 42, 0, "m"), hop_start, hop_limit),
                None,
                source,
                "!00000001",
            )
        };
        db.apply(reception(1, 3, 3, DbSource::Physical)).unwrap();
        db.apply(reception(2, 3, 2, DbSource::Physical)).unwrap();
        db.apply(reception(3, 3, 2, DbSource::Mqtt)).unwrap();

        let mt = db.query_hourly_breakdown(0).unwrap();
        assert_eq!(mt.unit, "packets");
        assert_eq!(mt.slots.len(), 24);
        assert_eq!(mt.step, 3_600);
        assert_eq!(mt.totals.iter().sum::<i64>(), 3);
        let chart = |key: &str| mt.charts.iter().find(|chart| chart.key == key).unwrap();
        let labels = |key: &str| -> Vec<(String, i64)> {
            chart(key)
                .series
                .iter()
                .map(|series| (series.label.clone(), series.total))
                .collect()
        };
        assert_eq!(chart("channel").total, 3);
        assert_eq!(labels("portnum"), vec![("TEXT_MESSAGE_APP".to_owned(), 3)]);
        // Hops keep their natural order, not the busiest first.
        assert_eq!(
            labels("hops"),
            vec![("direct (0 hops)".to_owned(), 1), ("1 hop".to_owned(), 2)]
        );
        assert_eq!(
            labels("source"),
            vec![("LoRa".to_owned(), 2), ("MQTT broker".to_owned(), 1)]
        );
        let series = &chart("portnum").series[0];
        assert_eq!(series.counts.len(), 24);
        assert_eq!(series.counts.iter().sum::<i64>(), 3);

        db.apply(meshcore_raw(meshcore_advert([0x20, 0x0f], 2, "Rep One")))
            .unwrap();
        db.apply(meshcore_public_text(&[0x20], "Ana: hola"))
            .unwrap();
        let mc = db.query_hourly_breakdown(1).unwrap();
        assert_eq!(mc.unit, "frames");
        let keys: Vec<&str> = mc.charts.iter().map(|chart| chart.key).collect();
        assert_eq!(keys, vec!["payload", "channel", "route", "gateway"]);
        assert_eq!(mc.charts[0].total, 2);
        assert_eq!(mc.charts[1].series[0].label, "Public");
        assert_eq!(mc.charts[1].total, 1);
        assert_eq!(db.query_hourly_breakdown(2).unwrap().charts[0].total, 0);
    }

    #[test]
    fn breakdown_folds_small_series_into_others() {
        let mut builder = BreakdownBuilder::new("x", "X", "note", 24);
        for index in 0..12 {
            builder.add(23, format!("s{index:02}"), 0, 100 - index);
        }
        let chart = builder.build();
        assert_eq!(chart.series.len(), BREAKDOWN_SERIES);
        let other = chart.series.last().unwrap();
        assert!(other.other);
        assert_eq!(other.label, "4 others");
        assert_eq!(other.total, 92 + 91 + 90 + 89);
        assert_eq!(chart.total, (89..=100).sum::<i64>());
    }

    #[test]
    fn breakdown_window_picks_a_step_and_aligns_to_local_time() {
        let now = 1_796_288_922; // 2026-12-03 10:28:42 UTC
        let day = BreakdownWindow::last_day(now);
        assert_eq!((day.step, day.count), (3_600, 24));
        assert_eq!(day.end(), (now / 3_600 + 1) * 3_600);
        assert_eq!(day.slot(day.start), Some(0));
        assert_eq!(day.slot(day.end()), None);
        assert_eq!(day.slot(day.start - 3_600), None);

        // One hour in at most 60 buckets: minutes.
        let hour = BreakdownWindow::new(3_600, now, 60, 0);
        assert_eq!((hour.step, hour.count), (60, 60));
        // A week in at most 60 buckets: 3 hours.
        let week = BreakdownWindow::new(7 * 86_400, now, 60, 0);
        assert_eq!((week.step, week.count), (10_800, 56));
        // Days start at local midnight (UTC+1 here).
        let month = BreakdownWindow::new(30 * 86_400, now, 30, 3_600);
        assert_eq!((month.step, month.count), (86_400, 30));
        assert_eq!((month.start + 3_600) % 86_400, 0);
        assert!(month.start <= now - 29 * 86_400 && now < month.end());
        // Out-of-range requests are clamped, never empty.
        let tiny = BreakdownWindow::new(1, now, 1, 0);
        assert_eq!((tiny.step, tiny.count), (60, 5));
    }

    #[test]
    fn breakdown_counts_only_inside_the_window() {
        let db = database();
        db.apply(write_reception(
            text_packet(1, 42, 0, "m"),
            None,
            DbSource::Physical,
            "!00000001",
        ))
        .unwrap();
        let now = now_unix();
        let current = db
            .query_breakdown(0, BreakdownWindow::new(3_600, now, 60, 0))
            .unwrap();
        assert_eq!(current.step, 60);
        assert_eq!(current.totals.iter().sum::<i64>(), 1);
        assert_eq!(
            *current.totals.last().unwrap() + current.totals[current.totals.len() - 2],
            1
        );
        // A zoomed-in window that ended an hour ago sees nothing.
        let earlier = db
            .query_breakdown(0, BreakdownWindow::new(3_600, now - 7_200, 60, 0))
            .unwrap();
        assert_eq!(earlier.totals.iter().sum::<i64>(), 0);
        assert!(earlier.charts.iter().all(|chart| chart.series.is_empty()));
    }

    /// A flood advert: public key, timestamp, signature, then app data.
    /// A signing key whose public key starts with `prefix`, so tests can
    /// pick the one-byte path hash a node has. Seeds found by searching
    /// `[i as u32 LE, 0, ...]` for each prefix.
    fn advert_signer(prefix: [u8; 2]) -> ed25519_dalek::SigningKey {
        let index: u32 = match prefix {
            [0x20, 0x0b] => 20_387,
            [0x20, 0x0f] => 81_997,
            [0x20, 0xaa] => 26_846,
            [0x30, 0x0a] => 35_632,
            [0x30, 0x01] => 57_524,
            other => panic!("no test seed for key prefix {other:02x?}"),
        };
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&index.to_le_bytes());
        let signer = ed25519_dalek::SigningKey::from_bytes(&seed);
        assert_eq!(signer.verifying_key().to_bytes()[..2], prefix);
        signer
    }

    /// A MeshCore ADVERT signed like the firmware signs one:
    /// `header, path length, path, key, timestamp, signature, app data`.
    fn signed_advert(
        key_prefix: [u8; 2],
        header: u8,
        path: &[u8],
        timestamp: u32,
        app_data: &[u8],
    ) -> Vec<u8> {
        use ed25519_dalek::Signer;
        let signer = advert_signer(key_prefix);
        let key = signer.verifying_key().to_bytes();
        let mut message = key.to_vec();
        message.extend_from_slice(&timestamp.to_le_bytes());
        message.extend_from_slice(app_data);
        let mut frame = vec![header, path.len() as u8];
        frame.extend_from_slice(path);
        frame.extend_from_slice(&key);
        frame.extend_from_slice(&timestamp.to_le_bytes());
        frame.extend_from_slice(&signer.sign(&message).to_bytes());
        frame.extend_from_slice(app_data);
        frame
    }

    /// A flood advert with a position and a name.
    fn meshcore_advert(key_prefix: [u8; 2], node_type: u8, name: &str) -> Vec<u8> {
        let mut app = vec![0x80 | 0x10 | node_type];
        app.extend_from_slice(&40_500_000i32.to_le_bytes());
        app.extend_from_slice(&(-3_700_000i32).to_le_bytes());
        app.extend_from_slice(name.as_bytes());
        signed_advert(key_prefix, (4 << 2) | 1, &[], 1_700_000_000, &app)
    }

    /// A repeater's flood advert sent at `timestamp` with FEAT1 and/or
    /// FEAT2 before the name.
    fn featured_advert(
        key_prefix: [u8; 2],
        timestamp: u32,
        feat1: Option<u16>,
        feat2: Option<u16>,
        name: &str,
    ) -> Vec<u8> {
        let mut app = vec![0x80 | 2];
        for (flag, value) in [(0x20, feat1), (0x40, feat2)] {
            if let Some(value) = value {
                app[0] |= flag;
                app.extend_from_slice(&value.to_le_bytes());
            }
        }
        app.extend_from_slice(name.as_bytes());
        signed_advert(key_prefix, (4 << 2) | 1, &[], timestamp, &app)
    }

    #[test]
    fn meshtastic_nodes_tell_2_8_node_ids_from_legacy_ones() {
        use muxtastic_core::util::crc32;
        let (db, _rx) = Database::open(":memory:").unwrap();
        let key = |byte: u8| [byte; 32];
        let derived = |byte: u8| i64::from(crc32(&key(byte)));
        {
            let connection = db.conn.lock().unwrap();
            let mut insert = connection
                .prepare("INSERT INTO nodes (num, public_key, last_heard, updated_at) VALUES (?1, ?2, 1, 1)")
                .unwrap();
            // A 2.8+ node, a legacy one, and one without a key.
            insert
                .execute(params![derived(1), key(1).to_vec()])
                .unwrap();
            insert
                .execute(params![0x1111_1111i64, key(2).to_vec()])
                .unwrap();
            insert
                .execute(params![0x2222_2222i64, None::<Vec<u8>>])
                .unwrap();
            // Upgraded to 2.8: its old MAC number and the crc32 one.
            insert
                .execute(params![0x3333_3333i64, key(3).to_vec()])
                .unwrap();
            insert
                .execute(params![derived(3), key(3).to_vec()])
                .unwrap();
            // One key copied onto three legacy nodes.
            for num in [0x4444_0001i64, 0x4444_0002, 0x4444_0003] {
                insert.execute(params![num, key(4).to_vec()]).unwrap();
            }
        }
        let nodes = db.query_nodes().unwrap();
        let get = |num: i64| nodes.iter().find(|node| node.num == num).unwrap();

        let modern = get(derived(1));
        assert_eq!((modern.id_kind, modern.key_num), ("2.8", Some(derived(1))));
        assert!(modern.key_twins.is_empty() && !modern.key_shared);
        let legacy = get(0x1111_1111);
        assert_eq!(
            (legacy.id_kind, legacy.key_num),
            ("legacy", Some(derived(2)))
        );
        assert_eq!(get(0x2222_2222).id_kind, "unknown");

        // The upgrade links both numbers and is not a shared key.
        let (old, new) = (get(0x3333_3333), get(derived(3)));
        assert_eq!((old.id_kind, new.id_kind), ("legacy", "2.8"));
        assert_eq!(old.key_twins, [derived(3)]);
        assert_eq!(new.key_twins, [0x3333_3333]);
        assert!(!old.key_shared && !new.key_shared);

        // The copied key is flagged on every node that uses it.
        let copied = get(0x4444_0002);
        assert!(copied.key_shared);
        assert_eq!(copied.key_twins.len(), 2);

        // The single-node query links the same way.
        let single = db.query_node(0x3333_3333).unwrap().unwrap();
        assert_eq!(single.key_twins, [derived(3)]);
        assert!(!single.key_shared);
        assert!(db.query_node(0x4444_0001).unwrap().unwrap().key_shared);
    }

    #[test]
    fn ok_to_mqtt_is_kept_per_packet_and_per_node() {
        const NODE: u32 = 0x0A0A_0001;
        let (db, _rx) = Database::open(":memory:").unwrap();
        let frame = |id: u32, port: pb::PortNum, bitfield: Option<u32>, request_id: u32| {
            let data = pb::Data {
                portnum: port as i32,
                payload: vec![1],
                bitfield,
                request_id,
                ..Default::default()
            };
            pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::Packet(pb::MeshPacket {
                    id,
                    from: NODE,
                    to: 0xFFFF_FFFF,
                    transport_mechanism: pb::mesh_packet::TransportMechanism::TransportLora as i32,
                    payload_variant: Some(pb::mesh_packet::PayloadVariant::Decoded(data)),
                    ..Default::default()
                })),
            }
        };
        let encrypted = |id: u32| {
            let mut frame = frame(id, pb::PortNum::UnknownApp, None, 0);
            if let Some(from_radio::PayloadVariant::Packet(packet)) = &mut frame.payload_variant {
                packet.channel = 8;
                packet.payload_variant =
                    Some(pb::mesh_packet::PayloadVariant::Encrypted(vec![9, 8, 7, 6]));
            }
            frame
        };
        let node_state = |db: &Database| {
            let node = db.query_node(NODE as i64).unwrap().unwrap();
            (node.ok_to_mqtt, node.ok_to_mqtt_at, node.ok_to_mqtt_changes)
        };
        {
            let connection = db.conn.lock().unwrap();
            connection
                .execute(
                    "INSERT INTO nodes (num, last_heard, updated_at) VALUES (?1, 1, 1)",
                    params![NODE as i64],
                )
                .unwrap();
            // Heard through another node, or handed over by the sender itself.
            let hear_from = |frame: pb::FromRadio, source: DbSource, receiver: &str, now: i64| {
                apply_frame(
                    &connection,
                    &frame,
                    None,
                    source,
                    Some(receiver),
                    None,
                    &[],
                    now,
                )
                .unwrap();
            };
            let hear = |frame: pb::FromRadio, source: DbSource, now: i64| {
                hear_from(frame, source, "!0b0b0001", now);
            };
            let node_now = || {
                connection
                    .query_row(
                        "SELECT ok_to_mqtt, ok_to_mqtt_at, ok_to_mqtt_changes FROM nodes
                         WHERE num = ?1",
                        params![NODE as i64],
                        |row| {
                            Ok((
                                row.get::<_, Option<i64>>(0)?,
                                row.get::<_, Option<i64>>(1)?,
                                row.get::<_, i64>(2)?,
                            ))
                        },
                    )
                    .unwrap()
            };
            use pb::PortNum::*;
            hear(frame(1, PositionApp, Some(1), 0), DbSource::Physical, 10);
            // No bitfield: the packet says "unset", the node keeps its setting.
            hear(frame(2, TelemetryApp, None, 0), DbSource::Physical, 20);
            // A NodeInfo reply may come from a 2.8 relay's cache, with the
            // relay's setting: kept on the packet, not on the node.
            hear(frame(3, NodeinfoApp, Some(0), 99), DbSource::Physical, 30);
            assert_eq!(node_now(), (Some(1), Some(10), 0));
            hear(frame(4, TextMessageApp, Some(0b10), 0), DbSource::Mqtt, 40);
            assert_eq!(node_now(), (Some(0), Some(40), 1));
            // An older packet arriving late does not overwrite a newer one.
            hear(frame(5, PositionApp, Some(1), 0), DbSource::Physical, 35);
            assert_eq!(node_now(), (Some(0), Some(40), 1));
            hear(encrypted(6), DbSource::Physical, 45);
            // What an app hands its node carries no flag yet.
            hear(frame(7, TextMessageApp, None, 0), DbSource::Client, 46);
            // First heard encrypted, then decoded through another gateway.
            hear(encrypted(8), DbSource::Physical, 50);
            hear_from(
                frame(8, PositionApp, Some(1), 0),
                DbSource::Mqtt,
                "!0c0c0001",
                51,
            );
            // A node hands its app its own telemetry before adding the
            // bitfield: no flag there means unknown, not "unset".
            hear_from(
                frame(9, TelemetryApp, None, 0),
                DbSource::Physical,
                "!0a0a0001",
                52,
            );
        }
        let expect = [
            (1, Some("yes")),
            (2, Some("unset")),
            (3, Some("no")),
            (4, Some("no")),
            (5, Some("yes")),
            (6, None),
            (7, None),
            (8, Some("yes")),
            (9, None),
        ];
        let check = |db: &Database| {
            let packets = db.query_node_packets(NODE as i64, 50).unwrap();
            for (id, flag) in expect {
                let packet = packets.iter().find(|p| p.packet_id == id).unwrap();
                assert_eq!(packet.ok_to_mqtt, flag, "packet {id}");
            }
            // yes at 10 → no at 40 → yes at 51.
            assert_eq!(node_state(db), (Some(true), Some(51), 2));
        };
        check(&db);

        let filtered = |value: &str| {
            let mut ids: Vec<i64> = db
                .query_packets(&PacketFilter {
                    ok_to_mqtt: Some(value.into()),
                    limit: 50,
                    ..Default::default()
                })
                .unwrap()
                .iter()
                .map(|packet| packet.packet_id)
                .collect();
            ids.sort();
            ids
        };
        assert_eq!(filtered("yes"), [1, 5, 8]);
        assert_eq!(filtered("no"), [3, 4]);
        assert_eq!(filtered("unset"), [2]);
        assert_eq!(filtered("unknown"), [6, 7, 9]);

        // Schema v24 reads the same back from the stored raw frames.
        {
            let connection = db.conn.lock().unwrap();
            connection
                .execute_batch(
                    "UPDATE packets SET ok_to_mqtt = NULL;
                     UPDATE nodes SET ok_to_mqtt = NULL, ok_to_mqtt_at = NULL,
                                      ok_to_mqtt_changes = 0;",
                )
                .unwrap();
            migrate_v24(&connection).unwrap();
        }
        check(&db);
    }

    #[test]
    fn meshcore_adverts_are_checked_and_followed_over_time() {
        let (db, _rx) = Database::open(":memory:").unwrap();
        // Received at `heard`, as the gateway hands it over.
        let hear = |frame: Vec<u8>, heard: i64| {
            let DbWrite::Raw(raw) = meshcore_raw(frame) else {
                unreachable!()
            };
            apply_raw(&db.conn.lock().unwrap(), &raw, heard).unwrap();
        };
        let node = || {
            db.query_jraw_nodes(Some(1), 10)
                .unwrap()
                .into_iter()
                .find(|node| node.node_hash.starts_with("300a"))
                .expect("node row")
        };
        let app = |lat: i32, name: &str| {
            let mut app = vec![0x80 | 0x10 | 2];
            app.extend_from_slice(&lat.to_le_bytes());
            app.extend_from_slice(&(-3_700_000i32).to_le_bytes());
            app.extend_from_slice(name.as_bytes());
            app
        };
        let flood = (4 << 2) | 1;
        // The 3-byte hash mode: path length byte 0b10 << 6 plus the count.
        let three_byte = |hops: u8| (0x80 | hops, vec![0xab; 3 * hops as usize]);

        // First advert: 2 hops, 3-byte hashes, the node's clock 90 s ahead.
        let (len, path) = three_byte(2);
        let mut first = signed_advert(
            [0x30, 0x0a],
            flood,
            &[],
            1_000_000_090,
            &app(40_500_000, "Mover"),
        );
        first.splice(1..2, std::iter::once(len).chain(path));
        hear(first.clone(), 1_000_000_000);
        let seen = node();
        assert_eq!(seen.name.as_deref(), Some("Mover"));
        let advert = seen.advert.unwrap();
        assert_eq!(
            (advert.count, advert.min_hops, advert.hash_size),
            (1, Some(2), Some(3))
        );
        assert_eq!(advert.clock_offset, Some(90));
        assert!(!advert.name_cut);

        // The same advert again, straight from the node: a copy. It lowers
        // the closest hops but is not a new advert.
        hear(
            signed_advert(
                [0x30, 0x0a],
                flood,
                &[],
                1_000_000_090,
                &app(40_500_000, "Mover"),
            ),
            1_000_000_005,
        );
        let advert = node().advert.unwrap();
        assert_eq!((advert.count, advert.min_hops), (1, Some(0)));

        // A forged advert under its key: counted, changes nothing.
        let mut forged = signed_advert(
            [0x30, 0x0a],
            flood,
            &[],
            1_000_003_690,
            &app(41_000_000, "Evil"),
        );
        *forged.last_mut().unwrap() ^= 0x20;
        hear(forged, 1_000_003_600);
        let after_forgery = node();
        assert_eq!(after_forgery.name.as_deref(), Some("Mover"));
        assert_eq!(after_forgery.bad_announces, 1);
        assert_eq!(after_forgery.advert.unwrap().count, 1);

        // An hour later it has moved, and its name fills the 32 bytes.
        let long = "Mover with a long name!"; // 9 + 23 = 32 bytes of app data
        hear(
            signed_advert(
                [0x30, 0x0a],
                flood,
                &[],
                1_000_003_690,
                &app(40_600_000, long),
            ),
            1_000_003_600,
        );
        let moved = node();
        assert_eq!(moved.latitude, Some(40.6));
        let advert = moved.advert.unwrap();
        assert_eq!((advert.count, advert.position_changes), (2, 1));
        assert_eq!(advert.interval, Some(3_600));
        assert!(advert.name_cut);
        // That flood's path length byte is 0x00: back to 1-byte hashes.
        assert_eq!(advert.hash_size, Some(1));

        // A late copy of the first advert: stale, and it changes nothing.
        hear(first, 1_000_004_000);
        let stale = node();
        assert_eq!(stale.latitude, Some(40.6));
        assert_eq!(stale.advert.as_ref().unwrap().stale, 1);
        assert_eq!(stale.advert.unwrap().count, 2);

        // Its clock jumps back a day: a new advert all the same.
        hear(
            signed_advert(
                [0x30, 0x0a],
                (4 << 2) | 2,
                &[],
                900_000_000,
                &app(40_600_000, "Mover"),
            ),
            1_000_007_200,
        );
        let reset = node();
        assert_eq!(reset.name.as_deref(), Some("Mover"));
        let advert = reset.advert.unwrap();
        assert_eq!((advert.count, advert.clock_backsteps), (3, 1));
        assert_eq!(advert.clock_offset, Some(900_000_000 - 1_000_007_200));
        // A zero-hop advert says nothing about the hash size: it stays.
        assert_eq!(advert.hash_size, Some(1));
    }

    #[test]
    fn meshcore_nodes_show_feature_fields_and_firmware_tags() {
        let (db, _rx) = Database::open(":memory:").unwrap();
        let node = |db: &Database| {
            db.query_jraw_nodes(Some(1), 10)
                .unwrap()
                .into_iter()
                .find(|node| node.name.as_deref() == Some("Tag Rep"))
                .expect("node row")
        };
        let sent = std::cell::Cell::new(1_765_000_000u32);
        let advert = |feat1, feat2| {
            sent.set(sent.get() + 3600);
            meshcore_raw(featured_advert(
                [0x30, 0x01],
                sent.get(),
                feat1,
                feat2,
                "Tag Rep",
            ))
        };

        db.apply(advert(None, Some(0x995A))).unwrap();
        let zeph = node(&db);
        assert_eq!((zeph.advert_feat1, zeph.advert_feat2), (None, Some(0x995A)));
        assert_eq!(zeph.firmware.as_deref(), Some("ZephCore 1.19.1"));
        assert_eq!(
            zeph.feat2_decoded.as_deref(),
            Some("'Z' · 0x99 = minor 19, patch 1")
        );
        assert_eq!(zeph.node_type, Some(2));

        // Frame details show the fields as sent and what FEAT2 names.
        let frames = db.query_raw_frames(Some(1), 10).unwrap();
        assert_eq!(frames[0].advert_feat1, None);
        assert_eq!(frames[0].advert_feat2, Some(0x995A));
        assert_eq!(frames[0].firmware.as_deref(), Some("ZephCore 1.19.1"));

        // The same node reflashed: OxiMesh, then Nexus.
        db.apply(advert(None, Some(0x104F))).unwrap();
        assert_eq!(node(&db).firmware.as_deref(), Some("OxiMesh 0.2.0"));
        db.apply(advert(None, Some(0x1A4A))).unwrap();
        let nexus = node(&db);
        assert_eq!(nexus.firmware.as_deref(), Some("Nexus build 302"));
        assert_eq!(
            nexus.feat2_decoded.as_deref(),
            Some("'J' · 0x1A = upstream patch 3, Nexus release 2")
        );

        // Stock MeshCore: no feature fields, nothing named.
        db.apply(advert(None, None)).unwrap();
        let stock = node(&db);
        assert_eq!((stock.advert_feat2, stock.firmware), (None, None));

        // Unknown values are kept as sent but name nothing.
        db.apply(advert(Some(0xBEEF), Some(0x1234))).unwrap();
        let other = node(&db);
        assert_eq!(
            (other.advert_feat1, other.advert_feat2),
            (Some(0xBEEF), Some(0x1234))
        );
        assert_eq!((other.firmware, other.feat2_decoded), (None, None));

        // Rows written by an older build: version 23 replays the adverts.
        db.apply(advert(Some(0x0001), Some(0x9F5A))).unwrap();
        {
            let connection = db.conn.lock().unwrap();
            connection
                .execute_batch("UPDATE jraw_nodes SET advert_feat1 = NULL, advert_feat2 = NULL;")
                .unwrap();
            migrate_v23(&connection).unwrap();
        }
        let replayed = node(&db);
        assert_eq!(replayed.advert_feat1, Some(0x0001));
        assert_eq!(replayed.advert_feat2, Some(0x9F5A));
        assert_eq!(replayed.firmware.as_deref(), Some("ZephCore 1.19.7+"));
    }

    #[test]
    fn meshcore_frames_show_names_channels_and_regions() {
        use muxtastic_core::meshcore::{MeshCoreChannel, MeshCoreKeys, MeshCoreRegion};

        let keys = MeshCoreKeys::new(
            vec![MeshCoreChannel::hashtag("#test")],
            vec![MeshCoreRegion::named("es")],
        );
        let (db, _rx) = Database::open_with_keys(":memory:", Vec::new(), keys).unwrap();
        db.apply(meshcore_raw(meshcore_advert([0x20, 0x0f], 2, "Rep One")))
            .unwrap();
        db.apply(meshcore_raw(meshcore_advert([0x20, 0xaa], 2, "Rep Two")))
            .unwrap();
        db.apply(meshcore_raw(meshcore_advert([0x20, 0x0b], 1, "Phone")))
            .unwrap();

        // Three nodes share the first key byte and stay three nodes.
        let nodes = db.query_jraw_nodes(Some(1), 10).unwrap();
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].latitude, Some(40.5));
        assert_eq!(nodes[0].longitude, Some(-3.7));

        // Region-scoped group text on #test, relayed by 200f then an unknown 9999.
        let mut plain = 1_700_000_123u32.to_le_bytes().to_vec();
        plain.push(0);
        plain.extend_from_slice(b"Ana: hola");
        let payload = MeshCoreChannel::hashtag("#test").seal(&plain);
        let code = MeshCoreRegion::named("es").transport_code(5, &payload);
        let mut frame = vec![5 << 2];
        frame.extend_from_slice(&code.to_le_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&[0x42, 0x20, 0x0f, 0x99, 0x99]);
        frame.extend_from_slice(&payload);
        db.apply(meshcore_raw(frame)).unwrap();

        // One-byte path hash 0x20 matches both repeaters, but not the phone.
        let mut short = vec![(5 << 2) | 1, 0x01, 0x20];
        short.extend_from_slice(&MeshCoreChannel::hashtag("#other").seal(&plain));
        db.apply(meshcore_raw(short)).unwrap();

        let frames = db.query_raw_frames(Some(1), 10).unwrap();
        let unknown = &frames[0];
        assert!(!unknown.decrypted);
        assert_eq!(unknown.channel_name, None);
        assert_eq!(unknown.region_code, None);
        assert_eq!(unknown.path.len(), 1);
        assert_eq!(unknown.path[0].candidates, 2);
        let mut names = unknown.path[0].names.clone();
        names.sort();
        assert_eq!(names, ["Rep One", "Rep Two"]);

        let text = &frames[1];
        assert!(text.decrypted);
        assert_eq!(text.channel_name.as_deref(), Some("#test"));
        assert_eq!(text.payload_text.as_deref(), Some("Ana: hola"));
        assert_eq!(text.sent_at, Some(1_700_000_123));
        assert_eq!(text.region.as_deref(), Some("#es"));
        assert_eq!(text.region_code, Some(i64::from(code)));
        assert_eq!(text.path[0].hash, "200f");
        assert_eq!(text.path[0].names, ["Rep One"]);
        assert_eq!(text.path[1].hash, "9999");
        assert_eq!(text.path[1].candidates, 0);

        let filtered = |filter: RawFilter| {
            db.query_raw_frames_filtered(
                &RawFilter {
                    kind: Some(1),
                    ..filter
                },
                10,
            )
            .unwrap()
        };
        let group_text = filtered(RawFilter {
            payload_type: Some(5),
            ..RawFilter::default()
        });
        assert_eq!(group_text.len(), 2);
        let decrypted = filtered(RawFilter {
            decrypted: Some(true),
            ..RawFilter::default()
        });
        assert_eq!(decrypted.len(), 1);
        assert_eq!(decrypted[0].channel_name.as_deref(), Some("#test"));
        let undecrypted = filtered(RawFilter {
            decrypted: Some(false),
            ..RawFilter::default()
        });
        assert_eq!(undecrypted.len(), 1);
        assert!(undecrypted[0].channel_name.is_none());
        let by_channel = filtered(RawFilter {
            channel_hash: Some(i64::from(MeshCoreChannel::hashtag("#test").hash)),
            ..RawFilter::default()
        });
        assert_eq!(by_channel.len(), 1);
        for (region, expected) in [("any", 1), ("#es", 1), ("unknown", 0), ("#other", 0)] {
            let found = filtered(RawFilter {
                region: Some(region.to_owned()),
                ..RawFilter::default()
            });
            assert_eq!(found.len(), expected, "region {region}");
        }
        for (search, expected) in [
            ("HOLA", 1),
            ("rep one", 3),
            ("rep two", 2),
            ("jc:#test", 1),
            ("nothing", 0),
        ] {
            let found = filtered(RawFilter {
                search: Some(search.to_owned()),
                ..RawFilter::default()
            });
            assert_eq!(found.len(), expected, "search {search}");
        }
        let options = db.query_raw_filters(1).unwrap();
        assert_eq!(options.payloads[0].label, "ADVERT");
        assert_eq!(options.payloads[0].count, 3);
        assert!(options.channels[0].label.starts_with("JC:#test"));
        assert!(options.channels[1].label.ends_with("(no key)"));
        assert_eq!(options.regions[0].count, 1);
        assert_eq!(options.regions[1].value, "#es");

        let advert = &frames[2];
        assert_eq!(advert.latitude, Some(40.5));
        assert_eq!(advert.sent_at, Some(1_700_000_000));
        assert!(advert.sender.is_none());
    }

    fn meshcore_position_is_unset(db: &Database) -> bool {
        let nodes = db.query_jraw_nodes(Some(1), 10).unwrap();
        nodes[0].latitude.is_none() && nodes[0].longitude.is_none()
    }

    #[test]
    fn meshcore_copies_group_into_packets_with_last_hops() {
        use muxtastic_core::meshcore::{MeshCoreChannel, MeshCoreKeys, MeshCoreRegion};

        let keys = MeshCoreKeys::new(Vec::new(), vec![MeshCoreRegion::named("es")]);
        let (db, _rx) = Database::open_with_keys(":memory:", Vec::new(), keys).unwrap();
        db.apply(meshcore_raw(meshcore_advert([0x20, 0x0f], 2, "Rep One")))
            .unwrap();
        db.apply(meshcore_raw(meshcore_advert([0x30, 0x0a], 2, "Rep Two")))
            .unwrap();

        // One region-scoped Public message heard three times: straight from
        // the sender, via Rep One, and via Rep One then Rep Two.
        let mut plain = 1_700_000_123u32.to_le_bytes().to_vec();
        plain.push(0);
        plain.extend_from_slice(b"Ana: hola");
        let payload = MeshCoreChannel::public().seal(&plain);
        let code = MeshCoreRegion::named("es").transport_code(5, &payload);
        let copy = |path: &[u8]| {
            let mut frame = vec![5 << 2];
            frame.extend_from_slice(&code.to_le_bytes());
            frame.extend_from_slice(&[0, 0]);
            frame.push(path.len() as u8);
            frame.extend_from_slice(path);
            frame.extend_from_slice(&payload);
            meshcore_raw(frame)
        };
        db.apply(copy(&[])).unwrap();
        db.apply(copy(&[0x20])).unwrap();
        db.apply(copy(&[0x20, 0x30])).unwrap();

        // A discovery round answered by Rep One, and a trace past Rep One.
        let mut request = vec![(11 << 2) | 2, 0x00, 0x80, 0x04];
        request.extend_from_slice(&9u32.to_le_bytes());
        db.apply(meshcore_raw(request)).unwrap();
        let mut response = vec![(11 << 2) | 2, 0x00, 0x92, 20];
        response.extend_from_slice(&9u32.to_le_bytes());
        let rep_one = advert_signer([0x20, 0x0f]).verifying_key().to_bytes();
        response.extend_from_slice(&rep_one);
        db.apply(meshcore_raw(response)).unwrap();
        let mut trace = vec![(9 << 2) | 2, 0x01, 48];
        trace.extend_from_slice(&7u32.to_le_bytes());
        trace.extend_from_slice(&0u32.to_le_bytes());
        trace.push(0x00);
        trace.extend_from_slice(&[0x20, 0x30]);
        db.apply(meshcore_raw(trace)).unwrap();

        assert_eq!(db.query_raw_frames(Some(1), 50).unwrap().len(), 8);
        let grouped = db
            .query_raw_frames_filtered(
                &RawFilter {
                    kind: Some(1),
                    group: true,
                    ..RawFilter::default()
                },
                50,
            )
            .unwrap();
        assert_eq!(grouped.len(), 6);
        let message = grouped
            .iter()
            .find(|packet| packet.payload_type == Some(5))
            .unwrap();
        assert_eq!(message.reception_count, 3);
        assert_eq!(message.gateway_count, 1);
        assert_eq!(message.region.as_deref(), Some("#es"));
        assert!(message.decrypted);
        let last_hops: Vec<Option<(&str, Vec<String>)>> = message
            .receptions
            .iter()
            .map(|copy| {
                copy.last_hop
                    .as_ref()
                    .map(|hop| (hop.via, hop.node.names.clone()))
            })
            .collect();
        assert_eq!(
            last_hops,
            [
                None,
                Some(("repeater", vec!["Rep One".to_owned()])),
                Some(("repeater", vec!["Rep Two".to_owned()])),
            ]
        );

        // Filtering by path hash size and by text still sees the copies.
        let by_size = |size: i64| {
            db.query_raw_frames_filtered(
                &RawFilter {
                    kind: Some(1),
                    group: true,
                    path_hash_size: Some(size),
                    ..RawFilter::default()
                },
                50,
            )
            .unwrap()
            .len()
        };
        assert_eq!(by_size(1), 5);
        assert_eq!(by_size(2), 0);
        let found = db
            .query_raw_frames_filtered(
                &RawFilter {
                    kind: Some(1),
                    group: true,
                    search: Some("rep two".to_owned()),
                    ..RawFilter::default()
                },
                50,
            )
            .unwrap();
        assert!(found.iter().any(|packet| packet.payload_type == Some(5)));

        // Chat: the MeshCore message carries its region; network filters.
        let meshcore = db.query_messages_on(None, Some("meshcore"), 10).unwrap();
        assert_eq!(meshcore.len(), 1);
        assert_eq!(meshcore[0].region.as_deref(), Some("#es"));
        assert!(db
            .query_messages_on(None, Some("meshtastic"), 10)
            .unwrap()
            .is_empty());

        // Traces: the discovery round and the trace.
        let traces = db.query_meshcore_traces(10).unwrap();
        assert_eq!(traces.len(), 2);
        let round = traces
            .iter()
            .find(|entry| entry.kind == "discover")
            .unwrap();
        assert_eq!(round.requests.len(), 1);
        assert_eq!(round.responses.len(), 1);
        assert_eq!(round.responses[0].node.as_ref().unwrap().names, ["Rep One"]);
        assert_eq!(round.responses[0].snr_at_node, Some(5.0));
        let traced = traces.iter().find(|entry| entry.kind == "trace").unwrap();
        assert_eq!(traced.route.len(), 2);

        // Every copy view carries Δf, CR and SF, under the names Meshtastic
        // receptions use.
        let expected = RxDiagnostics {
            rx_frequency_error: Some(-321.0),
            rx_coding_rate: Some(1),
            rx_sf_tier: Some(0x1A),
        };
        assert!(message
            .receptions
            .iter()
            .all(|copy| copy.diagnostics == expected));
        assert!(meshcore[0]
            .meshcore_receptions
            .iter()
            .all(|copy| copy.diagnostics == expected));
        assert_eq!(meshcore[0].meshcore_receptions.len(), 3);
        assert_eq!(traced.copies[0].diagnostics, expected);
        assert_eq!(round.requests[0].diagnostics, expected);
        assert_eq!(round.responses[0].diagnostics, expected);
        let json = serde_json::to_value(&meshcore[0].meshcore_receptions[0]).unwrap();
        assert_eq!(json["rx_frequency_error"], -321.0);
        assert_eq!(json["rx_coding_rate"], 1);
        assert_eq!(json["rx_sf_tier"], 0x1A);
        assert_eq!(traced.copies[0].snrs, [12.0]);

        // Last hops seen by the gateway: Rep One relayed the message once and
        // the trace once; it was heard directly for its advert and answer.
        let relays = db.query_meshcore_relays(0x1122_3344, 10).unwrap();
        assert_eq!(relays.frames, 8);
        // Group text straight from the sender, and the discovery request.
        assert_eq!(relays.unattributed, 2);
        let count = |via: &str, name: &str| {
            relays
                .relays
                .iter()
                .find(|relay| relay.via == via && relay.node.names == [name])
                .map(|relay| relay.frames)
        };
        assert_eq!(count("repeater", "Rep One"), Some(2));
        assert_eq!(count("repeater", "Rep Two"), Some(1));
        assert_eq!(count("sender", "Rep One"), Some(2));
        assert_eq!(count("sender", "Rep Two"), Some(1));
        assert_eq!(db.query_meshcore_gateways().unwrap(), ["!11223344"]);

        let stats = db.query_jraw_stats(1).unwrap();
        let packets = stats
            .cards
            .iter()
            .find(|card| card.label == "Packets")
            .unwrap();
        assert_eq!(packets.value, 6.0);
        let regions = stats
            .tables
            .iter()
            .find(|table| table.title == "Regions")
            .unwrap();
        assert!(regions
            .rows
            .iter()
            .any(|row| row.label == "#es" && row.count == 1));
    }

    #[test]
    fn meshcore_group_text_appears_in_chat_and_stats() {
        use muxtastic_core::meshcore::{MeshCoreChannel, MeshCoreKeys};

        let keys = MeshCoreKeys::new(vec![MeshCoreChannel::hashtag("#test")], Vec::new());
        let (db, _rx) = Database::open_with_keys(":memory:", Vec::new(), keys).unwrap();
        let group = |channel: MeshCoreChannel, path: &[u8], text: &str| {
            let mut plain = 1_700_000_123u32.to_le_bytes().to_vec();
            plain.push(0);
            plain.extend_from_slice(text.as_bytes());
            let mut frame = vec![(5 << 2) | 1, path.len() as u8];
            frame.extend_from_slice(path);
            frame.extend_from_slice(&channel.seal(&plain));
            meshcore_raw(frame)
        };
        // The same message heard twice over different paths, plus two others.
        db.apply(group(MeshCoreChannel::public(), &[0x20], "Ana: hola"))
            .unwrap();
        db.apply(group(MeshCoreChannel::public(), &[0x20, 0x30], "Ana: hola"))
            .unwrap();
        db.apply(group(
            MeshCoreChannel::hashtag("#test"),
            &[],
            "Bo: probando",
        ))
        .unwrap();
        db.apply(group(MeshCoreChannel::hashtag("#secret"), &[], "X: hidden"))
            .unwrap();
        db.apply(write(
            text_packet(7, 42, 0, "meshtastic"),
            DbSource::Physical,
        ))
        .unwrap();

        let all = db.query_messages(None, 10).unwrap();
        assert_eq!(all.len(), 3);
        let ana = all.iter().find(|message| message.sender == "Ana").unwrap();
        assert_eq!(ana.channel_name, "JC:Public");
        assert_eq!(ana.text, "hola");
        assert_eq!(ana.network, "meshcore");
        assert_eq!(ana.reception_count, 2);
        let paths: Vec<Vec<&str>> = ana
            .meshcore_receptions
            .iter()
            .map(|heard| heard.path.iter().map(|hop| hop.hash.as_str()).collect())
            .collect();
        assert_eq!(paths, [vec!["20"], vec!["20", "30"]]);
        assert_eq!(ana.hop_start, Some(1));
        assert_eq!(ana.sent_at, Some(1_700_000_123));
        assert!(ana.decrypted);

        let test = db.query_messages(Some("JC:#test"), 10).unwrap();
        assert_eq!(test.len(), 1);
        assert_eq!(test[0].sender, "Bo");
        assert!(db
            .query_messages(Some("JC:#secret"), 10)
            .unwrap()
            .is_empty());

        // A Meshtastic copy of Ana's message bridged onto a JC:Public channel
        // replaces the decrypted one instead of doubling it.
        db.conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO messages (packet_id, from_num, to_num, channel, channel_name,
                                       text, rx_time, via_mqtt, received_at)
                 VALUES (99, 42, 0, 5, 'JC:Public', 'hola', 0, 0, ?1)",
                params![ana.received_at],
            )
            .unwrap();
        let public = db.query_messages(Some("JC:Public"), 10).unwrap();
        assert_eq!(public.len(), 1);
        assert_eq!(public[0].network, "meshtastic");
        // The bridged copy carries the MeshCore paths.
        assert_eq!(public[0].meshcore_receptions.len(), 2);
        assert_eq!(db.query_messages(None, 10).unwrap().len(), 3);

        let channels = db.query_channels().unwrap();
        assert!(channels.iter().any(|channel| channel.key == "JC:Public"));
        assert!(channels.iter().any(|channel| channel.key == "JC:#test"));

        let stats = db.query_jraw_stats(1).unwrap();
        let frames = stats
            .cards
            .iter()
            .find(|card| card.label == "Frames")
            .unwrap();
        assert_eq!(frames.value, 4.0);
        let table = |title: &str| {
            stats
                .tables
                .iter()
                .find(|table| table.title == title)
                .unwrap()
                .rows
                .iter()
                .map(|row| (row.label.as_str(), row.count))
                .collect::<Vec<_>>()
        };
        let channels = table("Channels");
        assert!(channels.contains(&("JC:Public", 1)));
        assert!(channels.contains(&("JC:#test", 1)));
        assert_eq!(channels.len(), 3);
        assert_eq!(table("Payload types"), [("GRP_TXT", 4)]);
        let channel_table = stats
            .tables
            .iter()
            .find(|table| table.title == "Channels")
            .unwrap();
        assert!(channel_table.pie);
        assert_eq!(channel_table.total, 3);
        assert!(table("Top chat senders").contains(&("Ana", 1)));
        assert!(db.query_jraw_stats(2).unwrap().tables.len() >= 3);
    }

    #[test]
    fn records_jraw_nodes_from_adverts() {
        let db = database();
        let advert = signed_advert(
            [0x20, 0x0b],
            (4 << 2) | 2,
            &[0x11, 0x22],
            1_700_000_000,
            b"\x80Node",
        );
        let raw = |kind, frame| {
            DbWrite::Raw(Box::new(RawTunnelFrame {
                kind,
                source: RawTunnelSource::Physical,
                sequence: 1,
                frame,
                gateway: 0x1122_3344,
                channel: 0,
                rx_time: 100,
                rssi: Some(-60),
                snr: Some(5.0),
                frequency_error: None,
                coding_rate: None,
                sf_tier: None,
            }))
        };
        db.apply(raw(RawTunnelKind::MeshCore, advert.clone()))
            .unwrap();
        db.apply(raw(RawTunnelKind::MeshCore, advert)).unwrap();

        let mut announce = vec![0x01, 3];
        announce.extend_from_slice(&[0xAB; 16]);
        announce.push(0x00);
        announce.extend_from_slice(&[0x11; 64]);
        announce.extend_from_slice(&[0x22; 10]);
        announce.extend_from_slice(&[0x33; 10]);
        announce.extend_from_slice(&[0x44; 64]);
        announce.extend_from_slice(b"Reticulum Node");
        db.apply(raw(RawTunnelKind::RNode, announce)).unwrap();
        // That announce's signature is made up: it is counted, not trusted.
        // A genuine one names its node.
        db.apply(raw(RawTunnelKind::RNode, rns_vector("nomadnet")))
            .unwrap();

        assert!(meshcore_position_is_unset(&db));
        let meshcore = db.query_jraw_nodes(Some(1), 10).unwrap();
        assert_eq!(meshcore.len(), 1);
        assert_eq!(meshcore[0].name.as_deref(), Some("Node"));
        assert_eq!(meshcore[0].frames, 2);
        assert_eq!(meshcore[0].gateway_id, "!11223344");

        let reticulum = db.query_jraw_nodes(Some(2), 10).unwrap();
        assert_eq!(reticulum.len(), 2);
        let forged = reticulum
            .iter()
            .find(|node| node.node_hash == "abababababababababababababababab")
            .expect("forged announce node");
        assert_eq!(forged.name, None);
        assert_eq!(forged.bad_announces, 1);
        let genuine = reticulum
            .iter()
            .find(|node| node.node_hash == "8e484af42dd1c865a87fb2d16a5d8e63")
            .expect("genuine announce node");
        assert_eq!(genuine.name.as_deref(), Some("Test Node"));
        assert_eq!(genuine.bad_announces, 0);
    }

    #[test]
    fn records_nexus_diagnostics() {
        let db = database();
        let diagnostics = NexusDiagnostics {
            frequency_error: Some(-123.0),
            coding_rate: Some(3),
            sf_tier: Some(0x1A),
        };
        db.apply(write_with_diagnostics(
            text_packet(12, 42, 0, "diag"),
            diagnostics,
            DbSource::Physical,
        ))
        .unwrap();

        let messages = db.query_messages(None, 10).unwrap();
        assert_eq!(messages[0].rx_frequency_error, Some(-123.0));
        assert_eq!(messages[0].rx_coding_rate, Some(3));
        assert_eq!(messages[0].rx_sf_tier, Some(0x1A));

        db.apply(DbWrite::Raw(Box::new(RawTunnelFrame {
            kind: RawTunnelKind::MeshCore,
            source: RawTunnelSource::Physical,
            sequence: 4,
            frame: vec![0x09, 0x00, 0xAA, 0xBB, b'x'],
            gateway: 0x1122_3344,
            channel: 0,
            rx_time: 100,
            rssi: Some(-60),
            snr: Some(5.0),
            frequency_error: Some(-50.0),
            coding_rate: Some(4),
            sf_tier: Some(0x09),
        })))
        .unwrap();

        let raw = db.query_raw_frames(Some(1), 10).unwrap();
        assert_eq!(raw[0].frequency_error, Some(-50.0));
        assert_eq!(raw[0].coding_rate, Some(4));
        assert_eq!(raw[0].sf_tier, Some(0x09));
    }

    #[test]
    fn migrates_v1_databases() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                r#"
CREATE TABLE packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT, packet_id INTEGER NOT NULL,
    from_num INTEGER NOT NULL, to_num INTEGER NOT NULL, channel INTEGER NOT NULL,
    portnum INTEGER, transport INTEGER NOT NULL, via_mqtt INTEGER NOT NULL,
    rx_time INTEGER NOT NULL, rx_snr REAL, rx_rssi INTEGER, hop_limit INTEGER,
    hop_start INTEGER, received_at INTEGER NOT NULL
);
CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT, packet_id INTEGER NOT NULL,
    from_num INTEGER NOT NULL, to_num INTEGER NOT NULL, channel INTEGER NOT NULL,
    text TEXT NOT NULL, rx_time INTEGER NOT NULL, rx_snr REAL, rx_rssi INTEGER,
    hop_limit INTEGER, hop_start INTEGER, via_mqtt INTEGER NOT NULL,
    received_at INTEGER NOT NULL
);
CREATE TABLE raw_frames (
    id INTEGER PRIMARY KEY AUTOINCREMENT, kind INTEGER NOT NULL,
    gateway INTEGER NOT NULL, sequence INTEGER NOT NULL, channel INTEGER NOT NULL,
    rx_time INTEGER NOT NULL, rx_rssi INTEGER, rx_snr REAL, frame BLOB NOT NULL,
    frame_len INTEGER NOT NULL, route_type INTEGER, payload_type INTEGER,
    route_name TEXT, payload_name TEXT, path_hex TEXT, sender_hash TEXT,
    destination_hash TEXT, channel_hash INTEGER, node_name TEXT, public_key BLOB,
    received_at INTEGER NOT NULL
);
INSERT INTO packets
    (packet_id, from_num, to_num, channel, transport, via_mqtt, rx_time, received_at)
    VALUES (5, 42, 0, 0, 1, 0, 100, 100);
INSERT INTO packets
    (packet_id, from_num, to_num, channel, transport, via_mqtt, rx_time, received_at)
    VALUES (5, 42, 0, 0, 1, 0, 100, 101);
PRAGMA user_version = 1;
"#,
            )
            .unwrap();

        init_schema(&connection).unwrap();
        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 27);
        let packets: i64 = connection
            .query_row("SELECT COUNT(*) FROM packets", [], |row| row.get(0))
            .unwrap();
        assert_eq!(packets, 1, "migration should deduplicate packets");
        let index: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index' AND name = 'idx_packets_packet'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(index, 1);
        let receptions: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND name = 'packet_receptions'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(receptions, 1);
        let traces: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND name = 'traceroutes'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(traces, 1);
        for (table, column) in [
            ("packets", "rx_frequency_error"),
            ("packets", "rx_coding_rate"),
            ("packets", "source"),
            ("packets", "reception_count"),
            ("packets", "gateway_count"),
            ("packets", "best_snr"),
            ("packets", "best_rssi"),
            ("packets", "bytes"),
            ("packets", "relay_node"),
            ("packet_receptions", "relay_node"),
            ("messages", "rx_frequency_error"),
            ("messages", "rx_coding_rate"),
            ("messages", "source"),
            ("nodes", "source"),
            ("raw_frames", "frequency_error"),
            ("raw_frames", "coding_rate"),
            ("raw_frames", "sf_tier"),
            ("raw_frames", "source"),
            ("packets", "rx_sf_tier"),
            ("packet_receptions", "rx_sf_tier"),
            ("messages", "rx_sf_tier"),
            ("node_sf", "sf_tier"),
            ("jraw_nodes", "sf_tier"),
        ] {
            assert!(
                column_exists(&connection, table, column).unwrap(),
                "{table}.{column}"
            );
        }
    }

    #[test]
    fn jraw_chunks_do_not_pollute_packet_stats() {
        let db = database();
        let mut encrypted = b"JRAW".to_vec();
        encrypted.extend_from_slice(&[1, 1, 1, 0, 1]);
        encrypted.extend_from_slice(b"frame");
        let packet = pb::MeshPacket {
            id: 7,
            from: 42,
            payload_variant: Some(pb::mesh_packet::PayloadVariant::Encrypted(encrypted)),
            ..Default::default()
        };
        db.apply(write(
            pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::Packet(packet)),
            },
            DbSource::Physical,
        ))
        .unwrap();
        assert_eq!(db.query_stats().unwrap().totals.packets, 0);
    }

    #[test]
    fn applies_a_batch_of_writes() {
        let db = database();
        db.apply_batch(vec![
            write(text_packet(10, 42, 0, "first"), DbSource::Physical),
            write(text_packet(11, 42, 0, "second"), DbSource::Physical),
        ])
        .unwrap();
        let stats = db.query_stats().unwrap();
        assert_eq!(stats.totals.packets, 2);
        assert_eq!(stats.totals.messages, 2);
    }

    #[test]
    fn identical_receptions_are_stored_once() {
        let db = database();
        // An MQTT loop redelivers the very same reception over and over.
        for _ in 0..5 {
            db.apply(write_reception(
                text_packet(40, 42, 0, "looped"),
                None,
                DbSource::Mqtt,
                "!00000009",
            ))
            .unwrap();
        }
        // A genuine second hearing has different signal values and is kept.
        db.apply(write_reception(
            with_snr(text_packet(40, 42, 0, "looped"), -3.0),
            None,
            DbSource::Mqtt,
            "!00000009",
        ))
        .unwrap();

        assert_eq!(db.query_receptions(42, 40).unwrap().len(), 2);
        assert_eq!(db.query_raw_frames(Some(3), 10).unwrap().len(), 2);
        let messages = db.query_messages(None, 10).unwrap();
        assert_eq!(messages[0].reception_count, 2);
        assert_eq!(messages[0].gateway_count, 1);
        assert_eq!(messages[0].best_snr, Some(6.5));
        let stats = db.query_stats().unwrap();
        assert_eq!(stats.totals.receptions, 2);
        assert_eq!(stats.totals.meshtastic_frames, 2);
        let filters = db.query_packet_filters().unwrap();
        assert_eq!(filters.gateways[0].value, "!00000009");
        assert_eq!(filters.gateways[0].count, 2);
        assert_eq!(db.query_nodes().unwrap().len(), 0);
    }

    fn position_packet(id: u32, from: u32, position: pb::Position) -> pb::FromRadio {
        let data = pb::Data {
            portnum: pb::PortNum::PositionApp as i32,
            payload: position.encode_to_vec(),
            ..Default::default()
        };
        pb::FromRadio {
            id: 0,
            payload_variant: Some(from_radio::PayloadVariant::Packet(pb::MeshPacket {
                id,
                from,
                to: 0xFFFF_FFFF,
                rx_time: 200,
                transport_mechanism: pb::mesh_packet::TransportMechanism::TransportLora as i32,
                payload_variant: Some(pb::mesh_packet::PayloadVariant::Decoded(data)),
                ..Default::default()
            })),
        }
    }

    #[test]
    fn an_incomplete_position_never_stores_zero_coordinates() {
        let db = database();
        // Half a coordinate pair is not a position: the node is noted, but no
        // 0-degree placeholder is stored for the missing half.
        db.apply(write(
            position_packet(
                50,
                42,
                pb::Position {
                    latitude_i: Some(404_168_000),
                    ..Default::default()
                },
            ),
            DbSource::Physical,
        ))
        .unwrap();
        let node = db.query_node(42).unwrap().expect("node");
        assert_eq!(node.latitude_i, None);
        assert_eq!(node.longitude_i, None);

        db.apply(write(
            position_packet(
                51,
                42,
                pb::Position {
                    latitude_i: Some(404_168_000),
                    longitude_i: Some(-37_038_000),
                    altitude: Some(650),
                    ..Default::default()
                },
            ),
            DbSource::Physical,
        ))
        .unwrap();
        // A later packet without a fix (or reporting 0, 0) changes nothing.
        db.apply(write(
            position_packet(
                52,
                42,
                pb::Position {
                    latitude_i: Some(0),
                    longitude_i: Some(0),
                    ..Default::default()
                },
            ),
            DbSource::Physical,
        ))
        .unwrap();
        let node = db.query_node(42).unwrap().expect("node");
        assert_eq!(node.latitude_i, Some(404_168_000));
        assert_eq!(node.longitude_i, Some(-37_038_000));
        assert_eq!(node.altitude, Some(650));
    }

    #[test]
    fn a_known_channel_name_is_used_for_opaque_packets() {
        let db = database();
        let packet = pb::MeshPacket {
            id: 60,
            from: 42,
            to: 0xFFFF_FFFF,
            channel: 0x1f,
            transport_mechanism: pb::mesh_packet::TransportMechanism::TransportMqtt as i32,
            payload_variant: Some(pb::mesh_packet::PayloadVariant::Encrypted(vec![1, 2, 3, 4])),
            ..Default::default()
        };
        db.apply(DbWrite::Frame {
            frame: Box::new(pb::FromRadio {
                id: 0,
                payload_variant: Some(from_radio::PayloadVariant::Packet(packet)),
            }),
            diagnostics: None,
            source: DbSource::Mqtt,
            receiver: Some("!0000002a".to_owned()),
            channel_name: Some("LongFast".to_owned()),
        })
        .unwrap();

        let packets = db
            .query_packets(&PacketFilter {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].channel_name, "LongFast");
        // The channel hash survives, and nothing leaks into the node's own
        // channel table.
        assert_eq!(packets[0].channel, OPAQUE_CHANNEL_BASE + 0x1f);
        assert!(!packets[0].decrypted);
        let connection = db.conn.lock().unwrap();
        let rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM channels", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn favorites_follow_each_sources_node_db_and_app_changes() {
        let db = database();
        let (source, x, y, z) = (
            0x0a0a_0001_u32,
            0x0b0b_0001_u32,
            0x0b0b_0002_u32,
            0x0b0b_0003_u32,
        );
        let receiver = format!("!{source:08x}");
        let now = now_unix();
        let apply = |variant: from_radio::PayloadVariant,
                     source_kind: DbSource,
                     receiver: Option<&str>,
                     at: i64| {
            let connection = db.conn.lock().unwrap();
            apply_write(
                &connection,
                DbWrite::Frame {
                    frame: Box::new(pb::FromRadio {
                        id: 0,
                        payload_variant: Some(variant),
                    }),
                    diagnostics: None,
                    source: source_kind,
                    receiver: receiver.map(str::to_owned),
                    channel_name: None,
                },
                &[],
                at,
            )
            .unwrap();
        };
        let node_info = |num: u32, favorite: bool| {
            from_radio::PayloadVariant::NodeInfo(pb::NodeInfo {
                num,
                is_favorite: favorite,
                ..Default::default()
            })
        };
        let admin = |variant: pb::admin_message::PayloadVariant| {
            from_radio::PayloadVariant::Packet(pb::MeshPacket {
                id: 77,
                from: source,
                to: source,
                payload_variant: Some(pb::mesh_packet::PayloadVariant::Decoded(pb::Data {
                    portnum: pb::PortNum::AdminApp as i32,
                    payload: pb::AdminMessage {
                        payload_variant: Some(variant),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                    ..Default::default()
                })),
                ..Default::default()
            })
        };
        {
            let connection = db.conn.lock().unwrap();
            for num in [x, y, z] {
                connection
                    .execute(
                        "INSERT INTO telemetry (received_at, node_num, kind, source, metrics) VALUES (?1, ?2, 'device', 'mqtt', '{}')",
                        params![now, i64::from(num)],
                    )
                    .unwrap();
            }
        }
        let favorites = || {
            let mut out: Vec<(u32, Vec<String>)> = db
                .query_telemetry_latest(3_600)
                .unwrap()
                .into_iter()
                .filter(|node| !node.favorite_of.is_empty())
                .map(|node| (node.node_num, node.favorite_of))
                .collect();
            out.sort();
            out
        };
        let mine = || vec![receiver.clone()];

        // The node DB on connect: x is a favorite, y is not; the source itself never counts.
        apply(
            from_radio::PayloadVariant::MyInfo(pb::MyNodeInfo {
                my_node_num: source,
                ..Default::default()
            }),
            DbSource::Physical,
            Some(&receiver),
            now - 100,
        );
        apply(
            node_info(source, true),
            DbSource::Physical,
            Some(&receiver),
            now - 100,
        );
        apply(
            node_info(x, true),
            DbSource::Physical,
            Some(&receiver),
            now - 100,
        );
        apply(
            node_info(y, false),
            DbSource::Physical,
            Some(&receiver),
            now - 100,
        );
        assert_eq!(favorites(), vec![(x, mine())]);

        // Node infos from MQTT or without a receiver say nothing about a source.
        apply(
            node_info(z, true),
            DbSource::Mqtt,
            Some(&receiver),
            now - 90,
        );
        apply(node_info(z, true), DbSource::Physical, None, now - 90);
        assert_eq!(favorites(), vec![(x, mine())]);

        // The app changes favorites through the mux.
        apply(
            admin(pb::admin_message::PayloadVariant::SetFavoriteNode(y)),
            DbSource::Client,
            None,
            now - 80,
        );
        apply(
            admin(pb::admin_message::PayloadVariant::RemoveFavoriteNode(x)),
            DbSource::Client,
            None,
            now - 80,
        );
        assert_eq!(favorites(), vec![(y, mine())]);
        // Admin aimed at another node is that node's business, not this source's.
        let mut remote = admin(pb::admin_message::PayloadVariant::SetFavoriteNode(z));
        if let from_radio::PayloadVariant::Packet(packet) = &mut remote {
            packet.to = 0x0c0c_0001;
        }
        apply(remote, DbSource::Client, None, now - 70);
        assert_eq!(favorites(), vec![(y, mine())]);

        // A new node DB without y: y was dropped from the source's node DB.
        apply(
            from_radio::PayloadVariant::MyInfo(pb::MyNodeInfo {
                my_node_num: source,
                ..Default::default()
            }),
            DbSource::Physical,
            Some(&receiver),
            now - 50,
        );
        apply(
            node_info(x, true),
            DbSource::Physical,
            Some(&receiver),
            now - 50,
        );
        assert_eq!(favorites(), vec![(x, mine())]);
    }

    #[test]
    fn text_messages_keep_their_reply_id() {
        let db = database();
        let reply = |id: u32, reply_id: u32| {
            let mut frame = text_packet(id, 42, 0, "🟢 JT RT:\nCU:1.0% AT:0.0%");
            if let Some(from_radio::PayloadVariant::Packet(packet)) = &mut frame.payload_variant {
                if let Some(pb::mesh_packet::PayloadVariant::Decoded(data)) =
                    &mut packet.payload_variant
                {
                    data.reply_id = reply_id;
                }
            }
            frame
        };
        db.apply(write_reception(
            reply(501, 77),
            None,
            DbSource::Physical,
            "!0000002b",
        ))
        .unwrap();
        db.apply(write_reception(
            reply(502, 0),
            None,
            DbSource::Physical,
            "!0000002b",
        ))
        .unwrap();
        let read = |connection: &Connection| -> Vec<(i64, Option<i64>)> {
            connection
                .prepare("SELECT packet_id, reply_id FROM messages ORDER BY packet_id")
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        let connection = db.conn.lock().unwrap();
        assert_eq!(read(&connection), [(501, Some(77)), (502, None)]);
        // Schema v26 reads it back from the raw frames of older messages.
        connection
            .execute_batch("UPDATE messages SET reply_id = NULL")
            .unwrap();
        migrate_v26(&connection).unwrap();
        assert_eq!(read(&connection), [(501, Some(77)), (502, None)]);
    }

    fn telemetry_packet(id: u32, from: u32, payload: Vec<u8>) -> pb::FromRadio {
        pb::FromRadio {
            id: 0,
            payload_variant: Some(from_radio::PayloadVariant::Packet(pb::MeshPacket {
                id,
                from,
                to: u32::MAX,
                payload_variant: Some(pb::mesh_packet::PayloadVariant::Decoded(pb::Data {
                    portnum: pb::PortNum::TelemetryApp as i32,
                    payload,
                    ..Default::default()
                })),
                ..Default::default()
            })),
        }
    }

    fn telemetry_bytes(variant: pb::telemetry::Variant) -> Vec<u8> {
        pb::Telemetry {
            variant: Some(variant),
            ..Default::default()
        }
        .encode_to_vec()
    }

    #[test]
    fn telemetry_and_gateway_status_are_kept_once_and_flagged() {
        let db = database();
        let gateway = 0x1234_abcd;
        let physical = |frame| write_reception(frame, None, DbSource::Physical, "!1234abcd");
        let status = |variant| pb::FromRadio {
            id: 0,
            payload_variant: Some(variant),
        };

        // The gateway's own LocalStats, sent to its app.
        db.apply(physical(telemetry_packet(
            11,
            gateway,
            telemetry_bytes(pb::telemetry::Variant::LocalStats(pb::LocalStats {
                uptime_seconds: 3_600,
                channel_utilization: 140.0,
                heap_total_bytes: 276_488,
                heap_free_bytes: 140_532,
                noise_floor: -94,
                num_packets_rx: 1_000,
                ..Default::default()
            })),
        )))
        .unwrap();
        // Another node's weather, heard by the gateway and over MQTT: once.
        let weather = telemetry_packet(
            20,
            0x0bad_cafe,
            telemetry_bytes(pb::telemetry::Variant::EnvironmentMetrics(
                pb::EnvironmentMetrics {
                    temperature: Some(21.5),
                    relative_humidity: Some(40.0),
                    ..Default::default()
                },
            )),
        );
        db.apply(physical(weather.clone())).unwrap();
        db.apply(write_reception(weather, None, DbSource::Mqtt, "!11223344"))
            .unwrap();
        // A payload that is not telemetry at all: kept, as `invalid`.
        db.apply(physical(telemetry_packet(
            30,
            0x0bad_f00d,
            vec![0xff, 0xff, 0xff],
        )))
        .unwrap();
        // Status straight from the node; a queue answer to one sent packet
        // and anything over MQTT are not the node's periodic status.
        db.apply(physical(status(from_radio::PayloadVariant::QueueStatus(
            pb::QueueStatus {
                free: 16,
                maxlen: 16,
                ..Default::default()
            },
        ))))
        .unwrap();
        db.apply(physical(status(from_radio::PayloadVariant::QueueStatus(
            pb::QueueStatus {
                free: 3,
                maxlen: 16,
                mesh_packet_id: 77,
                ..Default::default()
            },
        ))))
        .unwrap();
        db.apply(write_reception(
            status(from_radio::PayloadVariant::QueueStatus(pb::QueueStatus {
                free: 1,
                ..Default::default()
            })),
            None,
            DbSource::Mqtt,
            "!11223344",
        ))
        .unwrap();
        db.apply(physical(status(from_radio::PayloadVariant::MyInfo(
            pb::MyNodeInfo {
                my_node_num: gateway,
                reboot_count: 12,
                nodedb_count: 200,
                ..Default::default()
            },
        ))))
        .unwrap();
        db.apply(physical(status(from_radio::PayloadVariant::Metadata(
            pb::DeviceMetadata {
                firmware_version: "2.8.301".into(),
                role: pb::config::device_config::Role::ClientMute as i32,
                ..Default::default()
            },
        ))))
        .unwrap();

        let rows: i64 = db
            .reader()
            .query_row("SELECT COUNT(*) FROM telemetry", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            rows, 6,
            "local, environment, invalid, queue, myinfo, metadata"
        );

        let nodes = db.query_telemetry_latest(3_600).unwrap();
        assert_eq!(nodes[0].node_num, gateway, "gateways come first");
        assert!(nodes[0].gateway);
        let kinds: Vec<&str> = nodes[0].kinds.keys().map(String::as_str).collect();
        assert_eq!(kinds, ["local", "metadata", "myinfo", "queue"]);
        let local = &nodes[0].kinds["local"];
        assert!(local.local);
        assert_eq!(local.metrics["noise_floor"], -94);
        assert_eq!(local.metrics["heap_free_bytes"], 140_532);
        assert_eq!(nodes[0].kinds["queue"].metrics["free"], 16);
        assert_eq!(nodes[0].kinds["myinfo"].metrics["reboot_count"], 12);
        assert_eq!(nodes[0].kinds["metadata"].metrics["role"], "CLIENT_MUTE");
        assert_eq!(nodes[0].flags.len(), 1);
        assert_eq!(nodes[0].flags[0].field, "channel_utilization");

        let weather = nodes
            .iter()
            .find(|node| node.node_num == 0x0bad_cafe)
            .unwrap();
        assert!(!weather.gateway);
        assert_eq!(weather.kinds["environment"].metrics["temperature"], 21.5);
        assert_eq!(
            weather.kinds["environment"].gateway.as_deref(),
            Some("!1234abcd")
        );
        let broken = nodes
            .iter()
            .find(|node| node.node_num == 0x0bad_f00d)
            .unwrap();
        assert_eq!(broken.kinds["invalid"].metrics["payload_hex"], "ffffff");

        // Retention: telemetry expires with the rest of the history.
        db.conn
            .lock()
            .unwrap()
            .execute("UPDATE telemetry SET received_at = 1000", [])
            .unwrap();
        assert!(db.cleanup_older_than(1).unwrap() >= 6);
        let rows: i64 = db
            .reader()
            .query_row("SELECT COUNT(*) FROM telemetry", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 0);
    }
}
