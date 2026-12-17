//! ADS-B history: raw frames, aircraft and position tracks.
//!
//! Batches arrive as JRAW type 3 frames (see `muxtastic_core::adsb`). Every
//! frame is stored with a status, bad ones included, so a problem shows up
//! in the UI instead of disappearing. Frames that decode feed a
//! [`Tracker`], whose state is written to `adsb_aircraft`.

use std::collections::HashMap;

use anyhow::Result;
use muxtastic_core::adsb::{self, Decoded, Message, PositionQuality, Tracker};
use muxtastic_core::raw_tunnel::RawTunnelFrame;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

/// The same frame from another receiver, or the same receiver by another
/// path (its own MQTT echo), within this time is stored but counted once.
/// One receiver hearing identical bytes again is a new transmission:
/// aircraft repeat unchanged velocity and identification messages often.
const DUPLICATE_MS: u64 = 2_000;
/// Positions kept per aircraft in an aircraft list answer.
const TRAIL_POINTS: usize = 120;
/// How far back a trail goes.
const TRAIL_SECS: i64 = 20 * 60;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS adsb_frames (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at INTEGER NOT NULL,
    received_ms INTEGER NOT NULL,
    gateway INTEGER NOT NULL,
    source TEXT NOT NULL,
    rssi INTEGER,
    df INTEGER NOT NULL,
    icao INTEGER,
    type_code INTEGER,
    frame BLOB NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_adsb_frames_time ON adsb_frames(received_at);
CREATE INDEX IF NOT EXISTS idx_adsb_frames_icao ON adsb_frames(icao, received_at);

CREATE TABLE IF NOT EXISTS adsb_aircraft (
    icao INTEGER PRIMARY KEY,
    non_icao INTEGER NOT NULL DEFAULT 0,
    callsign TEXT,
    category INTEGER,
    squawk TEXT,
    emergency INTEGER,
    altitude_ft INTEGER,
    altitude_gnss INTEGER NOT NULL DEFAULT 0,
    on_ground INTEGER NOT NULL DEFAULT 0,
    latitude REAL,
    longitude REAL,
    position_at INTEGER,
    position_quality TEXT,
    ground_speed_kt REAL,
    track_deg REAL,
    airspeed_kt REAL,
    airspeed_true INTEGER NOT NULL DEFAULT 0,
    heading_deg REAL,
    vertical_rate_fpm INTEGER,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    messages INTEGER NOT NULL DEFAULT 0,
    last_gateway INTEGER,
    last_rssi INTEGER,
    best_rssi INTEGER
);
CREATE INDEX IF NOT EXISTS idx_adsb_aircraft_seen ON adsb_aircraft(last_seen);

CREATE TABLE IF NOT EXISTS adsb_positions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    icao INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    latitude REAL NOT NULL,
    longitude REAL NOT NULL,
    altitude_ft INTEGER,
    quality TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_adsb_positions_icao ON adsb_positions(icao, received_at);
CREATE INDEX IF NOT EXISTS idx_adsb_positions_time ON adsb_positions(received_at);
"#;

/// Writer-side state: the tracker and recently seen frames.
#[derive(Default)]
pub(crate) struct AdsbState {
    tracker: Tracker,
    /// Frame -> when, and which receiver and path it came from.
    recent: HashMap<[u8; adsb::FRAME_LEN], (u64, u32, &'static str)>,
    /// Used when the receiving node has no position of its own.
    pub(crate) reference: Option<(f64, f64)>,
}

/// One stored frame, for the AVR feed.
#[derive(Debug, Clone)]
pub struct AdsbFeedFrame {
    pub frame: [u8; adsb::FRAME_LEN],
    pub gateway: u32,
    pub received_ms: u64,
    pub rssi: i8,
    /// Not a repeat of a frame already fed.
    pub first_copy: bool,
}

/// Store one batch. Returns the frames for the live feed.
pub(crate) fn apply_batch(
    connection: &Connection,
    state: &mut AdsbState,
    raw: &RawTunnelFrame,
    now_ms: u64,
) -> Result<Vec<AdsbFeedFrame>> {
    let (entries, leftover) = adsb::parse_batch(&raw.frame);
    let received_at = (now_ms / 1000) as i64;
    let source = raw.source.as_str();
    let gateway = i64::from(raw.gateway);

    if leftover > 0 || entries.is_empty() {
        // A batch that is not a whole number of entries: keep the bytes so
        // the bad batch is visible.
        let stray = if entries.is_empty() {
            raw.frame.len()
        } else {
            leftover
        };
        let bytes = raw.frame[raw.frame.len() - stray..].to_vec();
        connection
            .prepare_cached(
                "INSERT INTO adsb_frames (received_at, received_ms, gateway, source, rssi, df,
                 icao, type_code, frame, status, summary)
                 VALUES (?1, ?2, ?3, ?4, NULL, -1, NULL, NULL, ?5, 'bad_batch', ?6)",
            )?
            .execute(params![
                received_at,
                now_ms as i64,
                gateway,
                source,
                bytes,
                format!("{stray} bytes do not make a whole 17-byte entry"),
            ])?;
    }

    state
        .recent
        .retain(|_, (seen, _, _)| now_ms.saturating_sub(*seen) < DUPLICATE_MS);
    let receiver = receiver_position(connection, raw.gateway)?.or(state.reference);
    let newest_offset = entries
        .iter()
        .map(|entry| entry.offset_ms)
        .max()
        .unwrap_or(0);
    let mut feed = Vec::with_capacity(entries.len());

    for entry in entries {
        // The batch left the node shortly after its newest frame.
        let frame_ms = now_ms.saturating_sub(u64::from(newest_offset - entry.offset_ms));
        let decoded = adsb::decode(&entry.frame);
        let duplicate = state
            .recent
            .get(&entry.frame)
            .is_some_and(|(_, gateway, path)| (*gateway, *path) != (raw.gateway, source));
        if !duplicate {
            state
                .recent
                .insert(entry.frame, (frame_ms, raw.gateway, source));
        }

        let status = if decoded.crc_error {
            "crc"
        } else if decoded.icao.is_none() {
            "not_adsb"
        } else if duplicate {
            "duplicate"
        } else if matches!(decoded.message, Message::OtherAdsb) {
            "other"
        } else {
            "ok"
        };
        let summary = summarize(&decoded);
        connection
            .prepare_cached(
                "INSERT INTO adsb_frames (received_at, received_ms, gateway, source, rssi, df,
                 icao, type_code, frame, status, summary)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?
            .execute(params![
                (frame_ms / 1000) as i64,
                frame_ms as i64,
                gateway,
                source,
                i64::from(entry.rssi),
                i64::from(decoded.df),
                decoded.icao.map(i64::from),
                decoded.type_code.map(i64::from),
                entry.frame.to_vec(),
                status,
                summary,
            ])?;

        feed.push(AdsbFeedFrame {
            frame: entry.frame,
            gateway: raw.gateway,
            received_ms: frame_ms,
            rssi: entry.rssi,
            first_copy: !duplicate,
        });

        if duplicate {
            continue;
        }
        let Some(update) = state.tracker.apply(&decoded, frame_ms, receiver) else {
            continue;
        };
        store_aircraft(
            connection,
            &update.aircraft,
            frame_ms,
            raw.gateway,
            entry.rssi,
        )?;
        if update.new_position {
            if let Some((latitude, longitude)) = update.aircraft.position {
                connection
                    .prepare_cached(
                        "INSERT INTO adsb_positions (icao, received_at, latitude, longitude,
                         altitude_ft, quality) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )?
                    .execute(params![
                        i64::from(update.aircraft.icao),
                        (frame_ms / 1000) as i64,
                        latitude,
                        longitude,
                        update.aircraft.altitude_ft,
                        update
                            .aircraft
                            .position_quality
                            .map(PositionQuality::as_str),
                    ])?;
            }
        }
    }
    Ok(feed)
}

fn receiver_position(connection: &Connection, gateway: u32) -> Result<Option<(f64, f64)>> {
    let row: Option<(Option<i64>, Option<i64>)> = connection
        .prepare_cached("SELECT latitude_i, longitude_i FROM nodes WHERE num = ?1")?
        .query_row(params![i64::from(gateway)], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()?;
    Ok(match row {
        Some((Some(lat), Some(lon))) if lat != 0 || lon != 0 => {
            Some((lat as f64 / 1e7, lon as f64 / 1e7))
        }
        _ => None,
    })
}

fn store_aircraft(
    connection: &Connection,
    aircraft: &adsb::Aircraft,
    frame_ms: u64,
    gateway: u32,
    rssi: i8,
) -> Result<()> {
    let seen = (frame_ms / 1000) as i64;
    let position_at = aircraft
        .position
        .map(|_| (aircraft.position_ms / 1000) as i64);
    // The tracker forgets an aircraft after ten quiet minutes and starts
    // with nothing after a restart, so empty values keep what is stored.
    connection
        .prepare_cached(
            "INSERT INTO adsb_aircraft (icao, non_icao, callsign, category, squawk, emergency,
                altitude_ft, altitude_gnss, on_ground, latitude, longitude, position_at,
                position_quality, ground_speed_kt, track_deg, airspeed_kt, airspeed_true,
                heading_deg, vertical_rate_fpm, first_seen, last_seen, messages, last_gateway,
                last_rssi, best_rssi)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                ?17, ?18, ?19, ?20, ?20, 1, ?21, ?22, ?22)
             ON CONFLICT(icao) DO UPDATE SET
                non_icao = excluded.non_icao,
                callsign = COALESCE(excluded.callsign, callsign),
                category = COALESCE(excluded.category, category),
                squawk = COALESCE(excluded.squawk, squawk),
                emergency = COALESCE(excluded.emergency, emergency),
                altitude_ft = CASE WHEN excluded.on_ground = 1 THEN NULL
                                   ELSE COALESCE(excluded.altitude_ft, altitude_ft) END,
                altitude_gnss = excluded.altitude_gnss,
                on_ground = excluded.on_ground,
                latitude = COALESCE(excluded.latitude, latitude),
                longitude = COALESCE(excluded.longitude, longitude),
                position_at = COALESCE(excluded.position_at, position_at),
                position_quality = COALESCE(excluded.position_quality, position_quality),
                ground_speed_kt = COALESCE(excluded.ground_speed_kt, ground_speed_kt),
                track_deg = COALESCE(excluded.track_deg, track_deg),
                airspeed_kt = COALESCE(excluded.airspeed_kt, airspeed_kt),
                airspeed_true = excluded.airspeed_true,
                heading_deg = COALESCE(excluded.heading_deg, heading_deg),
                vertical_rate_fpm = COALESCE(excluded.vertical_rate_fpm, vertical_rate_fpm),
                last_seen = MAX(last_seen, excluded.last_seen),
                messages = messages + 1,
                last_gateway = excluded.last_gateway,
                last_rssi = excluded.last_rssi,
                best_rssi = MAX(COALESCE(best_rssi, -999), excluded.best_rssi)",
        )?
        .execute(params![
            i64::from(aircraft.icao),
            aircraft.non_icao,
            aircraft.callsign,
            aircraft.category.map(i64::from),
            aircraft.squawk,
            aircraft.emergency.map(i64::from),
            aircraft.altitude_ft,
            aircraft.altitude_gnss,
            aircraft.on_ground,
            aircraft.position.map(|p| p.0),
            aircraft.position.map(|p| p.1),
            position_at,
            aircraft.position_quality.map(PositionQuality::as_str),
            aircraft.ground_speed_kt,
            aircraft.track_deg,
            aircraft.airspeed_kt,
            aircraft.airspeed_true,
            aircraft.heading_deg,
            aircraft.vertical_rate_fpm,
            seen,
            i64::from(gateway),
            i64::from(rssi),
        ])?;
    Ok(())
}

/// One line describing a frame, for the frame list.
fn summarize(decoded: &Decoded) -> String {
    let address = decoded.icao.map(adsb::icao_hex).unwrap_or_default();
    match &decoded.message {
        Message::Identification { callsign, category } => {
            format!("{address} ident {callsign} (cat {category})")
        }
        Message::AirbornePosition {
            altitude_ft,
            gnss,
            cpr,
        } => format!(
            "{address} position {} {} {}",
            altitude_ft.map_or("alt ?".into(), |alt| format!("{alt} ft")),
            if *gnss { "GNSS" } else { "baro" },
            if cpr.odd { "odd" } else { "even" },
        ),
        Message::SurfacePosition { speed_kt, cpr, .. } => format!(
            "{address} surface {} {}",
            speed_kt.map_or("speed ?".into(), |speed| format!("{speed} kt")),
            if cpr.odd { "odd" } else { "even" },
        ),
        Message::Velocity {
            ground_speed_kt,
            track_deg,
            airspeed_kt,
            heading_deg,
            vertical_rate_fpm,
            ..
        } => {
            let mut parts = vec![format!("{address} velocity")];
            if let (Some(speed), Some(track)) = (ground_speed_kt, track_deg) {
                parts.push(format!("{speed:.0} kt {track:.0}°"));
            }
            if let Some(speed) = airspeed_kt {
                parts.push(format!("airspeed {speed:.0} kt"));
            }
            if let Some(heading) = heading_deg {
                parts.push(format!("heading {heading:.0}°"));
            }
            if let Some(rate) = vertical_rate_fpm {
                parts.push(format!("{rate:+} ft/min"));
            }
            parts.join(" ")
        }
        Message::Status { squawk, emergency } => {
            format!("{address} squawk {squawk} emergency {emergency}")
        }
        Message::OtherAdsb => format!(
            "{address} type code {}",
            decoded.type_code.map_or("?".into(), |tc| tc.to_string())
        ),
        Message::NotAdsb => format!("DF{}: address not recoverable", decoded.df),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AdsbAircraft {
    pub icao: String,
    pub non_icao: bool,
    pub callsign: Option<String>,
    pub category: Option<i64>,
    pub squawk: Option<String>,
    pub emergency: Option<i64>,
    pub altitude_ft: Option<i64>,
    pub altitude_gnss: bool,
    pub on_ground: bool,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub position_at: Option<i64>,
    pub position_quality: Option<String>,
    pub ground_speed_kt: Option<f64>,
    pub track_deg: Option<f64>,
    pub airspeed_kt: Option<f64>,
    pub airspeed_true: bool,
    pub heading_deg: Option<f64>,
    pub vertical_rate_fpm: Option<i64>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub messages: i64,
    pub last_gateway: Option<String>,
    pub last_rssi: Option<i64>,
    pub best_rssi: Option<i64>,
    /// Recent positions, oldest first: `[lat, lon, altitude_ft, unix, quality]`.
    pub trail: Vec<(f64, f64, Option<i64>, i64, String)>,
}

pub(crate) fn query_aircraft(connection: &Connection, since: i64) -> Result<Vec<AdsbAircraft>> {
    let mut statement = connection.prepare_cached(
        "SELECT icao, non_icao, callsign, category, squawk, emergency, altitude_ft,
            altitude_gnss, on_ground, latitude, longitude, position_at, position_quality,
            ground_speed_kt, track_deg, airspeed_kt, airspeed_true, heading_deg,
            vertical_rate_fpm, first_seen, last_seen, messages, last_gateway, last_rssi, best_rssi
         FROM adsb_aircraft WHERE last_seen >= ?1 ORDER BY last_seen DESC LIMIT 2000",
    )?;
    let mut aircraft = statement
        .query_map(params![since], |row| {
            Ok(AdsbAircraft {
                icao: adsb::icao_hex(row.get::<_, i64>(0)? as u32),
                non_icao: row.get(1)?,
                callsign: row.get(2)?,
                category: row.get(3)?,
                squawk: row.get(4)?,
                emergency: row.get(5)?,
                altitude_ft: row.get(6)?,
                altitude_gnss: row.get(7)?,
                on_ground: row.get(8)?,
                latitude: row.get(9)?,
                longitude: row.get(10)?,
                position_at: row.get(11)?,
                position_quality: row.get(12)?,
                ground_speed_kt: row.get(13)?,
                track_deg: row.get(14)?,
                airspeed_kt: row.get(15)?,
                airspeed_true: row.get(16)?,
                heading_deg: row.get(17)?,
                vertical_rate_fpm: row.get(18)?,
                first_seen: row.get(19)?,
                last_seen: row.get(20)?,
                messages: row.get(21)?,
                last_gateway: row
                    .get::<_, Option<i64>>(22)?
                    .map(|gateway| format!("!{:08x}", gateway as u32)),
                last_rssi: row.get(23)?,
                best_rssi: row.get(24)?,
                trail: Vec::new(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut trail = connection.prepare_cached(
        "SELECT latitude, longitude, altitude_ft, received_at, quality FROM (
            SELECT id, latitude, longitude, altitude_ft, received_at, quality
            FROM adsb_positions WHERE icao = ?1 AND received_at >= ?2
            ORDER BY received_at DESC, id DESC LIMIT ?3)
         ORDER BY received_at, id",
    )?;
    for plane in &mut aircraft {
        let Some(position_at) = plane.position_at else {
            continue;
        };
        let icao = i64::from_str_radix(&plane.icao, 16).unwrap_or(0);
        plane.trail = trail
            .query_map(
                params![icao, position_at - TRAIL_SECS, TRAIL_POINTS as i64],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
    }
    Ok(aircraft)
}

#[derive(Debug, Clone, Serialize)]
pub struct AdsbFrameRow {
    pub id: i64,
    pub received_ms: i64,
    pub gateway: String,
    pub source: String,
    pub rssi: Option<i64>,
    pub df: i64,
    pub icao: Option<String>,
    pub type_code: Option<i64>,
    pub hex: String,
    pub status: String,
    pub summary: String,
}

pub(crate) fn query_frames(
    connection: &Connection,
    icao: Option<u32>,
    limit: usize,
) -> Result<Vec<AdsbFrameRow>> {
    let mut statement = connection.prepare_cached(
        "SELECT id, received_ms, gateway, source, rssi, df, icao, type_code, frame, status, summary
         FROM adsb_frames WHERE (?1 IS NULL OR icao = ?1)
         ORDER BY id DESC LIMIT ?2",
    )?;
    let rows = statement
        .query_map(params![icao.map(i64::from), limit as i64], |row| {
            let frame: Vec<u8> = row.get(8)?;
            Ok(AdsbFrameRow {
                id: row.get(0)?,
                received_ms: row.get(1)?,
                gateway: format!("!{:08x}", row.get::<_, i64>(2)? as u32),
                source: row.get(3)?,
                rssi: row.get(4)?,
                df: row.get(5)?,
                icao: row
                    .get::<_, Option<i64>>(6)?
                    .map(|icao| adsb::icao_hex(icao as u32)),
                type_code: row.get(7)?,
                hex: frame.iter().map(|byte| format!("{byte:02X}")).collect(),
                status: row.get(9)?,
                summary: row.get(10)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct AdsbStats {
    pub frames_hour: i64,
    pub frames_day: i64,
    /// Frames in the last day by status (`ok`, `crc`, `not_adsb`, ...).
    pub statuses: Vec<(String, i64)>,
    /// Frames in the last day per receiving node.
    pub gateways: Vec<(String, i64)>,
    pub aircraft_hour: i64,
    pub aircraft_day: i64,
    pub last_frame_ms: Option<i64>,
}

pub(crate) fn query_stats(connection: &Connection, now: i64) -> Result<AdsbStats> {
    let count = |sql: &str, since: i64| -> Result<i64> {
        Ok(connection
            .prepare_cached(sql)?
            .query_row(params![since], |row| row.get(0))?)
    };
    let day = now - 86_400;
    let hour = now - 3_600;
    let frames = "SELECT COUNT(*) FROM adsb_frames WHERE received_at >= ?1";
    let aircraft = "SELECT COUNT(*) FROM adsb_aircraft WHERE last_seen >= ?1";
    let grouped = |sql: &str| -> Result<Vec<(String, i64)>> {
        Ok(connection
            .prepare_cached(sql)?
            .query_map(params![day], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    };
    Ok(AdsbStats {
        frames_hour: count(frames, hour)?,
        frames_day: count(frames, day)?,
        statuses: grouped(
            "SELECT status, COUNT(*) FROM adsb_frames WHERE received_at >= ?1
             GROUP BY status ORDER BY 2 DESC",
        )?,
        gateways: grouped(
            "SELECT printf('!%08x', gateway), COUNT(*) FROM adsb_frames WHERE received_at >= ?1
             GROUP BY gateway ORDER BY 2 DESC",
        )?,
        aircraft_hour: count(aircraft, hour)?,
        aircraft_day: count(aircraft, day)?,
        last_frame_ms: connection
            .prepare_cached("SELECT MAX(received_ms) FROM adsb_frames")?
            .query_row([], |row| row.get(0))?,
    })
}

/// Delete up to `chunk` raw frames and track points older than `hours`,
/// and aircraft not heard for `days` (each when set).
pub(crate) fn cleanup(
    connection: &Connection,
    now: i64,
    hours: u64,
    days: u64,
    chunk: usize,
) -> Result<usize> {
    let mut removed = 0;
    if hours > 0 {
        let cutoff = now.saturating_sub(hours.saturating_mul(3_600).min(i64::MAX as u64) as i64);
        // One chunk per table; the caller repeats while chunks come back full,
        // so the writer is never locked out for long.
        for table in ["adsb_frames", "adsb_positions"] {
            removed += connection.execute(
                &format!(
                    "DELETE FROM {table} WHERE id IN
                     (SELECT id FROM {table} WHERE received_at < ?1 LIMIT ?2)"
                ),
                params![cutoff, chunk as i64],
            )?;
        }
    }
    if days > 0 {
        let cutoff = now.saturating_sub(days.saturating_mul(86_400).min(i64::MAX as u64) as i64);
        removed += connection.execute(
            "DELETE FROM adsb_aircraft WHERE last_seen < ?1",
            params![cutoff],
        )?;
    }
    Ok(removed)
}
