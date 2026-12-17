//! ADS-B (Mode S extended squitter) frames from OxiMesh's JRAW type 3.
//!
//! OxiMesh `SETADSB ON` turns an LR2021 radio into a 1090 MHz receiver and
//! sends what it hears to the phone in batches (one JRAW chunk):
//!
//! ```text
//! up to 14 entries of 17 bytes:
//!   0..1   ms since the batch's first frame (u16, little-endian)
//!   2      RSSI in dBm (i8)
//!   3..16  the frame, 14 bytes (112-bit Mode S)
//! ```
//!
//! The radio checks parity and then writes the parity bytes back itself, so
//! only frames whose parity is not overlaid with the address are useful:
//! DF17 (ADS-B) and DF18 (TIS-B, ADS-R, non-transponder ADS-B). Other
//! downlink formats are kept and labelled, never decoded into an aircraft.
//!
//! Decoding follows "The 1090 Megahertz Riddle" (Junzi Sun): identification,
//! airborne and surface position (CPR, global and local), altitude,
//! velocity, and the squawk from aircraft-status messages.

use std::collections::HashMap;
use std::f64::consts::PI;

/// Bytes per batch entry: offset, RSSI, frame.
pub const ENTRY_LEN: usize = 17;
/// A whole Mode S long frame.
pub const FRAME_LEN: usize = 14;
/// Even and odd CPR frames further apart than this are not combined.
pub const CPR_PAIR_MS: u64 = 10_000;
/// A position this old is no longer a reference for local CPR decoding.
pub const LOCAL_REF_MS: u64 = 60_000;
/// Airborne positions further than this from the receiver are implausible
/// (the radio horizon at 45,000 ft is about 450 km).
pub const MAX_RANGE_KM: f64 = 600.0;
/// Aircraft not heard for this long are forgotten by the tracker.
pub const FORGET_MS: u64 = 10 * 60_000;

/// One frame from a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchEntry {
    pub offset_ms: u16,
    pub rssi: i8,
    pub frame: [u8; FRAME_LEN],
}

/// Split a JRAW type 3 payload into frames. The second value counts
/// trailing bytes that did not make a whole entry.
pub fn parse_batch(bytes: &[u8]) -> (Vec<BatchEntry>, usize) {
    let mut entries = Vec::with_capacity(bytes.len() / ENTRY_LEN);
    let (chunks, rest) = bytes.as_chunks::<ENTRY_LEN>();
    for entry in chunks {
        let mut frame = [0u8; FRAME_LEN];
        frame.copy_from_slice(&entry[3..]);
        entries.push(BatchEntry {
            offset_ms: u16::from_le_bytes([entry[0], entry[1]]),
            rssi: entry[2] as i8,
            frame,
        });
    }
    (entries, rest.len())
}

/// The Mode S CRC remainder of a whole frame: 0 when the parity is right
/// (for DF17/18, whose parity is not overlaid with an address).
pub fn crc_remainder(frame: &[u8]) -> u32 {
    // Polynomial division of the data bits, XORed with the parity sent.
    const GENERATOR: u64 = 0x1FFF409;
    let data_bits = frame.len() * 8 - 24;
    let mut remainder: u64 = 0;
    for index in 0..data_bits {
        let bit = u64::from((frame[index / 8] >> (7 - index % 8)) & 1);
        remainder = (remainder << 1) | bit;
        if remainder & (1 << 24) != 0 {
            remainder ^= GENERATOR;
        }
    }
    for _ in 0..24 {
        remainder <<= 1;
        if remainder & (1 << 24) != 0 {
            remainder ^= GENERATOR;
        }
    }
    let parity = (u32::from(frame[frame.len() - 3]) << 16)
        | (u32::from(frame[frame.len() - 2]) << 8)
        | u32::from(frame[frame.len() - 1]);
    (remainder as u32 & 0xFF_FFFF) ^ parity
}

/// What one frame says.
#[derive(Debug, Clone, PartialEq)]
pub struct Decoded {
    /// Downlink format (first 5 bits).
    pub df: u8,
    /// DF18 control field.
    pub cf: Option<u8>,
    /// The 24-bit address, for DF17/18 only.
    pub icao: Option<u32>,
    /// DF18 with an address that is not an ICAO aircraft address.
    pub non_icao: bool,
    /// ADS-B type code, for DF17/18.
    pub type_code: Option<u8>,
    /// The parity is wrong (should not happen: the radio checks it).
    pub crc_error: bool,
    pub message: Message,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Identification {
        category: u8,
        callsign: String,
    },
    AirbornePosition {
        altitude_ft: Option<i32>,
        /// Altitude from GNSS height (TC 20-22) instead of the barometer.
        gnss: bool,
        cpr: Cpr,
    },
    SurfacePosition {
        /// Ground speed in knots, if reported.
        speed_kt: Option<f64>,
        track_deg: Option<f64>,
        cpr: Cpr,
    },
    Velocity {
        /// Ground speed and track (subtypes 1, 2).
        ground_speed_kt: Option<f64>,
        track_deg: Option<f64>,
        /// Airspeed and heading (subtypes 3, 4).
        airspeed_kt: Option<f64>,
        airspeed_true: bool,
        heading_deg: Option<f64>,
        vertical_rate_fpm: Option<i32>,
    },
    Status {
        squawk: String,
        emergency: u8,
    },
    /// A DF17/18 message type that is not decoded (TC 0, 23-27, 29-31).
    OtherAdsb,
    /// Not DF17/18: the address is overlaid on the parity and lost.
    NotAdsb,
}

/// CPR-encoded position from one frame.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Cpr {
    pub odd: bool,
    /// 17-bit values scaled to 0..1.
    pub lat: f64,
    pub lon: f64,
}

fn bits(frame: &[u8], start: usize, len: usize) -> u64 {
    // `start` counts from 1, as the Mode S documents do.
    let mut value = 0u64;
    for index in start - 1..start - 1 + len {
        value = (value << 1) | u64::from((frame[index / 8] >> (7 - index % 8)) & 1);
    }
    value
}

const CALLSIGN_CHARS: &[u8; 64] =
    b"#ABCDEFGHIJKLMNOPQRSTUVWXYZ##### ###############0123456789######";

pub fn decode(frame: &[u8; FRAME_LEN]) -> Decoded {
    let df = frame[0] >> 3;
    let crc_error = crc_remainder(frame) != 0;
    if df != 17 && df != 18 {
        return Decoded {
            df,
            cf: None,
            icao: None,
            non_icao: false,
            type_code: None,
            crc_error: false,
            message: Message::NotAdsb,
        };
    }
    let cf = (df == 18).then_some(frame[0] & 7);
    // DF18 CF 1 and 5 carry addresses that are not ICAO aircraft addresses;
    // CF 3 is TIS-B management, 4/7 are reserved.
    let non_icao = matches!(cf, Some(1) | Some(3) | Some(5));
    let icao = (u32::from(frame[1]) << 16) | (u32::from(frame[2]) << 8) | u32::from(frame[3]);
    let me = &frame[4..11];
    let tc = me[0] >> 3;
    let message = if matches!(cf, Some(3) | Some(4) | Some(7)) {
        Message::OtherAdsb
    } else {
        decode_me(me, tc)
    };
    Decoded {
        df,
        cf,
        icao: Some(icao),
        non_icao,
        type_code: Some(tc),
        crc_error,
        message,
    }
}

fn decode_me(me: &[u8], tc: u8) -> Message {
    match tc {
        1..=4 => {
            let callsign: String = (0..8)
                .map(|index| CALLSIGN_CHARS[bits(me, 9 + index * 6, 6) as usize] as char)
                .collect();
            Message::Identification {
                category: me[0] & 7,
                callsign: callsign.trim_end().to_string(),
            }
        }
        5..=8 => {
            let movement = bits(me, 6, 7) as u8;
            let track_valid = bits(me, 13, 1) == 1;
            let track = bits(me, 14, 7) as f64 * 360.0 / 128.0;
            Message::SurfacePosition {
                speed_kt: surface_speed(movement),
                track_deg: track_valid.then_some(track),
                cpr: cpr(me),
            }
        }
        9..=18 | 20..=22 => {
            let gnss = tc >= 20;
            let raw = bits(me, 9, 12) as u32;
            let altitude_ft = if gnss {
                // GNSS height in metres.
                (raw != 0).then(|| (f64::from(raw) * 3.28084).round() as i32)
            } else {
                altitude_12(raw)
            };
            Message::AirbornePosition {
                altitude_ft,
                gnss,
                cpr: cpr(me),
            }
        }
        19 => velocity(me),
        28 if bits(me, 6, 3) == 1 => Message::Status {
            emergency: bits(me, 9, 3) as u8,
            squawk: squawk(bits(me, 12, 13) as u32),
        },
        _ => Message::OtherAdsb,
    }
}

fn cpr(me: &[u8]) -> Cpr {
    Cpr {
        odd: bits(me, 22, 1) == 1,
        lat: bits(me, 23, 17) as f64 / 131_072.0,
        lon: bits(me, 40, 17) as f64 / 131_072.0,
    }
}

/// 12-bit altitude field (Q bit in the 8th position).
fn altitude_12(raw: u32) -> Option<i32> {
    if raw == 0 {
        return None;
    }
    if raw & 0x10 != 0 {
        let n = ((raw & 0xFE0) >> 1) | (raw & 0xF);
        return Some(n as i32 * 25 - 1000);
    }
    // Q = 0: Gillham code in 100 ft steps (above 50,175 ft or old
    // transponders). Rebuild the 13-bit AC field with M = 0 and decode it.
    let ac13 = ((raw & 0xFC0) << 1) | (raw & 0x3F);
    gillham(ac13)
}

/// Decode a 13-bit Gillham (Mode C) altitude field with M = 0.
fn gillham(ac13: u32) -> Option<i32> {
    // Bit order of the 13-bit field: C1 A1 C2 A2 C4 A4 M B1 Q B2 D2 B4 D4,
    // here with M and Q being the 7th and 9th bits (both 0).
    let bit = |n: u32| (ac13 >> (12 - n)) & 1;
    let (c1, a1, c2, a2, c4, a4) = (bit(0), bit(1), bit(2), bit(3), bit(4), bit(5));
    let (b1, b2, d2, b4, d4) = (bit(7), bit(9), bit(10), bit(11), bit(12));
    let d1 = bit(8); // the Q position; D1 is unused in practice
    if d1 != 0 {
        return None;
    }
    let five_hundreds_gray =
        (d2 << 7) | (d4 << 6) | (a1 << 5) | (a2 << 4) | (a4 << 3) | (b1 << 2) | (b2 << 1) | b4;
    let one_hundreds_gray = (c1 << 2) | (c2 << 1) | c4;
    let five_hundreds = gray_to_binary(five_hundreds_gray);
    let mut one_hundreds = gray_to_binary(one_hundreds_gray);
    if one_hundreds == 0 || one_hundreds == 5 || one_hundreds == 6 {
        return None;
    }
    if one_hundreds == 7 {
        one_hundreds = 5;
    }
    if five_hundreds % 2 == 1 {
        one_hundreds = 6 - one_hundreds;
    }
    Some((five_hundreds as i32 * 500 + one_hundreds as i32 * 100) - 1300)
}

fn gray_to_binary(mut value: u32) -> u32 {
    let mut mask = value >> 1;
    while mask != 0 {
        value ^= mask;
        mask >>= 1;
    }
    value
}

/// Surface movement field in knots.
fn surface_speed(movement: u8) -> Option<f64> {
    let m = f64::from(movement);
    match movement {
        0 | 125..=127 => None,
        1 => Some(0.0),
        2..=8 => Some(0.125 + (m - 2.0) * 0.125),
        9..=12 => Some(1.0 + (m - 9.0) * 0.25),
        13..=38 => Some(2.0 + (m - 13.0) * 0.5),
        39..=93 => Some(15.0 + (m - 39.0)),
        94..=108 => Some(70.0 + (m - 94.0) * 2.0),
        109..=123 => Some(100.0 + (m - 109.0) * 5.0),
        _ => Some(175.0),
    }
}

fn velocity(me: &[u8]) -> Message {
    let subtype = bits(me, 6, 3);
    let vr_raw = bits(me, 38, 9) as i32;
    let vertical_rate_fpm = (vr_raw != 0).then(|| {
        let rate = (vr_raw - 1) * 64;
        if bits(me, 37, 1) == 1 {
            -rate
        } else {
            rate
        }
    });
    let factor = if subtype == 2 || subtype == 4 {
        4.0
    } else {
        1.0
    };
    match subtype {
        1 | 2 => {
            let vew = bits(me, 15, 10) as f64;
            let vns = bits(me, 26, 10) as f64;
            let (ground_speed_kt, track_deg) = if vew == 0.0 || vns == 0.0 {
                (None, None)
            } else {
                let east = (vew - 1.0) * factor * if bits(me, 14, 1) == 1 { -1.0 } else { 1.0 };
                let north = (vns - 1.0) * factor * if bits(me, 25, 1) == 1 { -1.0 } else { 1.0 };
                let track = east.atan2(north).to_degrees().rem_euclid(360.0);
                (Some(east.hypot(north)), Some(track))
            };
            Message::Velocity {
                ground_speed_kt,
                track_deg,
                airspeed_kt: None,
                airspeed_true: false,
                heading_deg: None,
                vertical_rate_fpm,
            }
        }
        3 | 4 => {
            let heading_deg =
                (bits(me, 14, 1) == 1).then(|| bits(me, 15, 10) as f64 * 360.0 / 1024.0);
            let raw = bits(me, 26, 10) as f64;
            Message::Velocity {
                ground_speed_kt: None,
                track_deg: None,
                airspeed_kt: (raw != 0.0).then_some((raw - 1.0) * factor),
                airspeed_true: bits(me, 25, 1) == 1,
                heading_deg,
                vertical_rate_fpm,
            }
        }
        _ => Message::OtherAdsb,
    }
}

/// 13-bit Mode A identity field to the four octal squawk digits.
fn squawk(id13: u32) -> String {
    let bit = |n: u32| (id13 >> (12 - n)) & 1;
    // C1 A1 C2 A2 C4 A4 X B1 D1 B2 D2 B4 D4
    let a = (bit(5) << 2) | (bit(3) << 1) | bit(1);
    let b = (bit(11) << 2) | (bit(9) << 1) | bit(7);
    let c = (bit(4) << 2) | (bit(2) << 1) | bit(0);
    let d = (bit(12) << 2) | (bit(10) << 1) | bit(8);
    format!("{a}{b}{c}{d}")
}

/// Number of longitude zones at a latitude (1090 Riddle, NZ = 15).
pub fn nl(lat: f64) -> u32 {
    let lat = lat.abs();
    if lat < 1e-9 {
        return 59;
    }
    if (lat - 87.0).abs() < 1e-9 {
        return 2;
    }
    if lat > 87.0 {
        return 1;
    }
    let nz = 15.0;
    let a = 1.0 - (PI / (2.0 * nz)).cos();
    let b = (PI / 180.0 * lat).cos().powi(2);
    (2.0 * PI / (1.0 - a / b).acos()).floor() as u32
}

fn modulo(a: f64, b: f64) -> f64 {
    a - b * (a / b).floor()
}

/// Global airborne decoding from an even and an odd frame; the position is
/// that of the newer frame (`odd_is_newer`).
pub fn global_airborne(even: Cpr, odd: Cpr, odd_is_newer: bool) -> Option<(f64, f64)> {
    let dlat_even = 360.0 / 60.0;
    let dlat_odd = 360.0 / 59.0;
    let j = (59.0 * even.lat - 60.0 * odd.lat + 0.5).floor();
    let mut lat_even = dlat_even * (modulo(j, 60.0) + even.lat);
    let mut lat_odd = dlat_odd * (modulo(j, 59.0) + odd.lat);
    if lat_even >= 270.0 {
        lat_even -= 360.0;
    }
    if lat_odd >= 270.0 {
        lat_odd -= 360.0;
    }
    if nl(lat_even) != nl(lat_odd) {
        return None;
    }
    let (lat, cpr_lon, nl_offset) = if odd_is_newer {
        (lat_odd, odd.lon, 1)
    } else {
        (lat_even, even.lon, 0)
    };
    let nl_lat = nl(lat);
    let ni = (nl_lat as i64 - nl_offset).max(1) as f64;
    let m = (even.lon * (nl_lat as f64 - 1.0) - odd.lon * nl_lat as f64 + 0.5).floor();
    let mut lon = (360.0 / ni) * (modulo(m, ni) + cpr_lon);
    if lon >= 180.0 {
        lon -= 360.0;
    }
    Some((lat, lon))
}

/// Local decoding of one frame against a reference position within
/// 180 NM (airborne) or 45 NM (surface).
pub fn local(cpr: Cpr, reference: (f64, f64), surface: bool) -> (f64, f64) {
    let span = if surface { 90.0 } else { 360.0 };
    let i = if cpr.odd { 1.0 } else { 0.0 };
    let dlat = span / (60.0 - i);
    let (ref_lat, ref_lon) = reference;
    let j = (ref_lat / dlat).floor() + (0.5 + modulo(ref_lat, dlat) / dlat - cpr.lat).floor();
    let lat = dlat * (j + cpr.lat);
    let ni = (nl(lat) as f64 - i).max(1.0);
    let dlon = span / ni;
    let m = (ref_lon / dlon).floor() + (0.5 + modulo(ref_lon, dlon) / dlon - cpr.lon).floor();
    let mut lon = dlon * (m + cpr.lon);
    if lon >= 180.0 {
        lon -= 360.0;
    }
    (lat, lon)
}

/// Great-circle distance in km.
pub fn distance_km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (lat1, lon1) = (a.0.to_radians(), a.1.to_radians());
    let (lat2, lon2) = (b.0.to_radians(), b.1.to_radians());
    let h = ((lat2 - lat1) / 2.0).sin().powi(2)
        + lat1.cos() * lat2.cos() * ((lon2 - lon1) / 2.0).sin().powi(2);
    2.0 * 6371.0 * h.sqrt().asin()
}

/// How a position was worked out, and whether it is believable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositionQuality {
    /// Even/odd pair (global decoding).
    Global,
    /// One frame against the aircraft's previous position.
    Local,
    /// One frame against the receiver's position.
    Receiver,
    /// Decoded, but further from the receiver than [`MAX_RANGE_KM`] or
    /// a jump faster than any aircraft: kept and shown as bad data.
    Implausible,
}

impl PositionQuality {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Local => "local",
            Self::Receiver => "receiver",
            Self::Implausible => "implausible",
        }
    }
}

/// What the tracker knows about one aircraft.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Aircraft {
    pub icao: u32,
    pub non_icao: bool,
    pub callsign: Option<String>,
    pub category: Option<u8>,
    pub squawk: Option<String>,
    pub emergency: Option<u8>,
    pub altitude_ft: Option<i32>,
    pub altitude_gnss: bool,
    pub on_ground: bool,
    pub position: Option<(f64, f64)>,
    pub position_ms: u64,
    pub position_quality: Option<PositionQuality>,
    pub ground_speed_kt: Option<f64>,
    pub track_deg: Option<f64>,
    pub airspeed_kt: Option<f64>,
    pub airspeed_true: bool,
    pub heading_deg: Option<f64>,
    pub vertical_rate_fpm: Option<i32>,
    pub last_ms: u64,
    even: Option<(Cpr, u64, bool)>,
    odd: Option<(Cpr, u64, bool)>,
}

/// Follows aircraft across frames: pairs CPR frames, keeps the latest of
/// each value. Time is passed in (Unix milliseconds) so it can be tested.
#[derive(Debug, Default)]
pub struct Tracker {
    aircraft: HashMap<u32, Aircraft>,
}

/// What one frame changed.
#[derive(Debug, Clone, PartialEq)]
pub struct Update {
    pub aircraft: Aircraft,
    /// A new position was worked out from this frame.
    pub new_position: bool,
}

impl Tracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.aircraft.len()
    }

    pub fn is_empty(&self) -> bool {
        self.aircraft.is_empty()
    }

    /// Apply one decoded frame heard at `now_ms` by a receiver at
    /// `receiver` (if its position is known).
    pub fn apply(
        &mut self,
        decoded: &Decoded,
        now_ms: u64,
        receiver: Option<(f64, f64)>,
    ) -> Option<Update> {
        let icao = decoded.icao?;
        if decoded.crc_error {
            return None;
        }
        self.aircraft
            .retain(|_, aircraft| now_ms.saturating_sub(aircraft.last_ms) < FORGET_MS);
        let aircraft = self.aircraft.entry(icao).or_insert_with(|| Aircraft {
            icao,
            ..Default::default()
        });
        aircraft.icao = icao;
        aircraft.non_icao = decoded.non_icao;
        aircraft.last_ms = now_ms;
        let mut new_position = false;

        match &decoded.message {
            Message::Identification { category, callsign } => {
                aircraft.category = Some(*category);
                if !callsign.is_empty() {
                    aircraft.callsign = Some(callsign.clone());
                }
            }
            Message::AirbornePosition {
                altitude_ft,
                gnss,
                cpr,
            } => {
                aircraft.on_ground = false;
                if altitude_ft.is_some() {
                    aircraft.altitude_ft = *altitude_ft;
                    aircraft.altitude_gnss = *gnss;
                }
                new_position = locate(aircraft, *cpr, false, now_ms, receiver);
            }
            Message::SurfacePosition {
                speed_kt,
                track_deg,
                cpr,
            } => {
                aircraft.on_ground = true;
                aircraft.altitude_ft = None;
                if speed_kt.is_some() {
                    aircraft.ground_speed_kt = *speed_kt;
                }
                if track_deg.is_some() {
                    aircraft.track_deg = *track_deg;
                }
                new_position = locate(aircraft, *cpr, true, now_ms, receiver);
            }
            Message::Velocity {
                ground_speed_kt,
                track_deg,
                airspeed_kt,
                airspeed_true,
                heading_deg,
                vertical_rate_fpm,
            } => {
                if ground_speed_kt.is_some() {
                    aircraft.ground_speed_kt = *ground_speed_kt;
                    aircraft.track_deg = *track_deg;
                }
                if airspeed_kt.is_some() {
                    aircraft.airspeed_kt = *airspeed_kt;
                    aircraft.airspeed_true = *airspeed_true;
                }
                if heading_deg.is_some() {
                    aircraft.heading_deg = *heading_deg;
                }
                aircraft.vertical_rate_fpm = *vertical_rate_fpm;
            }
            Message::Status { squawk, emergency } => {
                aircraft.squawk = Some(squawk.clone());
                aircraft.emergency = Some(*emergency);
            }
            Message::OtherAdsb | Message::NotAdsb => {}
        }

        Some(Update {
            aircraft: aircraft.clone(),
            new_position,
        })
    }
}

/// Work out a position from one CPR frame. True when one was found.
fn locate(
    aircraft: &mut Aircraft,
    cpr: Cpr,
    surface: bool,
    now_ms: u64,
    receiver: Option<(f64, f64)>,
) -> bool {
    let slot = (cpr, now_ms, surface);
    if cpr.odd {
        aircraft.odd = Some(slot);
    } else {
        aircraft.even = Some(slot);
    }

    let previous = aircraft
        .position
        .filter(|_| now_ms.saturating_sub(aircraft.position_ms) < LOCAL_REF_MS)
        .filter(|_| aircraft.position_quality != Some(PositionQuality::Implausible));

    let mut found = None;
    if !surface {
        if let (Some((even, even_ms, false)), Some((odd, odd_ms, false))) =
            (aircraft.even, aircraft.odd)
        {
            if even_ms.abs_diff(odd_ms) <= CPR_PAIR_MS {
                found = global_airborne(even, odd, odd_ms >= even_ms)
                    .map(|position| (position, PositionQuality::Global));
            }
        }
    }
    if found.is_none() {
        if let Some(reference) = previous {
            found = Some((local(cpr, reference, surface), PositionQuality::Local));
        } else if let Some(reference) = receiver {
            found = Some((local(cpr, reference, surface), PositionQuality::Receiver));
        }
    }
    let Some((position, mut quality)) = found else {
        return false;
    };

    let too_far = receiver.is_some_and(|reference| {
        distance_km(reference, position) > if surface { 100.0 } else { MAX_RANGE_KM }
    });
    // A jump no aircraft could make (over 1,500 km/h) since the last fix.
    let jump = previous.is_some_and(|last| {
        let hours = now_ms.saturating_sub(aircraft.position_ms) as f64 / 3_600_000.0;
        distance_km(last, position) > 2.0 + 1_500.0 * hours
    });
    if too_far || jump || !position.0.is_finite() || position.0.abs() > 90.0 {
        quality = PositionQuality::Implausible;
    }

    aircraft.position = Some(position);
    aircraft.position_ms = now_ms;
    aircraft.position_quality = Some(quality);
    true
}

/// The frame as an AVR line (`*8D...;`), as dump1090 prints it.
pub fn avr_line(frame: &[u8]) -> String {
    let mut line = String::with_capacity(frame.len() * 2 + 3);
    line.push('*');
    for byte in frame {
        line.push_str(&format!("{byte:02X}"));
    }
    line.push_str(";\n");
    line
}

/// Upper-case hex address as aircraft databases print it.
pub fn icao_hex(icao: u32) -> String {
    format!("{icao:06X}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(hex: &str) -> [u8; FRAME_LEN] {
        let mut out = [0u8; FRAME_LEN];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
        }
        out
    }

    fn close(a: f64, b: f64, tolerance: f64) -> bool {
        (a - b).abs() <= tolerance
    }

    #[test]
    fn parity_is_zero_for_good_frames_and_not_for_a_flipped_bit() {
        for hex in [
            "8D4840D6202CC371C32CE0576098",
            "8D40621D58C382D690C8AC2863A7",
            "8D40621D58C386435CC412692AD6",
            "8D485020994409940838175B284F",
            "8DA05F219B06B6AF189400CBC33F",
        ] {
            assert_eq!(crc_remainder(&frame(hex)), 0, "{hex}");
        }
        let mut bad = frame("8D4840D6202CC371C32CE0576098");
        bad[6] ^= 0x10;
        assert_ne!(crc_remainder(&bad), 0);
        assert!(decode(&bad).crc_error);
    }

    #[test]
    fn decodes_identification() {
        let decoded = decode(&frame("8D4840D6202CC371C32CE0576098"));
        assert_eq!(decoded.df, 17);
        assert_eq!(decoded.icao, Some(0x4840D6));
        assert_eq!(decoded.type_code, Some(4));
        assert_eq!(
            decoded.message,
            Message::Identification {
                category: 0,
                callsign: "KLM1023".into()
            }
        );
    }

    #[test]
    fn decodes_an_airborne_position_globally_and_locally() {
        let even = decode(&frame("8D40621D58C382D690C8AC2863A7"));
        let odd = decode(&frame("8D40621D58C386435CC412692AD6"));
        let Message::AirbornePosition {
            altitude_ft,
            cpr: even_cpr,
            ..
        } = &even.message
        else {
            panic!("expected a position");
        };
        let Message::AirbornePosition { cpr: odd_cpr, .. } = &odd.message else {
            panic!("expected a position");
        };
        assert_eq!(*altitude_ft, Some(38_000));
        assert!(!even_cpr.odd && odd_cpr.odd);

        // The even frame is the newer one.
        let (lat, lon) = global_airborne(*even_cpr, *odd_cpr, false).unwrap();
        assert!(
            close(lat, 52.25720, 0.0001) && close(lon, 3.91937, 0.0001),
            "{lat} {lon}"
        );

        let (lat, lon) = local(*even_cpr, (52.258, 3.918), false);
        assert!(
            close(lat, 52.25720, 0.0001) && close(lon, 3.91937, 0.0001),
            "{lat} {lon}"
        );
    }

    #[test]
    fn decodes_ground_speed_and_airspeed() {
        let Message::Velocity {
            ground_speed_kt,
            track_deg,
            vertical_rate_fpm,
            ..
        } = decode(&frame("8D485020994409940838175B284F")).message
        else {
            panic!("expected velocity");
        };
        assert!(close(ground_speed_kt.unwrap(), 159.20, 0.01));
        assert!(close(track_deg.unwrap(), 182.88, 0.01));
        assert_eq!(vertical_rate_fpm, Some(-832));

        let Message::Velocity {
            airspeed_kt,
            airspeed_true,
            heading_deg,
            vertical_rate_fpm,
            ..
        } = decode(&frame("8DA05F219B06B6AF189400CBC33F")).message
        else {
            panic!("expected velocity");
        };
        assert_eq!(airspeed_kt, Some(375.0));
        assert!(airspeed_true);
        assert!(close(heading_deg.unwrap(), 243.98, 0.01));
        assert_eq!(vertical_rate_fpm, Some(-2304));
    }

    #[test]
    fn decodes_surface_positions_against_a_reference() {
        // The 1090 Riddle's surface pair, decoded locally against
        // (51.990, 4.375). Its answer, 52.32061 / 4.73473, is the odd frame.
        let odd = decode(&frame("8C4841753A8A35323FAEBDAC702D"));
        let even = decode(&frame("8C4841753AAB238733C8CD4020B1"));
        assert!(!odd.crc_error && !even.crc_error);
        let Message::SurfacePosition {
            speed_kt,
            track_deg,
            cpr,
        } = odd.message
        else {
            panic!("expected a surface position, got {:?}", odd.message);
        };
        assert!(cpr.odd);
        // Movement code 40: DO-260B gives 15-70 kt in 1 kt steps from code 39.
        assert_eq!(speed_kt, Some(16.0));
        assert!(close(track_deg.unwrap(), 98.4375, 0.001));
        let (lat, lon) = local(cpr, (51.990, 4.375), true);
        assert!(
            close(lat, 52.32061, 0.00001) && close(lon, 4.73473, 0.00001),
            "{lat} {lon}"
        );

        // The even frame, a little earlier, puts it a few hundred metres away
        // on the same airfield.
        let Message::SurfacePosition { cpr, .. } = even.message else {
            panic!("expected a surface position");
        };
        let earlier = local(cpr, (51.990, 4.375), true);
        assert!(distance_km(earlier, (lat, lon)) < 1.0);
    }

    #[test]
    fn decodes_squawk_digits() {
        // 7700: A=7 B=7 C=0 D=0 -> A1 A2 A4 B1 B2 B4 set.
        let id13 = [1, 3, 5, 7, 9, 11]
            .iter()
            .fold(0, |id, n| id | (1 << (12 - n)));
        assert_eq!(squawk(id13), "7700");
        // 1200: A=1 (A1), B=2 (B2).
        assert_eq!(squawk((1 << (12 - 1)) | (1 << (12 - 9))), "1200");
    }

    #[test]
    fn gillham_altitudes() {
        // Gray-coded altitude with Q = 0 decodes to 100 ft steps; an invalid
        // hundreds code is rejected rather than guessed.
        assert_eq!(gillham(0), None);
        let decoded = (0..(1u32 << 13))
            .filter(|ac| ac & (1 << 4) == 0 && ac & (1 << 6) == 0)
            .filter_map(gillham)
            .collect::<std::collections::BTreeSet<_>>();
        assert!(decoded.contains(&-1200) && decoded.iter().all(|alt| alt % 100 == 0));
    }

    #[test]
    fn batches_split_into_frames_and_count_leftovers() {
        let mut bytes = vec![0x2C, 0x01, (-71i8) as u8];
        bytes.extend_from_slice(&frame("8D4840D6202CC371C32CE0576098"));
        bytes.extend_from_slice(&[1, 2, 3]);
        let (entries, leftover) = parse_batch(&bytes);
        assert_eq!(leftover, 3);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].offset_ms, 300);
        assert_eq!(entries[0].rssi, -71);
        assert_eq!(
            avr_line(&entries[0].frame),
            "*8D4840D6202CC371C32CE0576098;\n"
        );
    }

    #[test]
    fn the_tracker_pairs_frames_and_flags_impossible_positions() {
        let mut tracker = Tracker::new();
        let near = Some((52.3, 4.0));
        let id = decode(&frame("8D40621D58C386435CC412692AD6"));
        let t = 1_000_000;
        // Odd first: with a receiver position it is located locally.
        let update = tracker.apply(&id, t, near).unwrap();
        assert_eq!(
            update.aircraft.position_quality,
            Some(PositionQuality::Receiver)
        );
        // Even two seconds later: the pair decodes globally.
        let update = tracker
            .apply(
                &decode(&frame("8D40621D58C382D690C8AC2863A7")),
                t + 2_000,
                near,
            )
            .unwrap();
        assert!(update.new_position);
        assert_eq!(
            update.aircraft.position_quality,
            Some(PositionQuality::Global)
        );
        let (lat, lon) = update.aircraft.position.unwrap();
        assert!(close(lat, 52.25720, 0.0001) && close(lon, 3.91937, 0.0001));
        assert_eq!(update.aircraft.altitude_ft, Some(38_000));

        // The same frames heard by a receiver in Madrid: implausible.
        let mut tracker = Tracker::new();
        let madrid = Some((40.42, -3.70));
        tracker.apply(&id, t, None);
        let update = tracker
            .apply(
                &decode(&frame("8D40621D58C382D690C8AC2863A7")),
                t + 2_000,
                madrid,
            )
            .unwrap();
        assert_eq!(
            update.aircraft.position_quality,
            Some(PositionQuality::Implausible)
        );

        // Frames that are not ADS-B do not create aircraft.
        let mut not_adsb = frame("8D4840D6202CC371C32CE0576098");
        not_adsb[0] = 0xA0; // DF20
        assert!(tracker.apply(&decode(&not_adsb), t, None).is_none());
    }
}
