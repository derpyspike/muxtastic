//! What a Reticulum announce says about itself.
//!
//! An announce carries (RNS `Destination.announce`):
//!
//! ```text
//! public key   64  X25519 (32) + Ed25519 (32)
//! name hash    10  SHA-256("app.aspect1.aspect2")[..10]
//! random hash  10  5 random bytes + 5-byte big-endian emission time
//! ratchet      32  only when the context flag (0x20) is set
//! signature    64  Ed25519 over destination + key + name hash + random + ratchet + app data
//! app data     ..  application-defined
//! ```
//!
//! The name hash cannot be reversed, so the application is found by hashing
//! the names of well-known destinations and comparing. Every announce is
//! checked the way RNS checks it: the destination hash must follow from the
//! name hash and key, and the signature must verify. Failures are reported,
//! never hidden.
//!
//! App-data formats follow the reference implementations: LXMF
//! (`LXMRouter.get_announce_app_data`, `get_propagation_node_app_data`),
//! Nomad Network (`Node.announce`) and RNS interface discovery
//! (`Discovery.InterfaceAnnouncer`).

use std::sync::OnceLock;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::util::hex;

const KEY_LEN: usize = 64;
const NAME_HASH_LEN: usize = 10;
const RANDOM_HASH_LEN: usize = 10;
const RATCHET_LEN: usize = 32;
const SIGNATURE_LEN: usize = 64;
const DESTINATION_LEN: usize = 16;
/// Proof-of-work stamp appended to interface discovery data (`Stamps.STAMP_SIZE`).
const DISCOVERY_STAMP_LEN: usize = 32;
/// Longest app-data rendering kept for an unknown application.
const MAX_GENERIC_LEN: usize = 240;

/// Destinations whose announces are recognised: full name and a label.
const KNOWN_DESTINATIONS: &[(&str, &str)] = &[
    ("lxmf.delivery", "LXMF delivery"),
    ("lxmf.propagation", "LXMF propagation node"),
    ("lxmf.propagation.control", "LXMF propagation control"),
    ("nomadnetwork.node", "Nomad Network node"),
    ("lxst.telephony", "LXST telephony"),
    ("lxst.call.endpoint", "LXST call endpoint"),
    ("rnstransport.probe", "Transport probe responder"),
    (
        "rnstransport.remote.management",
        "Transport remote management",
    ),
    ("rnstransport.info.blackhole", "Transport blackhole list"),
    ("rnstransport.discovery.interface", "Interface discovery"),
    ("rnstransport.network", "Network identity"),
    ("rnsh", "rnsh remote shell"),
    ("rncp.receive", "rncp file receiver"),
    ("rnx.execute", "rnx remote command"),
    ("git.repositories", "rngit repositories"),
];

/// One decoded detail of an announce, with what is wrong with it if anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnnounceField {
    pub label: String,
    pub value: String,
    /// Unix time the value stands for, so it can be shown in local time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

impl AnnounceField {
    fn new(label: &str, value: impl Into<String>) -> Self {
        Self {
            label: label.to_owned(),
            value: value.into(),
            at: None,
            problem: None,
        }
    }

    fn bad(label: &str, value: impl Into<String>, problem: impl Into<String>) -> Self {
        Self {
            problem: Some(problem.into()),
            ..Self::new(label, value)
        }
    }

    fn time(label: &str, at: i64) -> Self {
        Self {
            at: Some(at),
            ..Self::new(label, at.to_string())
        }
    }
}

/// A decoded announce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReticulumAnnounce {
    pub name_hash: String,
    /// Full destination name, e.g. `lxmf.delivery`, when it is a known one.
    pub aspect: Option<String>,
    /// Human label of the destination type.
    pub app: Option<&'static str>,
    /// RNS identity hash: SHA-256 of the public key, first 16 bytes.
    pub identity_hash: String,
    /// When the sender created the announce, by its own clock.
    pub emitted_at: i64,
    pub ratchet: bool,
    /// The destination hash follows from the name hash and the key.
    pub destination_valid: bool,
    /// The Ed25519 signature verifies.
    pub signature_valid: bool,
    /// Display name, node name or interface name the app data carries.
    pub name: Option<String>,
    pub app_data_len: usize,
    pub fields: Vec<AnnounceField>,
}

impl ReticulumAnnounce {
    /// Whether RNS itself would accept this announce.
    pub fn valid(&self) -> bool {
        self.destination_valid && self.signature_valid
    }
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// `Destination.name_hash` of a full destination name.
pub fn name_hash(full_name: &str) -> [u8; NAME_HASH_LEN] {
    let digest = sha256(&[full_name.as_bytes()]);
    let mut out = [0u8; NAME_HASH_LEN];
    out.copy_from_slice(&digest[..NAME_HASH_LEN]);
    out
}

fn known_destinations() -> &'static [([u8; NAME_HASH_LEN], &'static str, &'static str)] {
    static TABLE: OnceLock<Vec<([u8; NAME_HASH_LEN], &'static str, &'static str)>> =
        OnceLock::new();
    TABLE.get_or_init(|| {
        KNOWN_DESTINATIONS
            .iter()
            .map(|&(name, label)| (name_hash(name), name, label))
            .collect()
    })
}

/// Label of a destination name `decode_announce` reports in `aspect`.
pub fn destination_label(aspect: &str) -> Option<&'static str> {
    KNOWN_DESTINATIONS
        .iter()
        .find(|(name, _)| *name == aspect)
        .map(|(_, label)| *label)
        .or_else(|| {
            aspect
                .starts_with("rnstransport.network.instance.")
                .then_some("Transport network instance")
        })
}

/// The destination name and label behind a name hash, if it is a known one.
/// A transport's network instance destination is named after its own
/// identity hash, so it is matched per announce.
fn identify(name_hash: &[u8], identity_hash: &[u8]) -> Option<(String, &'static str)> {
    if let Some((_, name, label)) = known_destinations()
        .iter()
        .find(|(hash, _, _)| hash.as_slice() == name_hash)
    {
        return Some(((*name).to_owned(), *label));
    }
    let instance = format!("rnstransport.network.instance.{}", hex(identity_hash));
    (self::name_hash(&instance).as_slice() == name_hash)
        .then_some((instance, "Transport network instance"))
}

/// Decode the announce payload of a Reticulum packet: `data` is everything
/// after the context byte, `destination` the packet's destination hash.
pub fn decode_announce(
    destination: &[u8],
    data: &[u8],
    with_ratchet: bool,
) -> Option<ReticulumAnnounce> {
    let ratchet_len = if with_ratchet { RATCHET_LEN } else { 0 };
    let fixed = KEY_LEN + NAME_HASH_LEN + RANDOM_HASH_LEN + ratchet_len + SIGNATURE_LEN;
    if destination.len() != DESTINATION_LEN || data.len() < fixed {
        return None;
    }
    let public_key = &data[..KEY_LEN];
    let name_hash = &data[KEY_LEN..KEY_LEN + NAME_HASH_LEN];
    let random_at = KEY_LEN + NAME_HASH_LEN;
    let random_hash = &data[random_at..random_at + RANDOM_HASH_LEN];
    let ratchet_at = random_at + RANDOM_HASH_LEN;
    let signature_at = ratchet_at + ratchet_len;
    let signature = &data[signature_at..signature_at + SIGNATURE_LEN];
    let app_data = &data[fixed..];

    let identity_hash = &sha256(&[public_key])[..DESTINATION_LEN];
    let expected = sha256(&[name_hash, identity_hash]);
    let destination_valid = expected[..DESTINATION_LEN] == *destination;

    let signature_valid = {
        let mut signing_key = [0u8; 32];
        signing_key.copy_from_slice(&public_key[32..]);
        let mut signature_bytes = [0u8; SIGNATURE_LEN];
        signature_bytes.copy_from_slice(signature);
        VerifyingKey::from_bytes(&signing_key)
            .map(|key| {
                let mut signed = Vec::with_capacity(DESTINATION_LEN + fixed + app_data.len());
                signed.extend_from_slice(destination);
                signed.extend_from_slice(&data[..signature_at]);
                signed.extend_from_slice(app_data);
                key.verify_strict(&signed, &Signature::from_bytes(&signature_bytes))
                    .is_ok()
            })
            .unwrap_or(false)
    };

    let emitted_at = random_hash[5..]
        .iter()
        .fold(0i64, |acc, &byte| (acc << 8) | i64::from(byte));

    let identified = identify(name_hash, identity_hash);
    let (name, fields) = match identified.as_ref().map(|(name, _)| name.as_str()) {
        Some("lxmf.delivery") => lxmf_delivery(app_data),
        Some("lxmf.propagation") => lxmf_propagation(app_data),
        Some("nomadnetwork.node") => plain_name(app_data, "node name"),
        Some("rnstransport.discovery.interface") => interface_discovery(app_data),
        _ => generic(app_data),
    };

    Some(ReticulumAnnounce {
        name_hash: hex(name_hash),
        app: identified.as_ref().map(|(_, label)| *label),
        aspect: identified.map(|(name, _)| name),
        identity_hash: hex(identity_hash),
        emitted_at,
        ratchet: with_ratchet,
        destination_valid,
        signature_valid,
        name,
        app_data_len: app_data.len(),
        fields,
    })
}

/// Text the way LXMF and Nomad Network clean names: NULs dropped, trimmed.
/// Control characters make it something other than a name.
fn clean_text(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?.replace('\0', "");
    let text = text.trim();
    (!text.is_empty() && !text.chars().any(char::is_control)).then(|| text.to_owned())
}

fn plain_name(app_data: &[u8], label: &str) -> (Option<String>, Vec<AnnounceField>) {
    if app_data.is_empty() {
        return (None, Vec::new());
    }
    match clean_text(app_data) {
        Some(name) => (Some(name), Vec::new()),
        None => (
            None,
            vec![AnnounceField::bad(
                label,
                short_hex(app_data),
                "app data is not a printable name",
            )],
        ),
    }
}

/// `[display_name, stamp_cost, supported_functionality]` since LXMF 0.5.0,
/// the bare display name before. LXMF tells them apart by the first byte.
fn lxmf_delivery(app_data: &[u8]) -> (Option<String>, Vec<AnnounceField>) {
    let Some(&first) = app_data.first() else {
        return (None, Vec::new());
    };
    if !((0x90..=0x9f).contains(&first) || first == 0xdc) {
        let (name, mut fields) = plain_name(app_data, "display name");
        fields.push(AnnounceField::new("format", "pre-0.5.0 LXMF (name only)"));
        return (name, fields);
    }
    let Some(Msgpack::Array(items)) = unpack_exact(app_data) else {
        return (None, vec![not_msgpack(app_data)]);
    };
    let mut fields = Vec::new();
    let name = match items.first() {
        None | Some(Msgpack::Nil) => None,
        Some(Msgpack::Bin(bytes)) => match clean_text(bytes) {
            Some(name) => Some(name),
            None => {
                fields.push(AnnounceField::bad(
                    "display name",
                    short_hex(bytes),
                    "not printable text",
                ));
                None
            }
        },
        Some(Msgpack::Str(text)) => clean_text(text.as_bytes()),
        Some(other) => {
            fields.push(AnnounceField::bad(
                "display name",
                other.display(),
                "expected bytes",
            ));
            None
        }
    };
    match items.get(1) {
        None | Some(Msgpack::Nil) => {}
        Some(Msgpack::Int(cost)) if (1..255).contains(cost) => {
            fields.push(AnnounceField::new("stamp cost", cost.to_string()));
        }
        Some(other) => fields.push(AnnounceField::bad(
            "stamp cost",
            other.display(),
            "LXMF only announces costs 1–254",
        )),
    }
    match items.get(2) {
        // Without the list LXMF assumes compression is supported.
        None => {}
        Some(Msgpack::Array(features)) => {
            let names: Vec<String> = features
                .iter()
                .map(|feature| match feature {
                    Msgpack::Int(0) => "compression".to_owned(),
                    other => format!("feature {}", other.display()),
                })
                .collect();
            fields.push(AnnounceField::new(
                "supports",
                if names.is_empty() {
                    "—".to_owned()
                } else {
                    names.join(", ")
                },
            ));
        }
        Some(other) => fields.push(AnnounceField::bad(
            "supports",
            other.display(),
            "expected a list",
        )),
    }
    if items.len() > 3 {
        fields.push(AnnounceField::new(
            "extra fields",
            Msgpack::Array(items[3..].to_vec()).display(),
        ));
    }
    (name, fields)
}

/// `[legacy, timebase, enabled, transfer limit, sync limit,
/// [stamp cost, flexibility, peering cost], metadata]` (LXMF 0.9).
fn lxmf_propagation(app_data: &[u8]) -> (Option<String>, Vec<AnnounceField>) {
    let Some(Msgpack::Array(items)) = unpack_exact(app_data) else {
        return (None, vec![not_msgpack(app_data)]);
    };
    let mut fields = Vec::new();
    if items.len() < 7 {
        fields.push(AnnounceField::bad(
            "format",
            format!("{} fields", items.len()),
            "fewer than 7 fields: deprecated LXMF version, which current LXMF ignores",
        ));
    }
    let int = |index: usize| match items.get(index) {
        Some(Msgpack::Int(value)) => Some(*value),
        _ => None,
    };
    let expect_int = |fields: &mut Vec<AnnounceField>, index: usize, label: &str, unit: &str| match (
        int(index),
        items.get(index),
    ) {
        (Some(value), _) => fields.push(AnnounceField::new(label, format!("{value}{unit}"))),
        (None, Some(other)) => fields.push(AnnounceField::bad(
            label,
            other.display(),
            "expected a number",
        )),
        (None, None) => {}
    };
    match items.get(2) {
        Some(Msgpack::Bool(enabled)) => fields.push(AnnounceField::new(
            "propagation",
            if *enabled { "enabled" } else { "disabled" },
        )),
        Some(other) => fields.push(AnnounceField::bad(
            "propagation",
            other.display(),
            "expected true or false",
        )),
        None => {}
    }
    match (int(1), items.get(1)) {
        (Some(at), _) => fields.push(AnnounceField::time("node clock", at as i64)),
        (None, Some(other)) => fields.push(AnnounceField::bad(
            "node clock",
            other.display(),
            "expected a timestamp",
        )),
        (None, None) => {}
    }
    expect_int(&mut fields, 3, "per-transfer limit", " KB");
    expect_int(&mut fields, 4, "sync limit", " KB");
    match items.get(5) {
        Some(Msgpack::Array(costs)) => {
            for (index, label) in ["stamp cost", "stamp flexibility", "peering cost"]
                .into_iter()
                .enumerate()
            {
                match costs.get(index) {
                    Some(Msgpack::Int(value)) => {
                        fields.push(AnnounceField::new(label, value.to_string()))
                    }
                    Some(other) => fields.push(AnnounceField::bad(
                        label,
                        other.display(),
                        "expected a number",
                    )),
                    None => fields.push(AnnounceField::bad(label, "—", "missing")),
                }
            }
        }
        Some(other) => fields.push(AnnounceField::bad(
            "stamp costs",
            other.display(),
            "expected a list",
        )),
        None => {}
    }
    let mut name = None;
    match items.get(6) {
        Some(Msgpack::Map(entries)) => {
            for (key, value) in entries {
                let label = match key {
                    Msgpack::Int(0x00) => "software version",
                    Msgpack::Int(0x01) => {
                        name = match value {
                            Msgpack::Bin(bytes) => clean_text(bytes),
                            Msgpack::Str(text) => clean_text(text.as_bytes()),
                            _ => None,
                        };
                        if name.is_none() {
                            fields.push(AnnounceField::bad(
                                "node name",
                                value.display(),
                                "not printable text",
                            ));
                        }
                        continue;
                    }
                    Msgpack::Int(0x02) => "sync stratum",
                    Msgpack::Int(0x03) => "sync throttle",
                    Msgpack::Int(0x04) => "auth band",
                    Msgpack::Int(0x05) => "utilisation pressure",
                    Msgpack::Int(0xFE) => "software",
                    Msgpack::Int(0xFF) => "custom",
                    other => {
                        fields.push(AnnounceField::new(
                            &format!("metadata {}", other.display()),
                            value.display(),
                        ));
                        continue;
                    }
                };
                fields.push(AnnounceField::new(label, value.display_text()));
            }
        }
        Some(other) => fields.push(AnnounceField::bad(
            "metadata",
            other.display(),
            "expected a map",
        )),
        None => {}
    }
    (name, fields)
}

/// `flags, msgpack(info) + stamp` (RNS interface discovery). An encrypted
/// payload can only be read by members of the announcing network.
fn interface_discovery(app_data: &[u8]) -> (Option<String>, Vec<AnnounceField>) {
    const FLAG_SIGNED: u8 = 0b01;
    const FLAG_ENCRYPTED: u8 = 0b10;
    let Some((&flags, rest)) = app_data.split_first() else {
        return (None, Vec::new());
    };
    let mut fields = Vec::new();
    if flags & FLAG_SIGNED != 0 {
        fields.push(AnnounceField::new("flags", "signed"));
    }
    if flags & FLAG_ENCRYPTED != 0 {
        fields.push(AnnounceField::new(
            "interface info",
            "encrypted for its network",
        ));
        return (None, fields);
    }
    if rest.len() <= DISCOVERY_STAMP_LEN {
        fields.push(AnnounceField::bad(
            "interface info",
            short_hex(rest),
            "too short to hold info and a stamp",
        ));
        return (None, fields);
    }
    let packed = &rest[..rest.len() - DISCOVERY_STAMP_LEN];
    let Some(Msgpack::Map(entries)) = unpack_exact(packed) else {
        fields.push(not_msgpack(packed));
        return (None, fields);
    };
    let mut name = None;
    for (key, value) in &entries {
        let Msgpack::Int(key) = key else {
            fields.push(AnnounceField::new(
                &format!("field {}", key.display()),
                value.display(),
            ));
            continue;
        };
        let float = match value {
            Msgpack::Float(bits) => Some(f64::from_bits(*bits)),
            Msgpack::Int(value) => Some(*value as f64),
            _ => None,
        };
        let field = match key {
            0xFF => {
                name = clean_text(value.display_text().as_bytes());
                continue;
            }
            0xFE => AnnounceField::new(
                "transport id",
                match value {
                    Msgpack::Bin(bytes) => hex(bytes),
                    other => other.display(),
                },
            ),
            0xFD => AnnounceField::new("software", value.display_text()),
            0xFC => AnnounceField::new("software version", value.display_text()),
            0x00 => AnnounceField::new("interface type", value.display_text()),
            0x01 => AnnounceField::new(
                "transport",
                match value {
                    Msgpack::Bool(true) => "enabled".to_owned(),
                    Msgpack::Bool(false) => "disabled".to_owned(),
                    other => other.display(),
                },
            ),
            0x02 => AnnounceField::new("reachable on", value.display_text()),
            0x03 => degrees("latitude", value, float, 90.0),
            0x04 => degrees("longitude", value, float, 180.0),
            0x05 => match float {
                Some(height) => AnnounceField::new("height", format!("{height} m")),
                None if *value == Msgpack::Nil => continue,
                None => AnnounceField::bad("height", value.display(), "expected a number"),
            },
            0x06 => AnnounceField::new("port", value.display()),
            0x07 => AnnounceField::new("IFAC network name", value.display_text()),
            // Published on purpose by its owner, but still a key.
            0x08 => AnnounceField::new("IFAC passphrase", "published (not shown)"),
            0x09 => match float {
                Some(hz) => AnnounceField::new("frequency", format!("{:.3} MHz", hz / 1e6)),
                None => AnnounceField::new("frequency", value.display()),
            },
            0x0A => match float {
                Some(hz) => AnnounceField::new("bandwidth", format!("{} kHz", hz / 1e3)),
                None => AnnounceField::new("bandwidth", value.display()),
            },
            0x0B => AnnounceField::new("spreading factor", value.display()),
            0x0C => AnnounceField::new("coding rate", format!("4/{}", value.display())),
            0x0D => AnnounceField::new("modulation", value.display_text()),
            0x0E => AnnounceField::new("channel", value.display()),
            0xF0 => AnnounceField::new("operator address", value.display_text()),
            other => AnnounceField::new(&format!("field {other}"), value.display()),
        };
        fields.push(field);
    }
    (name, fields)
}

fn degrees(label: &str, value: &Msgpack, float: Option<f64>, limit: f64) -> AnnounceField {
    match float {
        Some(degrees) if degrees.is_finite() && degrees.abs() <= limit => {
            AnnounceField::new(label, format!("{degrees}"))
        }
        Some(degrees) => AnnounceField::bad(label, format!("{degrees}"), "out of range"),
        None if *value == Msgpack::Nil => AnnounceField::new(label, "not given"),
        None => AnnounceField::bad(label, value.display(), "expected a number"),
    }
}

/// App data of an unknown application: a name when it is plain text,
/// otherwise its msgpack structure or bytes.
fn generic(app_data: &[u8]) -> (Option<String>, Vec<AnnounceField>) {
    if app_data.is_empty() {
        return (None, Vec::new());
    }
    if let Some(name) = clean_text(app_data) {
        return (Some(name), Vec::new());
    }
    let value = match unpack_exact(app_data) {
        Some(value) => value.display(),
        None => short_hex(app_data),
    };
    (None, vec![AnnounceField::new("app data", truncate(value))])
}

fn not_msgpack(bytes: &[u8]) -> AnnounceField {
    AnnounceField::bad("app data", short_hex(bytes), "not the expected msgpack")
}

fn short_hex(bytes: &[u8]) -> String {
    truncate(hex(bytes))
}

fn truncate(mut text: String) -> String {
    if text.chars().count() > MAX_GENERIC_LEN {
        text = text.chars().take(MAX_GENERIC_LEN).collect();
        text.push('…');
    }
    text
}

/// The msgpack subset RNS's umsgpack produces. Floats keep their bits so the
/// type stays `Eq`; ext types keep their raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Msgpack {
    Nil,
    Bool(bool),
    Int(i128),
    Float(u64),
    Str(String),
    Bin(Vec<u8>),
    Array(Vec<Msgpack>),
    Map(Vec<(Msgpack, Msgpack)>),
    Ext(i8, Vec<u8>),
}

impl Msgpack {
    fn display(&self) -> String {
        match self {
            Msgpack::Nil => "nil".to_owned(),
            Msgpack::Bool(value) => value.to_string(),
            Msgpack::Int(value) => value.to_string(),
            Msgpack::Float(bits) => f64::from_bits(*bits).to_string(),
            Msgpack::Str(text) => format!("{text:?}"),
            Msgpack::Bin(bytes) => match clean_text(bytes) {
                Some(text) => format!("{text:?}"),
                None => format!("0x{}", hex(bytes)),
            },
            Msgpack::Array(items) => format!(
                "[{}]",
                items
                    .iter()
                    .map(Msgpack::display)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Msgpack::Map(entries) => format!(
                "{{{}}}",
                entries
                    .iter()
                    .map(|(key, value)| format!("{}: {}", key.display(), value.display()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Msgpack::Ext(kind, bytes) => format!("ext {kind} 0x{}", hex(bytes)),
        }
    }

    /// Strings and text bytes without quotes, everything else as `display`.
    fn display_text(&self) -> String {
        match self {
            Msgpack::Str(text) => text.clone(),
            Msgpack::Bin(bytes) => clean_text(bytes).unwrap_or_else(|| self.display()),
            other => other.display(),
        }
    }
}

/// Decode one value that fills `bytes` exactly.
fn unpack_exact(bytes: &[u8]) -> Option<Msgpack> {
    let mut reader = Reader { bytes, at: 0 };
    let value = reader.value(0)?;
    (reader.at == bytes.len()).then_some(value)
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    const MAX_DEPTH: usize = 16;

    fn take(&mut self, len: usize) -> Option<&[u8]> {
        let end = self.at.checked_add(len)?;
        let slice = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(slice)
    }

    fn uint(&mut self, len: usize) -> Option<u64> {
        Some(
            self.take(len)?
                .iter()
                .fold(0u64, |acc, &byte| (acc << 8) | u64::from(byte)),
        )
    }

    fn int(&mut self, len: usize) -> Option<i128> {
        let raw = self.uint(len)?;
        let shift = 64 - 8 * len as u32;
        Some(i128::from(((raw << shift) as i64) >> shift))
    }

    fn sized(&mut self, len_bytes: usize) -> Option<usize> {
        self.uint(len_bytes).map(|len| len as usize)
    }

    fn str(&mut self, len: usize) -> Option<Msgpack> {
        let bytes = self.take(len)?;
        Some(match std::str::from_utf8(bytes) {
            Ok(text) => Msgpack::Str(text.to_owned()),
            Err(_) => Msgpack::Bin(bytes.to_vec()),
        })
    }

    fn array(&mut self, len: usize, depth: usize) -> Option<Msgpack> {
        // Every element takes at least one byte.
        if len > self.bytes.len() - self.at {
            return None;
        }
        (0..len)
            .map(|_| self.value(depth + 1))
            .collect::<Option<Vec<_>>>()
            .map(Msgpack::Array)
    }

    fn map(&mut self, len: usize, depth: usize) -> Option<Msgpack> {
        if len > (self.bytes.len() - self.at) / 2 {
            return None;
        }
        (0..len)
            .map(|_| Some((self.value(depth + 1)?, self.value(depth + 1)?)))
            .collect::<Option<Vec<_>>>()
            .map(Msgpack::Map)
    }

    fn ext(&mut self, len: usize) -> Option<Msgpack> {
        let kind = self.take(1)?[0] as i8;
        Some(Msgpack::Ext(kind, self.take(len)?.to_vec()))
    }

    fn value(&mut self, depth: usize) -> Option<Msgpack> {
        if depth > Self::MAX_DEPTH {
            return None;
        }
        let marker = self.take(1)?[0];
        match marker {
            0x00..=0x7f => Some(Msgpack::Int(i128::from(marker))),
            0x80..=0x8f => self.map(usize::from(marker & 0x0f), depth),
            0x90..=0x9f => self.array(usize::from(marker & 0x0f), depth),
            0xa0..=0xbf => self.str(usize::from(marker & 0x1f)),
            0xc0 => Some(Msgpack::Nil),
            0xc2 => Some(Msgpack::Bool(false)),
            0xc3 => Some(Msgpack::Bool(true)),
            0xc4..=0xc6 => {
                let len = self.sized(1 << (marker - 0xc4))?;
                Some(Msgpack::Bin(self.take(len)?.to_vec()))
            }
            0xc7..=0xc9 => {
                let len = self.sized(1 << (marker - 0xc7))?;
                self.ext(len)
            }
            0xca => {
                let bits = self.uint(4)? as u32;
                Some(Msgpack::Float(f64::from(f32::from_bits(bits)).to_bits()))
            }
            0xcb => Some(Msgpack::Float(self.uint(8)?)),
            0xcc..=0xcf => Some(Msgpack::Int(i128::from(self.uint(1 << (marker - 0xcc))?))),
            0xd0..=0xd3 => self.int(1 << (marker - 0xd0)).map(Msgpack::Int),
            0xd4..=0xd8 => self.ext(1 << (marker - 0xd4)),
            0xd9..=0xdb => {
                let len = self.sized(1 << (marker - 0xd9))?;
                self.str(len)
            }
            0xdc | 0xdd => {
                let len = self.sized(2 << (marker - 0xdc))?;
                self.array(len, depth)
            }
            0xde | 0xdf => {
                let len = self.sized(2 << (marker - 0xde))?;
                self.map(len, depth)
            }
            0xe0..=0xff => Some(Msgpack::Int(i128::from(marker as i8))),
            0xc1 => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Announces built and signed with the reference RNS 1.x code
    /// (`Identity.sign`, `Destination.expand_name`) from a fixed test identity
    /// (`Identity.from_bytes(bytes(range(64)))`), each accepted by
    /// `Identity.validate_announce`. Emission time 1765000000.
    const LXMF_DELIVERY: &str = include_str!("../tests/vectors/rns_lxmf_delivery.hex");
    const LXMF_DELIVERY_LEGACY: &str =
        include_str!("../tests/vectors/rns_lxmf_delivery_legacy.hex");
    const LXMF_PROPAGATION: &str = include_str!("../tests/vectors/rns_lxmf_propagation.hex");
    const NOMADNET: &str = include_str!("../tests/vectors/rns_nomadnet.hex");
    const NOMADNET_BAD_SIGNATURE: &str = include_str!("../tests/vectors/rns_nomadnet_badsig.hex");
    const PROBE: &str = include_str!("../tests/vectors/rns_probe.hex");
    const TELEPHONY: &str = include_str!("../tests/vectors/rns_telephony.hex");
    const INSTANCE: &str = include_str!("../tests/vectors/rns_instance.hex");
    const DISCOVERY: &str = include_str!("../tests/vectors/rns_discovery.hex");
    const IDENTITY_HASH: &str = "aca31af0441d81dbec71e82da0b4b5f5";

    fn decode(text: &str) -> ReticulumAnnounce {
        let frame: Vec<u8> = (0..text.trim().len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text.trim()[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(frame[0] & 0xC3, 0x01, "HEADER_1 announce");
        decode_announce(&frame[2..18], &frame[19..], frame[0] & 0x20 != 0).expect("announce")
    }

    fn field<'a>(announce: &'a ReticulumAnnounce, label: &str) -> &'a AnnounceField {
        announce
            .fields
            .iter()
            .find(|field| field.label == label)
            .unwrap_or_else(|| panic!("no {label} in {:?}", announce.fields))
    }

    #[test]
    fn decodes_lxmf_delivery_with_ratchet() {
        let announce = decode(LXMF_DELIVERY);
        assert!(announce.valid());
        assert!(announce.ratchet);
        assert_eq!(announce.aspect.as_deref(), Some("lxmf.delivery"));
        assert_eq!(announce.app, Some("LXMF delivery"));
        assert_eq!(announce.identity_hash, IDENTITY_HASH);
        assert_eq!(announce.emitted_at, 1_765_000_000);
        assert_eq!(announce.name.as_deref(), Some("Test Peer"));
        assert_eq!(field(&announce, "stamp cost").value, "8");
        assert_eq!(field(&announce, "supports").value, "compression");
        assert!(announce.fields.iter().all(|field| field.problem.is_none()));
    }

    #[test]
    fn decodes_pre_msgpack_lxmf_names() {
        let announce = decode(LXMF_DELIVERY_LEGACY);
        assert!(announce.valid());
        assert_eq!(announce.name.as_deref(), Some("Old Peer"));
    }

    #[test]
    fn decodes_lxmf_propagation_nodes() {
        let announce = decode(LXMF_PROPAGATION);
        assert!(announce.valid());
        assert_eq!(announce.app, Some("LXMF propagation node"));
        assert_eq!(announce.name.as_deref(), Some("Test PN"));
        assert_eq!(field(&announce, "propagation").value, "enabled");
        assert_eq!(field(&announce, "node clock").at, Some(1_765_000_000));
        assert_eq!(field(&announce, "per-transfer limit").value, "256 KB");
        assert_eq!(field(&announce, "sync limit").value, "10240 KB");
        assert_eq!(field(&announce, "stamp cost").value, "16");
        assert_eq!(field(&announce, "peering cost").value, "18");
        assert_eq!(field(&announce, "software").value, "lxmd");
        assert_eq!(field(&announce, "software version").value, "0.9.3");
        assert!(announce.fields.iter().all(|field| field.problem.is_none()));
    }

    #[test]
    fn decodes_nomad_network_nodes() {
        let announce = decode(NOMADNET);
        assert!(announce.valid());
        assert_eq!(announce.app, Some("Nomad Network node"));
        assert_eq!(announce.name.as_deref(), Some("Test Node"));
    }

    #[test]
    fn flags_a_bad_signature() {
        let announce = decode(NOMADNET_BAD_SIGNATURE);
        assert!(announce.destination_valid);
        assert!(!announce.signature_valid);
        assert!(!announce.valid());
    }

    #[test]
    fn flags_a_destination_that_does_not_match_the_key() {
        let text = NOMADNET.trim();
        let mut frame: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect();
        frame[2] ^= 0x80;
        let announce = decode_announce(&frame[2..18], &frame[19..], false).unwrap();
        assert!(!announce.destination_valid);
        // The destination is signed too.
        assert!(!announce.signature_valid);
    }

    #[test]
    fn names_announces_without_app_data() {
        let probe = decode(PROBE);
        assert!(probe.valid());
        assert_eq!(probe.aspect.as_deref(), Some("rnstransport.probe"));
        assert_eq!(probe.app_data_len, 0);
        assert!(probe.name.is_none() && probe.fields.is_empty());
        assert_eq!(decode(TELEPHONY).app, Some("LXST telephony"));
        assert_eq!(destination_label("lxst.telephony"), Some("LXST telephony"));
        assert_eq!(destination_label("lxmf"), None);
        let instance = decode(INSTANCE);
        assert!(instance.valid());
        assert_eq!(
            instance.aspect,
            Some(format!("rnstransport.network.instance.{IDENTITY_HASH}"))
        );
    }

    #[test]
    fn decodes_interface_discovery_without_showing_the_passphrase() {
        let announce = decode(DISCOVERY);
        assert!(announce.valid());
        assert_eq!(announce.app, Some("Interface discovery"));
        assert_eq!(announce.name.as_deref(), Some("Test RNode"));
        assert_eq!(field(&announce, "interface type").value, "RNodeInterface");
        assert_eq!(field(&announce, "transport").value, "enabled");
        assert_eq!(field(&announce, "latitude").value, "12.5");
        assert_eq!(field(&announce, "longitude").value, "34.25");
        assert_eq!(field(&announce, "frequency").value, "869.525 MHz");
        assert_eq!(field(&announce, "bandwidth").value, "125 kHz");
        assert_eq!(field(&announce, "coding rate").value, "4/5");
        assert_eq!(field(&announce, "IFAC network name").value, "testnet");
        assert_eq!(
            field(&announce, "IFAC passphrase").value,
            "published (not shown)"
        );
        assert!(!format!("{announce:?}").contains("REDACTED-IN-UI"));
    }

    #[test]
    fn flags_unexpected_lxmf_values() {
        // [b"Name", 300] — LXMF never announces a stamp cost above 254.
        let (name, fields) = lxmf_delivery(&[0x92, 0xc4, 4, b'N', b'a', b'm', b'e', 0xcd, 1, 44]);
        assert_eq!(name.as_deref(), Some("Name"));
        assert!(fields[0].problem.is_some());
        // Starts like msgpack but is cut short.
        let (name, fields) = lxmf_delivery(&[0x92, 0xc4, 9, b'N']);
        assert!(name.is_none());
        assert_eq!(
            fields[0].problem.as_deref(),
            Some("not the expected msgpack")
        );
    }

    #[test]
    fn msgpack_reader_covers_the_formats_umsgpack_writes() {
        let value = unpack_exact(&[
            0x96, 0xc0, 0xd0, 0x80, 0xcd, 0x01, 0x00, 0xcb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0, 0xa2,
            b'h', b'i', 0x81, 0xe0, 0xc3,
        ])
        .expect("decode");
        assert_eq!(
            value.display(),
            "[nil, -128, 256, 1.5, \"hi\", {-32: true}]"
        );
        // Trailing bytes, truncation, a huge declared length and deep nesting
        // are all rejected.
        assert!(unpack_exact(&[0xc0, 0xc0]).is_none());
        assert!(unpack_exact(&[0xa5, b'a']).is_none());
        assert!(unpack_exact(&[0xdd, 0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(unpack_exact(&[0x91; 40]).is_none());
    }
}
