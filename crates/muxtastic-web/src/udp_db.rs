//! What nodes transmit, as heard over Meshtastic's "Mesh via UDP".
//!
//! A node with the setting on multicasts every packet it hands to its radio:
//! its own and the ones it relays, never everything it hears. One row here is
//! one such transmission. The firmware sends it before the LoRa queue, so a
//! relay cancelled there afterwards is still listed.

use anyhow::Result;
use meshtastic::protobufs as pb;
use muxtastic_core::nexus::NexusDiagnostics;
use rusqlite::{params, Connection};
use serde::Serialize;

use crate::db::portnum_label;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS udp_transmissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_id INTEGER NOT NULL,
    from_num INTEGER NOT NULL,
    to_num INTEGER NOT NULL,
    sender_num INTEGER,
    sender_ip TEXT NOT NULL,
    relay_node INTEGER NOT NULL,
    own INTEGER NOT NULL,
    transport INTEGER NOT NULL,
    hop_limit INTEGER NOT NULL,
    hop_start INTEGER NOT NULL,
    rx_rssi INTEGER,
    rx_snr REAL,
    bytes INTEGER NOT NULL,
    received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_udp_packet ON udp_transmissions(from_num, packet_id);
CREATE INDEX IF NOT EXISTS idx_udp_received_at ON udp_transmissions(received_at);
";

/// Window of the per-sender counts.
const SENDER_WINDOW_SECS: i64 = 86_400;

/// One datagram, with what is known about the node that sent it.
#[derive(Debug, Clone)]
pub struct UdpPacket {
    pub packet: pb::MeshPacket,
    pub diagnostics: Option<NexusDiagnostics>,
    pub sender_ip: String,
    pub sender_num: Option<u32>,
    /// The sender made the packet itself instead of relaying it.
    pub own: bool,
    /// The mux is connected to the sender, so its receptions are known.
    pub local: bool,
    /// This packet told us who is behind `sender_ip`.
    pub learned: bool,
}

/// Whether `transport` is one of the LoRa mechanisms, i.e. RSSI and SNR are
/// what the sender measured.
fn is_lora(transport: i32) -> bool {
    (1..=4).contains(&transport)
}

impl UdpPacket {
    /// The packet as the history should keep it, and who received it.
    ///
    /// A relayed copy carries the relay's own byte as `relay_node`, while its
    /// RSSI and SNR belong to whoever the relay heard; that node is unknown,
    /// so the byte is cleared. `hop_limit` is left as sent, which is one hop
    /// more than the relay heard: guessing it back could turn a relayed
    /// packet into a direct neighbour.
    pub(crate) fn reception(&self) -> (pb::MeshPacket, Option<String>) {
        let mut packet = self.packet.clone();
        if packet.transport_mechanism == 0 {
            packet.transport_mechanism =
                pb::mesh_packet::TransportMechanism::TransportMulticastUdp as i32;
        }
        if self.own {
            // Nobody received it: we only know that it was sent.
            return (packet, None);
        }
        packet.relay_node = 0;
        let receiver = self.sender_num.map(|num| format!("!{num:08x}"));
        (packet, receiver)
    }
}

pub(crate) fn record(connection: &Connection, udp: &UdpPacket, now: i64) -> Result<()> {
    let packet = &udp.packet;
    let bytes = match &packet.payload_variant {
        Some(pb::mesh_packet::PayloadVariant::Encrypted(bytes)) => bytes.len() as i64,
        _ => 0,
    };
    let heard = is_lora(packet.transport_mechanism);
    connection
        .prepare_cached(
            "INSERT INTO udp_transmissions
             (packet_id, from_num, to_num, sender_num, sender_ip, relay_node, own, transport,
              hop_limit, hop_start, rx_rssi, rx_snr, bytes, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )?
        .execute(params![
            i64::from(packet.id),
            i64::from(packet.from),
            i64::from(packet.to),
            udp.sender_num.map(i64::from),
            udp.sender_ip,
            i64::from(packet.relay_node),
            udp.own,
            i64::from(packet.transport_mechanism),
            i64::from(packet.hop_limit),
            i64::from(packet.hop_start),
            heard.then_some(i64::from(packet.rx_rssi)),
            heard.then_some(f64::from(packet.rx_snr)),
            bytes,
            now,
        ])?;
    if let (true, Some(num)) = (udp.learned, udp.sender_num) {
        // Name the sender on its earlier rows. The relay byte guards against
        // an address that belonged to another node before.
        connection.execute(
            "UPDATE udp_transmissions SET sender_num = ?1
             WHERE sender_num IS NULL AND sender_ip = ?2 AND relay_node = ?3",
            params![i64::from(num), udp.sender_ip, i64::from(packet.relay_node)],
        )?;
    }
    Ok(())
}

/// The node last identified at each address, to know them after a restart.
pub(crate) fn known_senders(connection: &Connection) -> Result<Vec<(String, u32)>> {
    // SQLite takes the bare column from the row holding the maximum.
    let senders = connection
        .prepare(
            "SELECT sender_ip, sender_num, MAX(id) FROM udp_transmissions
             WHERE sender_num IS NOT NULL GROUP BY sender_ip",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(senders)
}

#[derive(Debug, Clone, Serialize)]
pub struct UdpOverview {
    /// Senders of the last 24 hours, busiest first.
    pub senders: Vec<UdpSender>,
    /// Newest first.
    pub transmissions: Vec<UdpTransmission>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct UdpSender {
    /// Null until one of the node's own packets or its connection names it.
    pub num: Option<i64>,
    pub ip: String,
    pub relayed: i64,
    pub own: i64,
    pub last_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UdpTransmission {
    pub id: i64,
    pub packet_id: i64,
    pub from_num: i64,
    pub to_num: i64,
    pub sender_num: Option<i64>,
    pub sender_ip: String,
    pub relay_node: i64,
    pub own: bool,
    pub transport: i64,
    pub hop_limit: i64,
    pub hop_start: i64,
    /// What the relay measured when it heard the packet; null when it did not
    /// come in over LoRa.
    pub rx_rssi: Option<i64>,
    pub rx_snr: Option<f64>,
    pub bytes: i64,
    pub received_at: i64,
    pub portnum_name: String,
}

pub(crate) fn overview(connection: &Connection, limit: usize, now: i64) -> Result<UdpOverview> {
    let senders = connection
        .prepare(
            "SELECT sender_num, sender_ip, SUM(own = 0), SUM(own <> 0), MAX(received_at)
             FROM udp_transmissions WHERE received_at >= ?1
             GROUP BY sender_num, sender_ip
             ORDER BY COUNT(*) DESC, sender_ip",
        )?
        .query_map(params![now - SENDER_WINDOW_SECS], |row| {
            Ok(UdpSender {
                num: row.get(0)?,
                ip: row.get(1)?,
                relayed: row.get(2)?,
                own: row.get(3)?,
                last_at: row.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    let transmissions = connection
        .prepare(
            // `packet_id > 0` lets SQLite use the partial unique index.
            "SELECT u.id, u.packet_id, u.from_num, u.to_num, u.sender_num, u.sender_ip,
                    u.relay_node, u.own, u.transport, u.hop_limit, u.hop_start, u.rx_rssi,
                    u.rx_snr, u.bytes, u.received_at,
                    (SELECT p.portnum FROM packets p
                     WHERE p.from_num = u.from_num AND p.packet_id = u.packet_id
                       AND p.packet_id > 0)
             FROM udp_transmissions u ORDER BY u.id DESC LIMIT ?1",
        )?
        .query_map(params![limit.clamp(1, 1000) as i64], |row| {
            Ok(UdpTransmission {
                id: row.get(0)?,
                packet_id: row.get(1)?,
                from_num: row.get(2)?,
                to_num: row.get(3)?,
                sender_num: row.get(4)?,
                sender_ip: row.get(5)?,
                relay_node: row.get(6)?,
                own: row.get(7)?,
                transport: row.get(8)?,
                hop_limit: row.get(9)?,
                hop_start: row.get(10)?,
                rx_rssi: row.get(11)?,
                rx_snr: row.get(12)?,
                bytes: row.get(13)?,
                received_at: row.get(14)?,
                portnum_name: row
                    .get::<_, Option<i64>>(15)?
                    .map(portnum_label)
                    .unwrap_or_else(|| "Encrypted".to_owned()),
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(UdpOverview {
        senders,
        transmissions,
    })
}
