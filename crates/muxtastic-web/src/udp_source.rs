//! Listen-only source for Meshtastic's "Mesh via UDP".
//!
//! Nodes with the setting on send each packet they transmit as one datagram to
//! a multicast group: a bare `MeshPacket`, always encrypted, without a gateway
//! id. This source never sends, so it can neither create loops nor cost
//! airtime. Anyone on the LAN can send to the group: what arrives here is not
//! authenticated, and it only goes to the web history, never to the MQTT
//! bridge or a node.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use meshtastic::protobufs as pb;
use meshtastic::Message;
use muxtastic_core::config::WebUdpConfig;
use muxtastic_core::nexus;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::udp_db::UdpPacket;
use crate::util::now_unix;
use crate::Database;

/// Highest hop count the firmware accepts.
const HOP_MAX: u32 = 7;
/// Larger than any encoded `MeshPacket`.
const MAX_DATAGRAM: usize = 2048;
/// After this long without a packet the group is joined again: the network
/// may have changed, or a switch may have forgotten the membership.
const IDLE_REJOIN: Duration = Duration::from_secs(300);

/// A node the mux is configured to connect to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalNode {
    /// Its address, when the configuration has an IP and not a host name.
    pub ip: Option<IpAddr>,
    /// 0 until the first handshake.
    pub num: u32,
}

/// Current state of the local nodes, asked for each packet.
pub type LocalNodes = dyn Fn() -> Vec<LocalNode> + Send + Sync;

/// Live counters for the Sources tab.
#[derive(Debug, Default)]
pub struct UdpStatus {
    pub listening: AtomicBool,
    pub packets: AtomicU64,
    pub ignored: AtomicU64,
    /// Unix time of the newest packet, 0 before the first.
    pub last_at: AtomicI64,
}

pub async fn run(
    db: Arc<Database>,
    config: WebUdpConfig,
    status: Arc<UdpStatus>,
    local_nodes: Arc<LocalNodes>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut senders = Senders::default();
    match db.known_udp_senders() {
        Ok(known) => senders.learned.extend(
            known
                .into_iter()
                .filter_map(|(ip, num)| Some((ip.parse().ok()?, num))),
        ),
        Err(error) => warn!(%error, "could not read the known UDP senders"),
    }
    let mut backoff = 5;
    let mut hinted = false;
    while !*shutdown.borrow() {
        let socket = match open(&config) {
            Ok(socket) => socket,
            Err(error) => {
                status.listening.store(false, Ordering::SeqCst);
                warn!(group = %config.group, port = config.port, %error, retry_secs = backoff,
                      "could not join the mesh UDP group");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(backoff)) => {}
                    _ = shutdown.changed() => {}
                }
                backoff = (backoff * 2).min(60);
                continue;
            }
        };
        backoff = 5;
        if !status.listening.swap(true, Ordering::SeqCst) {
            info!(group = %config.group, port = config.port, "listening for mesh packets over UDP");
        }
        let mut buffer = [0u8; MAX_DATAGRAM];
        loop {
            let received = tokio::select! {
                _ = shutdown.changed() => break,
                received = tokio::time::timeout(IDLE_REJOIN, socket.recv_from(&mut buffer)) => received,
            };
            match received {
                Ok(Ok((length, peer))) => {
                    match senders.accept(&buffer[..length], peer.ip(), &local_nodes()) {
                        Ok(packet) => {
                            status.packets.fetch_add(1, Ordering::Relaxed);
                            status.last_at.store(now_unix(), Ordering::Relaxed);
                            db.record_udp(packet);
                        }
                        Err(reason) => {
                            status.ignored.fetch_add(1, Ordering::Relaxed);
                            debug!(%peer, bytes = length, reason, "ignoring UDP datagram");
                        }
                    }
                }
                Ok(Err(error)) => {
                    warn!(%error, "mesh UDP socket failed; joining again");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
                Err(_) => {
                    if !hinted && status.packets.load(Ordering::Relaxed) == 0 {
                        hinted = true;
                        info!(
                            "no mesh packets over UDP yet: check that a node on this LAN has UDP \
                             broadcast on and that the firewall lets the group in"
                        );
                    }
                    break;
                }
            }
        }
    }
    status.listening.store(false, Ordering::SeqCst);
    info!("mesh UDP source stopped");
}

fn open(config: &WebUdpConfig) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    // Other programs on this machine (meshtasticd) use the same group.
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    // Bound to the group itself, Unix delivers nothing sent to our own
    // address. Windows cannot bind to a multicast address.
    let address = if cfg!(unix) {
        config.group
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    socket.bind(&SocketAddr::V4(SocketAddrV4::new(address, config.port)).into())?;
    socket.join_multicast_v4(
        &config.group,
        &config.interface.unwrap_or(Ipv4Addr::UNSPECIFIED),
    )?;
    UdpSocket::from_std(socket.into())
}

/// The byte a node puts in `relay_node` for itself (`getLastByteOfNodeNum`).
fn relay_byte(num: u32) -> u32 {
    match num & 0xFF {
        0 => 0xFF,
        byte => byte,
    }
}

/// Which node is behind each address.
///
/// Datagrams do not say who sent them. The address of a configured node does,
/// and so does a packet the sender made itself. Either way the packet's relay
/// byte must agree, so an address that moves to another node is noticed.
#[derive(Debug, Default)]
struct Senders {
    learned: HashMap<IpAddr, u32>,
}

impl Senders {
    fn accept(
        &mut self,
        datagram: &[u8],
        ip: IpAddr,
        local_nodes: &[LocalNode],
    ) -> Result<UdpPacket, &'static str> {
        let packet = pb::MeshPacket::decode(datagram).map_err(|_| "not a MeshPacket")?;
        // The checks the firmware makes on the same input.
        if !matches!(
            packet.payload_variant,
            Some(pb::mesh_packet::PayloadVariant::Encrypted(_))
        ) {
            return Err("not encrypted");
        }
        if packet.from == 0 || packet.id == 0 {
            return Err("no sender or packet id");
        }
        if packet.hop_limit > HOP_MAX || packet.hop_start > HOP_MAX {
            return Err("hop count out of range");
        }

        let relay = packet.relay_node;
        let matches_relay = |num: &u32| *num != 0 && relay_byte(*num) == relay;
        // Not received from anyone, and nobody has spent a hop on it.
        let made_here = !(1..=6).contains(&packet.transport_mechanism)
            && packet.hop_start == packet.hop_limit
            && matches_relay(&packet.from);
        let configured = local_nodes.iter().find(|node| node.ip == Some(ip));
        let mut learned = false;
        let sender_num = if let Some(num) = configured.map(|node| node.num).filter(matches_relay) {
            Some(num)
        } else if made_here {
            learned = self.learned.insert(ip, packet.from) != Some(packet.from);
            Some(packet.from)
        } else {
            self.learned.get(&ip).copied().filter(matches_relay)
        };
        let local = match sender_num {
            Some(num) => local_nodes.iter().any(|node| node.num == num),
            // Configured but not connected yet.
            None => configured.is_some_and(|node| node.num == 0),
        };
        Ok(UdpPacket {
            diagnostics: nexus::parse_packet(datagram),
            own: sender_num == Some(packet.from),
            sender_ip: ip.to_string(),
            packet,
            sender_num,
            local,
            learned,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALPHA: u32 = 0x1111_11aa;
    const BRAVO: u32 = 0x2222_22bb;
    const CHARLIE: u32 = 0x3333_33cc;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn packet(from: u32, sender: u32, transport: i32, hop_limit: u32) -> pb::MeshPacket {
        pb::MeshPacket {
            from,
            to: u32::MAX,
            id: 7,
            hop_start: 5,
            hop_limit,
            relay_node: relay_byte(sender),
            transport_mechanism: transport,
            rx_rssi: -80,
            rx_snr: 9.5,
            payload_variant: Some(pb::mesh_packet::PayloadVariant::Encrypted(vec![1; 20])),
            ..Default::default()
        }
    }

    fn accept(
        senders: &mut Senders,
        from: IpAddr,
        packet: &pb::MeshPacket,
        local: &[LocalNode],
    ) -> UdpPacket {
        senders
            .accept(&packet.encode_to_vec(), from, local)
            .unwrap()
    }

    #[test]
    fn a_configured_node_is_known_by_its_address() {
        let mut senders = Senders::default();
        let local = [LocalNode {
            ip: Some(ip(1)),
            num: ALPHA,
        }];
        let udp = accept(&mut senders, ip(1), &packet(CHARLIE, ALPHA, 1, 4), &local);
        assert_eq!(
            (udp.sender_num, udp.own, udp.local),
            (Some(ALPHA), false, true)
        );
        let udp = accept(&mut senders, ip(1), &packet(ALPHA, ALPHA, 0, 5), &local);
        assert_eq!(
            (udp.sender_num, udp.own, udp.local),
            (Some(ALPHA), true, true)
        );

        // Before the handshake its number is unknown, but it is still ours.
        let pending = [LocalNode {
            ip: Some(ip(1)),
            num: 0,
        }];
        let udp = accept(&mut senders, ip(1), &packet(CHARLIE, ALPHA, 1, 4), &pending);
        assert_eq!((udp.sender_num, udp.local), (None, true));

        // The relay byte disagrees: another node has that address now.
        let udp = accept(&mut senders, ip(1), &packet(CHARLIE, BRAVO, 1, 4), &local);
        assert_eq!((udp.sender_num, udp.local), (None, false));
    }

    #[test]
    fn an_unknown_address_is_learned_from_the_nodes_own_packets() {
        let mut senders = Senders::default();
        let relayed = packet(CHARLIE, BRAVO, 1, 4);
        assert_eq!(accept(&mut senders, ip(2), &relayed, &[]).sender_num, None);
        // Heard over the air without a hop spent: not the sender's own.
        let same_byte = packet(0x4444_44bb, BRAVO, 1, 5);
        assert_eq!(
            accept(&mut senders, ip(2), &same_byte, &[]).sender_num,
            None
        );
        // An answer in another node's name, as traffic management sends.
        let spoofed = packet(CHARLIE, BRAVO, 0, 5);
        assert_eq!(accept(&mut senders, ip(2), &spoofed, &[]).sender_num, None);

        let own = accept(&mut senders, ip(2), &packet(BRAVO, BRAVO, 0, 5), &[]);
        assert_eq!(
            (own.sender_num, own.own, own.learned),
            (Some(BRAVO), true, true)
        );
        assert!(!accept(&mut senders, ip(2), &packet(BRAVO, BRAVO, 7, 5), &[]).learned);
        let udp = accept(&mut senders, ip(2), &relayed, &[]);
        assert_eq!(
            (udp.sender_num, udp.own, udp.local),
            (Some(BRAVO), false, false)
        );
        // A configured node reached by host name is recognised once learned.
        let by_name = [LocalNode {
            ip: None,
            num: BRAVO,
        }];
        assert!(accept(&mut senders, ip(2), &relayed, &by_name).local);
        // The address moved to another node.
        let other = packet(CHARLIE, ALPHA, 1, 4);
        assert_eq!(accept(&mut senders, ip(2), &other, &[]).sender_num, None);
    }

    #[test]
    fn a_node_number_ending_in_zero_relays_as_ff() {
        let mut senders = Senders::default();
        let num = 0x5555_5500;
        let udp = accept(&mut senders, ip(3), &packet(num, num, 0, 5), &[]);
        assert_eq!(udp.packet.relay_node, 0xFF);
        assert_eq!(udp.sender_num, Some(num));
    }

    #[test]
    fn rejects_what_the_firmware_rejects() {
        let mut senders = Senders::default();
        let good = packet(CHARLIE, ALPHA, 1, 4);
        let mut reject = |packet: pb::MeshPacket| {
            senders
                .accept(&packet.encode_to_vec(), ip(1), &[])
                .unwrap_err()
        };
        assert_eq!(
            reject(pb::MeshPacket {
                from: 0,
                ..good.clone()
            }),
            "no sender or packet id"
        );
        assert_eq!(
            reject(pb::MeshPacket {
                hop_limit: 8,
                ..good.clone()
            }),
            "hop count out of range"
        );
        assert_eq!(
            reject(pb::MeshPacket {
                hop_start: 8,
                ..good.clone()
            }),
            "hop count out of range"
        );
        let decoded = pb::mesh_packet::PayloadVariant::Decoded(pb::Data::default());
        assert_eq!(
            reject(pb::MeshPacket {
                payload_variant: Some(decoded),
                ..good
            }),
            "not encrypted"
        );
        assert!(senders.accept(b"\xff\xff\xff", ip(1), &[]).is_err());
    }
}
