#![forbid(unsafe_code)]
//! Web UI and SQLite history for the Muxtastic multiplexer.
//!
//! The daemon feeds [`Database`] with `FromRadio` frames and reassembled Nexus
//! raw frames, then serves the tabbed UI over Axum. The SQLite file is a normal
//! database file that can be opened by any SQLite client.

pub mod adsb_db;
pub mod db;
pub mod mqtt_source;
pub mod nexus_db;
pub mod server;
mod swr;
pub mod telemetry_db;
pub mod udp_db;
pub mod udp_source;
mod util;

pub use db::{
    run_writer, BreakdownChart, BreakdownSeries, BreakdownWindow, ChannelCount, ChannelInfo,
    ChannelNodeCount, CountBucket, Database, DbReceiver, DbSource, DbWrite, DirectNode,
    DiscoverRequest, DiscoverResponse, FrameReception, HashMatch, HourBucket, HourlyBreakdown,
    JrawNode, JrawStats, LastHopMatch, MatrixCell, MatrixNetworks, MatrixPacket, MatrixReceiver,
    MeshCoreReception, MeshCoreRelay, MeshCoreRelaySample, MeshCoreRelayStats, MeshCoreTraceEntry,
    Message, MqttGateway, Node, NodeCount, NodeName, PacketFilter, PacketFilterOption,
    PacketFilterOptions, PacketListEntry, PacketRow, RawFilter, RawFilterOptions, RawFrame,
    Reception, ReceptionMatrix, RxDiagnostics, Stats, Totals, TraceCopy, TraceHop, Traceroute,
    BREAKDOWN_BUCKETS, BREAKDOWN_RANGE_SECS,
};
pub use mqtt_source::{run as run_mqtt_source, GatewayFilter};
pub use server::{
    serve, ClientStatus, NodeStatus, SourceGateway, SourceStatus, StatusFn, StatusSnapshot,
};
pub use udp_source::{run as run_udp_source, LocalNode, LocalNodes, UdpStatus};
