//! Axum web server and JSON API for the Muxtastic UI.

use std::collections::hash_map::DefaultHasher;
use std::fmt::Display;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use muxtastic_core::config::WebConfig;
use muxtastic_core::details::NodeDetails;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::info;

use crate::db::{
    Database, DirectNode, JrawNode, JrawStats, MeshCoreRelayStats, MeshCoreTraceEntry, Message,
    MqttGateway, Node, NodeName, PacketFilter, PacketFilterOptions, PacketListEntry, PacketRow,
    RawFilter, RawFilterOptions, RawFrame, Reception, ReceptionMatrix, RelaySample, RelayStats, Stats, Traceroute,
};

/// One physical node in the multi-node status payload.
#[derive(Debug, Clone, Serialize)]
pub struct NodeStatus {
    pub name: String,
    pub port: u16,
    pub connected: bool,
    pub node: Option<NodeDetails>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceGateway {
    pub name: String,
    pub node: Option<NodeDetails>,
    pub receiver: Option<String>,
    pub connected: bool,
    pub details: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientStatus {
    pub id: u64,
    pub peer: String,
    pub connected_secs: u64,
    pub idle_secs: u64,
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceStatus {
    pub name: String,
    pub kind: String,
    pub endpoint: String,
    pub connected: bool,
    pub details: String,
    pub topics: Vec<String>,
    pub node: Option<NodeDetails>,
    pub receiver: Option<String>,
    pub virtual_endpoint: Option<String>,
    /// Local nodes uplinking through this MQTT source.
    pub gateways: Vec<SourceGateway>,
    /// Clients currently connected to this physical source.
    pub clients: Vec<ClientStatus>,
}

/// Live daemon state included with the stats payload.
#[derive(Debug, Clone, Serialize)]
pub struct StatusSnapshot {
    pub version: String,
    pub uptime_secs: u64,
    pub physical_connected: bool,
    pub active_clients: usize,
    pub mqtt_enabled: bool,
    pub mqtt_connected: bool,
    pub database: String,
    pub nodes: Vec<NodeStatus>,
    pub sources: Vec<SourceStatus>,
}

pub type StatusFn = Arc<dyn Fn() -> StatusSnapshot + Send + Sync>;

#[derive(Clone)]
struct WebState {
    db: Arc<Database>,
    status: StatusFn,
    ui: Arc<UiConfig>,
}

/// Settings the page needs; never contains keys.
#[derive(Debug, Clone, Serialize)]
struct UiConfig {
    map_tile_url: String,
    map_attribution: String,
    meshcore_channels: Vec<UiChannel>,
    meshcore_regions: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct UiChannel {
    name: String,
    hash: u8,
}

impl UiConfig {
    fn new(config: &WebConfig, db: &Database) -> Self {
        let keys = db.meshcore_keys();
        Self {
            map_tile_url: config.map_tile_url.trim().to_owned(),
            map_attribution: config.map_attribution.trim().to_owned(),
            meshcore_channels: keys
                .channels()
                .iter()
                .map(|channel| UiChannel {
                    name: channel.name.clone(),
                    hash: channel.hash,
                })
                .collect(),
            meshcore_regions: keys
                .regions()
                .iter()
                .map(|region| region.name.clone())
                .collect(),
        }
    }
}

type ApiError = (StatusCode, String);

pub async fn serve(
    config: WebConfig,
    db: Arc<Database>,
    status: StatusFn,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind((config.host.as_str(), config.port)).await?;
    let address = listener.local_addr()?;
    info!(%address, database = %config.database, "web UI listening");

    let ui = Arc::new(UiConfig::new(&config, &db));
    axum::serve(listener, router(WebState { db, status, ui }))
        .with_graceful_shutdown(wait_for_shutdown(shutdown))
        .await?;
    info!("web UI stopped");
    Ok(())
}

fn router(state: WebState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/static/style.css", get(style))
        .route("/static/app.js", get(script))
        .route("/static/leaflet.js", get(leaflet_script))
        .route("/static/leaflet.css", get(leaflet_style))
        .route("/api/config", get(api_config))
        .route("/api/stats", get(api_stats))
        .route("/api/status", get(api_status))
        .route("/api/messages", get(api_messages))
        .route("/api/nodes", get(api_nodes))
        .route("/api/node-names", get(api_node_names))
        .route("/api/nodes/{num}", get(api_node))
        .route("/node/{num}", get(node_page))
        .route("/api/raw", get(api_raw))
        .route("/api/raw-filters", get(api_raw_filters))
        .route("/api/channels", get(api_channels))
        .route("/api/receptions", get(api_receptions))
        .route("/api/reception-matrix", get(api_reception_matrix))
        .route("/api/traceroutes", get(api_traceroutes))
        .route("/api/direct-nodes", get(api_direct_nodes))
        .route("/api/mqtt-gateways", get(api_mqtt_gateways))
        .route("/api/packets", get(api_packets))
        .route("/api/packet-filters", get(api_packet_filters))
        .route("/api/jraw-nodes", get(api_jraw_nodes))
        .route("/api/jraw-stats", get(api_jraw_stats))
        .route("/api/relay-stats", get(api_relay_stats))
        .route("/api/relay-series", get(api_relay_series))
        .route("/api/meshcore-traces", get(api_meshcore_traces))
        .route("/api/meshcore-relays", get(api_meshcore_relays))
        .route("/api/meshcore-gateways", get(api_meshcore_gateways))
        .route("/api/channel-nodes", get(api_channel_nodes))
        .layer(axum::middleware::from_fn(json_etag))
        .with_state(state)
}

async fn index(headers: HeaderMap) -> Response {
    static_asset(
        &headers,
        "text/html; charset=utf-8",
        include_str!("static/index.html"),
    )
}

async fn node_page(headers: HeaderMap) -> Response {
    static_asset(
        &headers,
        "text/html; charset=utf-8",
        include_str!("static/index.html"),
    )
}

async fn style(headers: HeaderMap) -> Response {
    static_asset(
        &headers,
        "text/css; charset=utf-8",
        include_str!("static/style.css"),
    )
}

async fn script(headers: HeaderMap) -> Response {
    static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        include_str!("static/app.js"),
    )
}

/// Leaflet 1.9.4 (BSD-2-Clause), vendored so the map needs no third-party script.
async fn leaflet_script(headers: HeaderMap) -> Response {
    static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        include_str!("static/leaflet.js"),
    )
}

async fn leaflet_style(headers: HeaderMap) -> Response {
    static_asset(
        &headers,
        "text/css; charset=utf-8",
        include_str!("static/leaflet.css"),
    )
}

/// Serve an embedded file with an ETag so browsers revalidate with a cheap
/// `304 Not Modified` instead of downloading it again, and still pick up a
/// new build immediately.
fn static_asset(headers: &HeaderMap, content_type: &'static str, body: &'static str) -> Response {
    let tag = etag(body);
    let cached = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(',').any(|candidate| candidate.trim() == tag));
    let caching = [
        (header::ETAG, tag),
        (header::CACHE_CONTROL, "no-cache".to_owned()),
    ];
    if cached {
        return (StatusCode::NOT_MODIFIED, caching).into_response();
    }
    (caching, [(header::CONTENT_TYPE, content_type)], body).into_response()
}

fn etag(body: &str) -> String {
    let mut hasher = DefaultHasher::new();
    body.hash(&mut hasher);
    format!("\"{:016x}\"", hasher.finish())
}

#[derive(Deserialize)]
struct JrawStatsQuery {
    kind: Option<i64>,
}

async fn api_jraw_stats(
    State(state): State<WebState>,
    Query(query): Query<JrawStatsQuery>,
) -> Result<Json<JrawStats>, ApiError> {
    let kind = query.kind.unwrap_or(1);
    if kind != 1 && kind != 2 {
        return Err((
            StatusCode::BAD_REQUEST,
            "kind must be 1 (MeshCore) or 2 (Reticulum)".to_owned(),
        ));
    }
    let stats = blocking(state.db.clone(), move |db| db.query_jraw_stats(kind)).await?;
    Ok(Json(stats))
}

async fn api_config(State(state): State<WebState>) -> Json<UiConfig> {
    Json(state.ui.as_ref().clone())
}

#[derive(Serialize)]
struct StatsResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<StatusSnapshot>,
    stats: Stats,
}

#[derive(Deserialize)]
struct StatsQuery {
    /// `false` leaves out the live status. The status changes every second
    /// (uptime), so without it an unchanged result can be answered with 304.
    status: Option<bool>,
}

async fn api_stats(
    State(state): State<WebState>,
    Query(query): Query<StatsQuery>,
) -> Result<Json<StatsResponse>, ApiError> {
    let stats = blocking(state.db.clone(), |db| db.query_stats()).await?;
    Ok(Json(StatsResponse {
        status: query.status.unwrap_or(true).then(|| (state.status)()),
        stats,
    }))
}

async fn api_status(State(state): State<WebState>) -> Json<StatusSnapshot> {
    Json((state.status)())
}

#[derive(Deserialize)]
struct MessagesQuery {
    channel: Option<String>,
    /// `meshtastic` or `meshcore`; both when absent.
    network: Option<String>,
    limit: Option<usize>,
}

async fn api_messages(
    State(state): State<WebState>,
    Query(query): Query<MessagesQuery>,
) -> Result<Json<Vec<Message>>, ApiError> {
    let limit = query.limit.unwrap_or(200);
    let messages = blocking(state.db.clone(), move |db| {
        db.query_messages_on(query.channel.as_deref(), query.network.as_deref(), limit)
    })
    .await?;
    Ok(Json(messages))
}

async fn api_nodes(State(state): State<WebState>) -> Result<Json<Vec<Node>>, ApiError> {
    let nodes = blocking(state.db.clone(), |db| db.query_nodes()).await?;
    Ok(Json(nodes))
}

async fn api_node_names(State(state): State<WebState>) -> Result<Json<Vec<NodeName>>, ApiError> {
    let nodes = blocking(state.db.clone(), |db| db.query_node_names()).await?;
    Ok(Json(nodes))
}

#[derive(Serialize)]
struct NodeDetailResponse {
    node: Node,
    packets: Vec<PacketRow>,
}

async fn api_node(
    State(state): State<WebState>,
    Path(num): Path<i64>,
) -> Result<Json<NodeDetailResponse>, ApiError> {
    let node = blocking(state.db.clone(), move |db| db.query_node(num)).await?;
    let Some(node) = node else {
        return Err((StatusCode::NOT_FOUND, "node not found".to_owned()));
    };
    let packets = blocking(state.db.clone(), move |db| db.query_node_packets(num, 200)).await?;
    Ok(Json(NodeDetailResponse { node, packets }))
}

#[derive(Deserialize)]
struct RawQuery {
    kind: Option<i64>,
    limit: Option<usize>,
    payload: Option<i64>,
    route: Option<i64>,
    channel: Option<i64>,
    decrypted: Option<bool>,
    region: Option<String>,
    q: Option<String>,
    /// MeshCore path hash size in bytes.
    hash_size: Option<i64>,
    /// `true`: one entry per MeshCore packet with all of its copies.
    group: Option<bool>,
}

#[derive(Deserialize)]
struct RawFiltersQuery {
    kind: Option<i64>,
}

async fn api_raw_filters(
    State(state): State<WebState>,
    Query(query): Query<RawFiltersQuery>,
) -> Result<Json<RawFilterOptions>, ApiError> {
    let kind = query.kind.unwrap_or(1);
    let options = blocking(state.db.clone(), move |db| db.query_raw_filters(kind)).await?;
    Ok(Json(options))
}

async fn api_raw(
    State(state): State<WebState>,
    Query(query): Query<RawQuery>,
) -> Result<Json<Vec<RawFrame>>, ApiError> {
    let limit = query.limit.unwrap_or(200);
    let filter = RawFilter {
        kind: query.kind,
        payload_type: query.payload,
        route_type: query.route,
        channel_hash: query.channel,
        decrypted: query.decrypted,
        region: query.region,
        search: query.q,
        path_hash_size: query.hash_size,
        group: query.group.unwrap_or(false),
    };
    let frames = blocking(state.db.clone(), move |db| {
        db.query_raw_frames_filtered(&filter, limit)
    })
    .await?;
    Ok(Json(frames))
}

/// Largest API response that gets an ETag; bigger ones are sent as they are.
const ETAG_MAX_BODY: usize = 32 * 1024 * 1024;

/// Give successful JSON API responses an ETag and answer a matching
/// `If-None-Match` with 304. The UI polls every few seconds and most polls
/// return the same data: this spares sending and re-parsing it.
async fn json_etag(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let api = request.uri().path().starts_with("/api/");
    let wanted = request
        .headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let response = next.run(request).await;
    let json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/json"));
    if !api || !json || response.status() != StatusCode::OK {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, ETAG_MAX_BODY).await else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "response too large").into_response();
    };
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    let tag = format!("\"{:016x}\"", hasher.finish());
    let matches = wanted
        .as_deref()
        .is_some_and(|value| value.split(',').any(|candidate| candidate.trim() == tag));
    let caching = [
        (header::ETAG, tag),
        (header::CACHE_CONTROL, "no-cache".to_owned()),
    ];
    if matches {
        return (StatusCode::NOT_MODIFIED, caching).into_response();
    }
    for (name, value) in caching {
        if let Ok(value) = value.parse() {
            parts.headers.insert(name, value);
        }
    }
    Response::from_parts(parts, axum::body::Body::from(bytes))
}

#[derive(Deserialize)]
struct ChannelNodesQuery {
    /// Channel name, or `#index` for an unnamed channel.
    key: String,
}

async fn api_channel_nodes(
    State(state): State<WebState>,
    Query(query): Query<ChannelNodesQuery>,
) -> Result<Json<Vec<crate::db::ChannelNodeCount>>, ApiError> {
    let nodes = blocking(state.db.clone(), move |db| db.query_channel_nodes(&query.key)).await?;
    Ok(Json(nodes))
}

async fn api_channels(
    State(state): State<WebState>,
) -> Result<Json<Vec<crate::db::ChannelInfo>>, ApiError> {
    let channels = blocking(state.db.clone(), |db| db.query_channels()).await?;
    Ok(Json(channels))
}

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<usize>,
}

async fn api_meshcore_traces(
    State(state): State<WebState>,
    Query(query): Query<LimitQuery>,
) -> Result<Json<Vec<MeshCoreTraceEntry>>, ApiError> {
    let limit = query.limit.unwrap_or(200);
    let traces = blocking(state.db.clone(), move |db| db.query_meshcore_traces(limit)).await?;
    Ok(Json(traces))
}

#[derive(Deserialize)]
struct MeshCoreRelaysQuery {
    /// Gateway node, as `!xxxxxxxx` or a decimal node number.
    gateway: String,
    limit: Option<usize>,
}

/// A node number written as `!xxxxxxxx` or in decimal.
fn parse_node_num(text: &str) -> Option<i64> {
    let text = text.trim();
    match text.strip_prefix('!') {
        Some(hex) => u32::from_str_radix(hex, 16).ok().map(i64::from),
        None => text.parse::<u32>().ok().map(i64::from),
    }
}

async fn api_meshcore_gateways(
    State(state): State<WebState>,
) -> Result<Json<Vec<String>>, ApiError> {
    let gateways = blocking(state.db.clone(), |db| db.query_meshcore_gateways()).await?;
    Ok(Json(gateways))
}

async fn api_meshcore_relays(
    State(state): State<WebState>,
    Query(query): Query<MeshCoreRelaysQuery>,
) -> Result<Json<MeshCoreRelayStats>, ApiError> {
    let Some(gateway) = parse_node_num(&query.gateway) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "gateway must be !xxxxxxxx or a node number".to_owned(),
        ));
    };
    let limit = query.limit.unwrap_or(100);
    let stats = blocking(state.db.clone(), move |db| db.query_meshcore_relays(gateway, limit)).await?;
    Ok(Json(stats))
}

#[derive(Deserialize)]
struct DirectNodesQuery {
    receiver: String,
    limit: Option<usize>,
}

async fn api_direct_nodes(
    State(state): State<WebState>,
    Query(query): Query<DirectNodesQuery>,
) -> Result<Json<Vec<DirectNode>>, ApiError> {
    let limit = query.limit.unwrap_or(200);
    let receiver = query.receiver;
    let nodes = blocking(state.db.clone(), move |db| {
        db.query_direct_nodes(&receiver, limit)
    })
    .await?;
    Ok(Json(nodes))
}

#[derive(Deserialize)]
struct MqttGatewaysQuery {
    limit: Option<usize>,
}

async fn api_mqtt_gateways(
    State(state): State<WebState>,
    Query(query): Query<MqttGatewaysQuery>,
) -> Result<Json<Vec<MqttGateway>>, ApiError> {
    let limit = query.limit.unwrap_or(500);
    let gateways = blocking(state.db.clone(), move |db| db.query_mqtt_gateways(limit)).await?;
    Ok(Json(gateways))
}

#[derive(Deserialize)]
struct PacketsQuery {
    portnum: Option<i64>,
    gateway: Option<String>,
    channel: Option<String>,
    source: Option<String>,
    decrypted: Option<bool>,
    limit: Option<usize>,
}

async fn api_packets(
    State(state): State<WebState>,
    Query(query): Query<PacketsQuery>,
) -> Result<Json<Vec<PacketListEntry>>, ApiError> {
    let filter = PacketFilter {
        portnum: query.portnum,
        gateway: query.gateway,
        channel: query.channel,
        source: query.source,
        decrypted: query.decrypted,
        limit: query.limit.unwrap_or(500),
    };
    let packets = blocking(state.db.clone(), move |db| db.query_packets(&filter)).await?;
    Ok(Json(packets))
}

async fn api_packet_filters(
    State(state): State<WebState>,
) -> Result<Json<PacketFilterOptions>, ApiError> {
    let filters = blocking(state.db.clone(), |db| db.query_packet_filters()).await?;
    Ok(Json(filters))
}

#[derive(Deserialize)]
struct JrawNodesQuery {
    kind: Option<i64>,
    limit: Option<usize>,
}

async fn api_jraw_nodes(
    State(state): State<WebState>,
    Query(query): Query<JrawNodesQuery>,
) -> Result<Json<Vec<JrawNode>>, ApiError> {
    let limit = query.limit.unwrap_or(500);
    let nodes = blocking(state.db.clone(), move |db| {
        db.query_jraw_nodes(query.kind, limit)
    })
    .await?;
    Ok(Json(nodes))
}

#[derive(Deserialize)]
struct RelayStatsQuery {
    receiver: String,
    limit: Option<usize>,
}

async fn api_relay_stats(
    State(state): State<WebState>,
    Query(query): Query<RelayStatsQuery>,
) -> Result<Json<Vec<RelayStats>>, ApiError> {
    let limit = query.limit.unwrap_or(100);
    let receiver = query.receiver;
    let stats = blocking(state.db.clone(), move |db| {
        db.query_relay_stats(&receiver, limit)
    })
    .await?;
    Ok(Json(stats))
}

async fn api_relay_series(
    State(state): State<WebState>,
    Query(query): Query<RelayStatsQuery>,
) -> Result<Json<Vec<RelaySample>>, ApiError> {
    let limit = query.limit.unwrap_or(2000);
    let receiver = query.receiver;
    let series = blocking(state.db.clone(), move |db| {
        db.query_relay_series(&receiver, limit)
    })
    .await?;
    Ok(Json(series))
}

#[derive(Deserialize)]
struct TraceroutesQuery {
    limit: Option<usize>,
}

async fn api_traceroutes(
    State(state): State<WebState>,
    Query(query): Query<TraceroutesQuery>,
) -> Result<Json<Vec<Traceroute>>, ApiError> {
    let limit = query.limit.unwrap_or(200);
    let traces = blocking(state.db.clone(), move |db| db.query_traceroutes(limit)).await?;
    Ok(Json(traces))
}

#[derive(Deserialize)]
struct ReceptionsQuery {
    from_num: Option<i64>,
    packet_id: Option<i64>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct ReceptionMatrixQuery {
    limit: Option<usize>,
}

async fn api_reception_matrix(
    State(state): State<WebState>,
    Query(query): Query<ReceptionMatrixQuery>,
) -> Result<Json<ReceptionMatrix>, ApiError> {
    let limit = query.limit.unwrap_or(100);
    let matrix = blocking(state.db.clone(), move |db| db.query_reception_matrix(limit)).await?;
    Ok(Json(matrix))
}

async fn api_receptions(
    State(state): State<WebState>,
    Query(query): Query<ReceptionsQuery>,
) -> Result<Json<Vec<Reception>>, ApiError> {
    let limit = query.limit.unwrap_or(200);
    let receptions = match (query.from_num, query.packet_id) {
        (Some(from_num), Some(packet_id)) => {
            blocking(state.db.clone(), move |db| {
                db.query_receptions(from_num, packet_id)
            })
            .await?
        }
        (Some(from_num), None) => {
            blocking(state.db.clone(), move |db| {
                db.query_node_receptions(from_num, limit)
            })
            .await?
        }
        _ => {
            blocking(state.db.clone(), move |db| {
                db.query_recent_receptions(limit)
            })
            .await?
        }
    };
    Ok(Json(receptions))
}

async fn blocking<T, F>(db: Arc<Database>, work: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&Database) -> anyhow::Result<T> + Send + 'static,
{
    match tokio::task::spawn_blocking(move || work(&db)).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(internal(error)),
        Err(error) => Err(internal(error)),
    }
}

fn internal(error: impl Display) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
}

async fn wait_for_shutdown(mut shutdown: watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}
