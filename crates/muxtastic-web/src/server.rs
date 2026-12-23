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
use tracing::{info, warn};

use crate::swr::{Lookup, SwrCache};

use crate::db::{
    BreakdownWindow, Database, DirectNode, HourlyBreakdown, JrawNode, JrawStats, MatrixNetworks,
    MeshCoreRelayStats, MeshCoreTraceEntry, Message, MqttGateway, Node, NodeName, PacketFilter,
    PacketFilterOptions, PacketListEntry, PacketRow, RawFilter, RawFilterOptions, RawFrame,
    Reception, ReceptionMatrix, RelaySample, RelayStats, Stats, Traceroute, BREAKDOWN_BUCKETS,
    BREAKDOWN_RANGE_SECS,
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
    /// Slow answers, served while the next one is computed (see `swr`).
    cache: Arc<SwrCache>,
}

/// How long a cached answer counts as current. Older ones are still served
/// while one background task recomputes them.
const STATS_FRESH: std::time::Duration = std::time::Duration::from_secs(10);
const CHANNELS_FRESH: std::time::Duration = std::time::Duration::from_secs(5);
const FILTERS_FRESH: std::time::Duration = std::time::Duration::from_secs(15);
const BREAKDOWN_FRESH: std::time::Duration = std::time::Duration::from_secs(10);
/// Answers computed faster than this are not cached: they stay exact (a small
/// or new database) and cost little to recompute on every poll.
const CACHE_MIN: std::time::Duration = std::time::Duration::from_millis(50);

/// Run `work` and keep its answer under `key` only when it was slow.
async fn compute_and_cache<T, F>(
    cache: Arc<SwrCache>,
    db: Arc<Database>,
    key: &str,
    work: F,
) -> Result<T, ApiError>
where
    T: Clone + Send + Sync + 'static,
    F: FnOnce(&Database) -> anyhow::Result<T> + Send + 'static,
{
    let started = std::time::Instant::now();
    let value = blocking(db, work).await?;
    if started.elapsed() >= CACHE_MIN {
        cache.store(key, value.clone());
    } else {
        cache.remove(key);
    }
    Ok(value)
}

/// Answer from the cache under `key` when it holds a current value; an
/// expired one is answered too, and refreshed in the background. Only a miss
/// waits for `work`, and only slow answers are kept (see [`CACHE_MIN`]).
async fn cached<T, F>(
    state: &WebState,
    key: String,
    fresh: std::time::Duration,
    work: F,
) -> Result<T, ApiError>
where
    T: Clone + Send + Sync + 'static,
    F: FnOnce(&Database) -> anyhow::Result<T> + Send + 'static,
{
    match state.cache.lookup::<T>(&key, fresh) {
        Lookup::Fresh(value) => Ok(value),
        Lookup::Stale { value, refresh } => {
            if refresh {
                let cache = state.cache.clone();
                let db = state.db.clone();
                tokio::spawn(async move {
                    if let Err((_, error)) = compute_and_cache(cache.clone(), db, &key, work).await
                    {
                        warn!(%key, %error, "background refresh failed");
                        cache.refresh_failed(&key);
                    }
                });
            }
            Ok(value)
        }
        Lookup::Miss => compute_and_cache(state.cache.clone(), state.db.clone(), &key, work).await,
    }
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
    let cache = Arc::new(SwrCache::new());
    axum::serve(
        listener,
        router(WebState {
            db,
            status,
            ui,
            cache,
        }),
    )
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
        .route("/static/themes.js", get(themes_script))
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
        .route("/api/hourly-breakdown", get(api_hourly_breakdown))
        .route("/api/relay-stats", get(api_relay_stats))
        .route("/api/relay-series", get(api_relay_series))
        .route("/api/meshcore-traces", get(api_meshcore_traces))
        .route("/api/meshcore-relays", get(api_meshcore_relays))
        .route("/api/meshcore-gateways", get(api_meshcore_gateways))
        .route("/api/channel-nodes", get(api_channel_nodes))
        .route("/api/adsb/aircraft", get(api_adsb_aircraft))
        .route("/api/adsb/frames", get(api_adsb_frames))
        .route("/api/adsb/stats", get(api_adsb_stats))
        .route("/api/telemetry/latest", get(api_telemetry_latest))
        .route("/api/telemetry/series", get(api_telemetry_series))
        .route("/api/nexus/overview", get(api_nexus_overview))
        .route("/api/nexus/series", get(api_nexus_series))
        .route("/api/udp", get(api_udp))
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

async fn themes_script(headers: HeaderMap) -> Response {
    static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        include_str!("static/themes.js"),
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

#[derive(Deserialize)]
struct HourlyBreakdownQuery {
    /// 0 Meshtastic (default), 1 MeshCore, 2 Reticulum.
    kind: Option<i64>,
    /// Seconds covered (default a day).
    range: Option<i64>,
    /// Unix time the window ends at (default now).
    end: Option<i64>,
    /// Most buckets wanted; the bucket size is the smallest that fits (default 24).
    buckets: Option<usize>,
    /// Minutes east of UTC, to start buckets at local hours and midnights.
    tz: Option<i64>,
}

async fn api_hourly_breakdown(
    State(state): State<WebState>,
    Query(query): Query<HourlyBreakdownQuery>,
) -> Result<Json<HourlyBreakdown>, ApiError> {
    let kind = query.kind.unwrap_or(0);
    if !(0..=2).contains(&kind) && kind != crate::db::BREAKDOWN_ADSB {
        return Err((
            StatusCode::BAD_REQUEST,
            "kind must be 0 (Meshtastic), 1 (MeshCore), 2 (Reticulum) or 4 (ADS-B)".to_owned(),
        ));
    }
    let range = query.range.unwrap_or(86_400);
    if !BREAKDOWN_RANGE_SECS.contains(&range) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "range must be {} to {} seconds",
                BREAKDOWN_RANGE_SECS.start(),
                BREAKDOWN_RANGE_SECS.end()
            ),
        ));
    }
    let buckets = query.buckets.unwrap_or(24);
    if !BREAKDOWN_BUCKETS.contains(&buckets) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "buckets must be {} to {}",
                BREAKDOWN_BUCKETS.start(),
                BREAKDOWN_BUCKETS.end()
            ),
        ));
    }
    let tz = query.tz.unwrap_or(0);
    if !(-14 * 60..=14 * 60).contains(&tz) {
        return Err((
            StatusCode::BAD_REQUEST,
            "tz must be -840 to 840 minutes".to_owned(),
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64);
    // A window may not end in the future: there is nothing there yet.
    let end = query.end.unwrap_or(now).min(now);
    let window = BreakdownWindow::new(range, end, buckets, tz * 60);
    let key = format!(
        "breakdown:{kind}:{}:{}:{}:{}",
        window.start, window.step, window.count, window.offset
    );
    let breakdown = cached(&state, key, BREAKDOWN_FRESH, move |db| {
        db.query_breakdown(kind, window)
    })
    .await?;
    Ok(Json(breakdown))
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
    let stats = cached(
        &state,
        format!("jraw-stats:{kind}"),
        STATS_FRESH,
        move |db| db.query_jraw_stats(kind),
    )
    .await?;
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
    let stats = cached(&state, "stats".to_owned(), STATS_FRESH, |db| {
        db.query_stats()
    })
    .await?;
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
    let options = cached(
        &state,
        format!("raw-filters:{kind}"),
        FILTERS_FRESH,
        move |db| db.query_raw_filters(kind),
    )
    .await?;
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
    let nodes = blocking(state.db.clone(), move |db| {
        db.query_channel_nodes(&query.key)
    })
    .await?;
    Ok(Json(nodes))
}

async fn api_channels(
    State(state): State<WebState>,
) -> Result<Json<Vec<crate::db::ChannelInfo>>, ApiError> {
    let channels = cached(&state, "channels".to_owned(), CHANNELS_FRESH, |db| {
        db.query_channels()
    })
    .await?;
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
    let stats = blocking(state.db.clone(), move |db| {
        db.query_meshcore_relays(gateway, limit)
    })
    .await?;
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
    let gateways = cached(
        &state,
        format!("mqtt-gateways:{limit}"),
        FILTERS_FRESH,
        move |db| db.query_mqtt_gateways(limit),
    )
    .await?;
    Ok(Json(gateways))
}

#[derive(Deserialize)]
struct PacketsQuery {
    portnum: Option<i64>,
    gateway: Option<String>,
    channel: Option<String>,
    source: Option<String>,
    decrypted: Option<bool>,
    ok_to_mqtt: Option<String>,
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
        ok_to_mqtt: query.ok_to_mqtt.filter(|value| !value.is_empty()),
        limit: query.limit.unwrap_or(500),
    };
    let packets = blocking(state.db.clone(), move |db| db.query_packets(&filter)).await?;
    Ok(Json(packets))
}

async fn api_packet_filters(
    State(state): State<WebState>,
) -> Result<Json<PacketFilterOptions>, ApiError> {
    let filters = cached(&state, "packet-filters".to_owned(), FILTERS_FRESH, |db| {
        db.query_packet_filters()
    })
    .await?;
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
    /// Comma-separated: `meshtastic`, `meshcore`, `reticulum` (default Meshtastic).
    networks: Option<String>,
}

async fn api_reception_matrix(
    State(state): State<WebState>,
    Query(query): Query<ReceptionMatrixQuery>,
) -> Result<Json<ReceptionMatrix>, ApiError> {
    let limit = query.limit.unwrap_or(100);
    let networks = MatrixNetworks::parse(query.networks.as_deref().unwrap_or(""));
    let matrix = blocking(state.db.clone(), move |db| {
        db.query_reception_matrix(networks, limit)
    })
    .await?;
    Ok(Json(matrix))
}

#[derive(Deserialize)]
struct UdpQuery {
    limit: Option<usize>,
}

async fn api_udp(
    State(state): State<WebState>,
    Query(query): Query<UdpQuery>,
) -> Result<Json<crate::udp_db::UdpOverview>, ApiError> {
    let limit = query.limit.unwrap_or(200);
    let overview = blocking(state.db.clone(), move |db| db.query_udp(limit)).await?;
    Ok(Json(overview))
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

#[derive(Deserialize)]
struct AdsbAircraftQuery {
    /// Seconds since last heard (default one hour, at most a week).
    max_age: Option<i64>,
}

async fn api_adsb_aircraft(
    State(state): State<WebState>,
    Query(query): Query<AdsbAircraftQuery>,
) -> Result<Json<Vec<crate::adsb_db::AdsbAircraft>>, ApiError> {
    let max_age = query.max_age.unwrap_or(3_600).clamp(10, 7 * 86_400);
    let aircraft = blocking(state.db.clone(), move |db| db.query_adsb_aircraft(max_age)).await?;
    Ok(Json(aircraft))
}

#[derive(Deserialize)]
struct AdsbFramesQuery {
    /// Hex ICAO address, e.g. `4840D6`.
    icao: Option<String>,
    limit: Option<usize>,
}

async fn api_adsb_frames(
    State(state): State<WebState>,
    Query(query): Query<AdsbFramesQuery>,
) -> Result<Json<Vec<crate::adsb_db::AdsbFrameRow>>, ApiError> {
    let limit = query.limit.unwrap_or(200).min(2_000);
    let icao = match query
        .icao
        .as_deref()
        .map(str::trim)
        .filter(|icao| !icao.is_empty())
    {
        Some(icao) => Some(
            u32::from_str_radix(icao, 16)
                .ok()
                .filter(|value| *value <= 0xFF_FFFF)
                .ok_or_else(|| bad_request("icao must be a 24-bit hex address"))?,
        ),
        None => None,
    };
    let frames = blocking(state.db.clone(), move |db| {
        db.query_adsb_frames(icao, limit)
    })
    .await?;
    Ok(Json(frames))
}

async fn api_adsb_stats(
    State(state): State<WebState>,
) -> Result<Json<crate::adsb_db::AdsbStats>, ApiError> {
    let stats = blocking(state.db.clone(), |db| db.query_adsb_stats()).await?;
    Ok(Json(stats))
}

#[derive(Deserialize)]
struct TelemetryLatestQuery {
    /// Seconds back to look for nodes (default 7 days).
    max_age: Option<i64>,
}

async fn api_telemetry_latest(
    State(state): State<WebState>,
    Query(query): Query<TelemetryLatestQuery>,
) -> Result<Json<Vec<crate::telemetry_db::TelemetryNode>>, ApiError> {
    let max_age = query.max_age.unwrap_or(7 * 86_400).clamp(60, 90 * 86_400);
    let nodes = blocking(state.db.clone(), move |db| {
        db.query_telemetry_latest(max_age)
    })
    .await?;
    Ok(Json(nodes))
}

#[derive(Deserialize)]
struct TelemetrySeriesQuery {
    /// `!xxxxxxxx` or the node number in decimal.
    node: String,
    range: Option<i64>,
    end: Option<i64>,
    buckets: Option<usize>,
    /// Minutes east of UTC.
    tz: Option<i64>,
}

async fn api_telemetry_series(
    State(state): State<WebState>,
    Query(query): Query<TelemetrySeriesQuery>,
) -> Result<Json<crate::telemetry_db::TelemetrySeries>, ApiError> {
    let (node, window) = series_window(&query)?;
    let series = blocking(state.db.clone(), move |db| {
        db.query_telemetry_series(node, window)
    })
    .await?;
    Ok(Json(series))
}

async fn api_nexus_overview(
    State(state): State<WebState>,
    Query(query): Query<TelemetryLatestQuery>,
) -> Result<Json<crate::nexus_db::NexusOverview>, ApiError> {
    let max_age = query.max_age.unwrap_or(7 * 86_400).clamp(60, 90 * 86_400);
    let overview = blocking(state.db.clone(), move |db| db.query_nexus_overview(max_age)).await?;
    Ok(Json(overview))
}

async fn api_nexus_series(
    State(state): State<WebState>,
    Query(query): Query<TelemetrySeriesQuery>,
) -> Result<Json<crate::telemetry_db::TelemetrySeries>, ApiError> {
    let (node, window) = series_window(&query)?;
    let series = blocking(state.db.clone(), move |db| {
        db.query_nexus_series(node, window)
    })
    .await?;
    Ok(Json(series))
}

/// The node and time window a series query asks for.
fn series_window(query: &TelemetrySeriesQuery) -> Result<(u32, BreakdownWindow), ApiError> {
    let node = parse_node_num(&query.node)
        .map(|num| num as u32)
        .ok_or_else(|| bad_request("node must be !xxxxxxxx or a node number"))?;
    let range = query.range.unwrap_or(86_400);
    if !BREAKDOWN_RANGE_SECS.contains(&range) {
        return Err(bad_request("range must be 300 to 7776000 seconds"));
    }
    let buckets = query.buckets.unwrap_or(120);
    if !crate::db::BREAKDOWN_BUCKETS.contains(&buckets) {
        return Err(bad_request("buckets must be 6 to 400"));
    }
    let tz = query.tz.unwrap_or(0);
    if !(-14 * 60..=14 * 60).contains(&tz) {
        return Err(bad_request("tz must be -840 to 840 minutes"));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64);
    let end = query.end.unwrap_or(now).min(now);
    Ok((node, BreakdownWindow::new(range, end, buckets, tz * 60)))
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

fn bad_request(message: &str) -> ApiError {
    (StatusCode::BAD_REQUEST, message.to_owned())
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
