/**
 * Rows drawn per step in the big lists. The browser lays out a 12-column row
 * in ~0.55 ms (measured: 2,674 nodes took 1.6 s), so all at once is slow.
 */
const LIST_PAGE = 200;
/** Packets fetched per step, and the most the server returns. */
const PACKET_PAGE = 150;
const PACKET_MAX = 500;

const state = {
  tab: "stats",
  channel: "",
  rawKind: "",
  nodeSearch: "",
  nodeRole: "",
  nodeVia: "",
  nodeHardware: "",
  nodeChannel: "",
  nodeIdKind: "",
  nodeOkMqtt: "",
  /** "" any time; a positive number of seconds = heard within it; negative = silent for at least that long. */
  nodeAge: "",
  nodeJType: "",
  nodeJGateway: "",
  nodeMcFirmware: "",
  nodeMcRegion: "",
  nodeMcHash: "",
  nodeJFlag: "",
  dupKeysOpen: false,
  nodeSort: "last_heard",
  nodeSortDir: "desc",
  nodes: [],
  nodeFamily: "mt",
  nodeNames: new Map(),
  packetFamily: "mt",
  packetProtocol: "",
  packetChannel: "",
  packetGateway: "",
  packetSource: "",
  packetDecrypted: "",
  packetOkMqtt: "",
  nodeNamesAt: 0,
  nodeNamesSignature: "",
  nodeNamesVersion: 0,
  uiConfig: null,
  mapMeshtastic: true,
  mapAircraft: true,
  aircraftMaxAge: "3600",
  aircraftSearch: "",
  /** ICAO (hex) whose frames are listed, or null for all. */
  aircraftIcao: null,
  /** Telemetry tab: "gateways" (the sources) or "all" nodes. */
  telemetryScope: "gateways",
  nexusSearch: "",
  nexusFirmware: "",
  nexusNode: null,
  nexusOverview: null,
  nexusSeries: null,
  nexusExScope: "node",
  nexusExKind: "",
  nexusExShow: 40,
  telemetrySearch: "",
  /** Node whose charts are drawn, or null for the first listed. */
  telemetryNode: null,
  telemetryNodes: null,
  telemetrySeries: null,
  mapMeshCore: true,
  mapMaxAge: "",
  /** Role tick-box keys (`mt:<role>`, `mc:<type>`) the viewer unticked. */
  mapHiddenRoles: new Set(),
  mapChannel: "",
  mapSf: "",
  mapVia: "",
  receptionsView: "live",
  matrixLimit: "100",
  matrixMqtt: true,
  matrixDiag: false,
  matrixNetworks: new Set(["meshtastic"]),
  statsFamily: "mt",
  /** Rows of the node list drawn, and the filters they were counted for. */
  nodeShow: LIST_PAGE,
  nodeShowKey: "",
  /** Packets fetched for the Packets tab, and the filters they were counted for. */
  packetLimit: PACKET_PAGE,
  packetLimitKey: "",
  /** Mesh Stats chart window: `range` seconds ending at `end` (null = now). */
  statsRange: { range: 86400, end: null },
  /** Latest `/api/hourly-breakdown` per stats family, as the page shows it. */
  breakdowns: {},
  /** Series labels hidden per chart (`<family>:<chart key>`). */
  chartHidden: new Map(),
  /** "bars" (default) or "lines" per chart. */
  chartModes: new Map(),
  /** The chart open large: { family, key, data, sort, dir }, or null. */
  chartView: null,
  jrawPayload: "",
  jrawRoute: "",
  jrawChannel: "",
  jrawDecrypted: "",
  jrawRegion: "",
  jrawSearch: "",
  jrawHashSize: "",
  chatNetwork: "",
  tracesFamily: "mt",
  /** Gateways (`!xxxxxxxx`) with stored MeshCore frames. */
  meshCoreGateways: [],
  jrawNodes: [],
  jrawSort: "last_heard",
  jrawSortDir: "desc",
};

const $ = (id) => document.getElementById(id);

const POLL_INTERVAL_MS = 3000;
/**
 * Tabs whose lists are big (thousands of table rows, MB-sized answers) poll
 * this often instead; the status header keeps updating every POLL_INTERVAL_MS.
 */
const SLOW_POLL_MS = 15000;
const SLOW_POLL_TABS = new Set(["nodes", "map", "packets"]);
/** Filter option lists change slowly: reuse a fetched one this long. */
const FILTER_MAX_AGE_MS = 30000;
const FETCH_TIMEOUT_MS = 15000;
const NODE_NAMES_MAX_AGE_MS = 30000;
const SEARCH_DEBOUNCE_MS = 150;
/** Timestamps further ahead of the browser clock than this are flagged. */
const FUTURE_SLACK_SECS = 120;
/** 2020-01-01T00:00:00Z; radio clocks reporting earlier times have no valid RTC. */
const MIN_PLAUSIBLE_TIME = 1577836800;
/** A radio rx_time this far from the server receive time is flagged in chat. */
const RX_TIME_SKEW_SECS = 3600;
const TRACE_UNKNOWN_NODE = 0xffffffff;
const TRACE_UNKNOWN_SNR = -128;

/** Bidi embedding/override/isolate controls; mesh names must not reorder the UI. */
const BIDI_CONTROLS = /[‪-‮⁦-⁩]/g;

function clean(value) {
  return String(value ?? "").replace(BIDI_CONTROLS, "");
}

const ROLE_NAMES = {
  0: "Client",
  1: "Client mute",
  2: "Router",
  3: "Router client",
  4: "Repeater",
  5: "Tracker",
  6: "Sensor",
  7: "TAK",
  8: "Client hidden",
  9: "Lost & found",
  10: "TAK tracker",
  11: "Router late",
  12: "Client base",
};

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = clean(text);
  return node;
}

function textNode(value) {
  return document.createTextNode(clean(value));
}

/** Last rendered payload per DOM target, so identical polls do not rebuild it. */
const renderSignatures = new Map();

/**
 * Run `render` only when `data` (plus `extra` render inputs) differs from what
 * this target last rendered. Keeps text selection, focus and open elements
 * alive across polls that returned nothing new.
 */
/** Data object and extra key each list was last rendered from. */
const renderedFrom = new Map();

function renderIfChanged(key, data, extra, render) {
  // An unchanged API response comes back as the very same object (see
  // getJson), so most polls stop here without serialising anything.
  const previous = renderedFrom.get(key);
  if (previous && previous.data === data && previous.extra === extra) return false;
  const signature = `${extra}\u0000${JSON.stringify(data)}`;
  if (renderSignatures.get(key) === signature) {
    renderedFrom.set(key, { data, extra });
    return false;
  }
  renderSignatures.delete(key);
  renderedFrom.delete(key);
  render();
  renderSignatures.set(key, signature);
  renderedFrom.set(key, { data, extra });
  return true;
}

function fmtNum(value) {
  return Number(value ?? 0).toLocaleString();
}

function fmtPercent(value) {
  return `${Number(value ?? 0).toFixed(1)}%`;
}

function fmtBytes(value) {
  const bytes = Number(value ?? 0);
  if (bytes < 1024) {
    const rounded = bytes >= 10 ? Math.round(bytes) : Number(bytes.toFixed(1));
    return `${rounded} B`;
  }
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GiB`;
}

function fmtHourly(value) {
  return `${fmtNum(Math.round(Number(value ?? 0)))}/h`;
}

function fmtTime(seconds) {
  if (!seconds) return "—";
  return new Date(Number(seconds) * 1000).toLocaleString();
}

/**
 * Compact local clock time: `HH:MM:SS` for today, with the date in front
 * (`YYYY-MM-DD HH:MM:SS`) for any other day.
 */
function fmtClock(seconds) {
  if (!seconds) return "—";
  const value = Number(seconds);
  if (!Number.isFinite(value)) return "invalid time";
  const date = new Date(value * 1000);
  if (Number.isNaN(date.getTime())) return "invalid time";
  const two = (number) => String(number).padStart(2, "0");
  const time = `${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}`;
  const now = new Date();
  const today = date.getFullYear() === now.getFullYear()
    && date.getMonth() === now.getMonth() && date.getDate() === now.getDate();
  if (today) return time;
  return `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())} ${time}`;
}

function fmtDuration(seconds) {
  const total = Math.max(0, Math.floor(Number(seconds ?? 0)));
  if (total < 60) return `${total}s`;
  const minutes = Math.floor(total / 60);
  if (minutes < 60) return `${minutes}m ${total % 60}s`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ${minutes % 60}m`;
  const days = Math.floor(hours / 24);
  return `${days}d ${hours % 24}h`;
}

/** Why a unix timestamp is suspect, or null when it looks sane. */
function timeProblem(seconds) {
  const value = Number(seconds);
  if (!Number.isFinite(value)) return "not a valid time";
  if (value - Date.now() / 1000 > FUTURE_SLACK_SECS) return "in the future";
  if (value < MIN_PLAUSIBLE_TIME) return "implausibly old";
  return null;
}

function fmtAgo(seconds) {
  if (!seconds) return "—";
  const value = Number(seconds);
  if (!Number.isFinite(value)) return "invalid time";
  const ahead = value - Date.now() / 1000;
  if (ahead > FUTURE_SLACK_SECS) return `in ${fmtDuration(ahead)} (future)`;
  const diff = Math.max(0, -ahead);
  if (diff < 60) return `${Math.floor(diff)}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function updateTimeElement(node) {
  const raw = node.dataset.ago;
  const seconds = raw === "" ? 0 : Number(raw);
  const clock = node.dataset.clock === "1";
  const text = clock ? fmtClock(seconds) : fmtAgo(seconds);
  if (node.textContent !== text) node.textContent = text;
  const problem = seconds ? timeProblem(seconds) : null;
  node.classList.toggle("bad-value", Boolean(problem));
  const suffix = node.dataset.titleSuffix || "";
  const ago = clock && seconds ? ` · ${fmtAgo(seconds)}` : "";
  const title = `${fmtTime(seconds)}${ago}${problem ? ` · timestamp ${problem}` : ""}${suffix}`;
  if (node.title !== title) node.title = title;
}

/**
 * Relative-time element. Suspect timestamps are shown in red instead of being
 * clamped, and the label is kept fresh by `refreshAgoLabels` without a rebuild.
 */
function timeElement(tag, className, seconds, titleSuffix = "") {
  const node = element(tag, className);
  node.dataset.ago = seconds == null ? "" : String(seconds);
  if (titleSuffix) node.dataset.titleSuffix = titleSuffix;
  updateTimeElement(node);
  return node;
}

/**
 * Clock-time element for the packet lists: shows when it happened rather than
 * how long ago, keeps the relative time in the tooltip, and flags suspect
 * timestamps in red like `timeElement`.
 */
function clockElement(tag, className, seconds, titleSuffix = "") {
  const node = element(tag, className);
  node.dataset.ago = seconds == null ? "" : String(seconds);
  node.dataset.clock = "1";
  if (titleSuffix) node.dataset.titleSuffix = titleSuffix;
  updateTimeElement(node);
  return node;
}

function refreshAgoLabels() {
  for (const node of document.querySelectorAll(".panel.active [data-ago]")) updateTimeElement(node);
}

/** Flag a radio-supplied rx_time that is garbage or far from the server clock. */
function rxTimeProblem(rxTime, receivedAt) {
  if (!rxTime) return null;
  const problem = timeProblem(rxTime);
  if (problem) return problem;
  if (receivedAt) {
    const skew = Math.abs(Number(rxTime) - Number(receivedAt));
    if (skew > RX_TIME_SKEW_SECS) return `radio clock differs from server by ${fmtDuration(skew)}`;
  }
  return null;
}

/** Hop usage; inconsistent hop fields are flagged instead of going negative. */
function hopsInfo(hopStart, hopLimit) {
  if (hopStart == null || hopLimit == null) return null;
  const start = Number(hopStart);
  const limit = Number(hopLimit);
  if (!Number.isFinite(start) || !Number.isFinite(limit) || start < 0 || limit < 0 || limit > start) {
    return { text: `?/${hopStart}`, bad: true, title: `inconsistent hop fields: hop_start ${hopStart}, hop_limit ${hopLimit}` };
  }
  return { text: `${start - limit}/${start}`, bad: false, title: "" };
}

function hopsElement(tag, className, info, prefix = "") {
  const node = element(tag, info.bad ? `${className} bad-value`.trim() : className, `${prefix}${info.text}`);
  if (info.title) node.title = info.title;
  return node;
}

/** Classify a node position: usable, absent, no GPS fix (0, 0) or out of range. */
function nodePosition(node) {
  if (node.latitude_i == null || node.longitude_i == null) return { state: "none" };
  const latitude = Number(node.latitude_i) * 1e-7;
  const longitude = Number(node.longitude_i) * 1e-7;
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude)) {
    return { state: "invalid", text: `${node.latitude_i}, ${node.longitude_i}` };
  }
  if (Number(node.latitude_i) === 0 && Number(node.longitude_i) === 0) return { state: "nofix" };
  const text = `${latitude.toFixed(5)}, ${longitude.toFixed(5)}`;
  if (Math.abs(latitude) > 90 || Math.abs(longitude) > 180) return { state: "invalid", text };
  return { state: "ok", text, latitude: latitude.toFixed(5), longitude: longitude.toFixed(5) };
}

function positionContent(node) {
  const position = nodePosition(node);
  if (position.state === "ok") {
    const link = element("a", "", position.text);
    link.href = `https://www.openstreetmap.org/?mlat=${position.latitude}&mlon=${position.longitude}#map=15/${position.latitude}/${position.longitude}`;
    link.target = "_blank";
    link.rel = "noreferrer";
    return link;
  }
  if (position.state === "invalid") {
    const bad = element("span", "bad-value", `invalid: ${position.text}`);
    bad.title = "coordinates out of range";
    return bad;
  }
  if (position.state === "nofix") {
    const noFix = element("span", "muted", "no fix");
    noFix.title = "node reported 0, 0 (no GPS fix)";
    return noFix;
  }
  return document.createTextNode("—");
}

function percentile(values, fraction) {
  if (!values.length) return 0;
  const sorted = [...values].sort((left, right) => left - right);
  const position = (sorted.length - 1) * fraction;
  const lower = Math.floor(position);
  const upper = Math.ceil(position);
  if (lower === upper) return sorted[lower];
  const weight = position - lower;
  return sorted[lower] * (1 - weight) + sorted[upper] * weight;
}

function fmtOneDecimal(value) {
  if (value == null) return "—";
  const text = Number(value).toFixed(1);
  return text.endsWith(".0") ? text.slice(0, -2) : text;
}

function fmtSnr(value) {
  return value == null ? "—" : `${fmtOneDecimal(value)} dB`;
}

function fmtRssi(value) {
  return value == null ? "—" : `${fmtOneDecimal(value)} dBm`;
}

/**
 * Nexus `rx_sf_tier` (2.8.301+): spreading factor in the low nibble, TIER
 * detector in the high nibble (0 = main, 1-3 = side). Out-of-range values are
 * shown raw and flagged, never dropped.
 */
function sfTierInfo(raw) {
  if (raw == null) return null;
  const value = Number(raw);
  const sf = value & 0x0f;
  const tier = value >> 4;
  const text = `SF${sf}${tier ? ` · tier ${tier}` : ""}`;
  if (sf < 5 || sf > 12 || tier > 3) {
    return {
      text: `${text} (raw 0x${value.toString(16).padStart(2, "0")})`,
      bad: true,
      title: "rx_sf_tier out of range: the SF must be 5-12 and the tier 0-3",
    };
  }
  return {
    text,
    bad: false,
    title: tier ? `received on TIER side detector ${tier} at SF${sf}` : `received on the main detector at SF${sf}`,
  };
}

/** Δf, CR and SF of one copy as " · "-separated spans, or null without any. */
function rxDiagnosticsElement(copy, className = "muted") {
  const parts = [];
  if (copy.rx_frequency_error != null) parts.push(element("span", className, `Δf ${Math.round(Number(copy.rx_frequency_error))} Hz`));
  if (copy.rx_coding_rate != null) parts.push(element("span", className, `CR ${Number(copy.rx_coding_rate) + 4}`));
  if (copy.rx_sf_tier != null) parts.push(sfTierElement("span", className, copy.rx_sf_tier));
  if (!parts.length) return null;
  const wrap = element("span");
  parts.forEach((part, index) => {
    if (index) wrap.appendChild(element("span", className, " · "));
    wrap.appendChild(part);
  });
  return wrap;
}

/** Δf, CR and SF table cells of one copy ("—" when not reported). */
function rxDiagnosticsCells(copy) {
  return [
    element("td", "num", copy.rx_frequency_error == null ? "—" : `${Math.round(Number(copy.rx_frequency_error))} Hz`),
    element("td", "num", copy.rx_coding_rate == null ? "—" : `${Number(copy.rx_coding_rate) + 4}`),
    sfTierElement("td", "", copy.rx_sf_tier),
  ];
}

function sfTierElement(tag, className, raw) {
  const info = sfTierInfo(raw);
  if (!info) return element(tag, className, "—");
  const node = element(tag, info.bad ? `${className} bad-value`.trim() : className, info.text);
  node.title = info.title;
  return node;
}

function channelLabel(channel, name) {
  const id = Number(channel);
  if (id === 512) return "PKI";
  if (id >= 256 && id < 512) return `Opaque 0x${(id - 256).toString(16).padStart(2, "0")}`;
  return name && name.length ? name : `Channel ${id}`;
}

function channelKey(channel, name) {
  return name && name.length ? name : `#${Number(channel)}`;
}

function nodeLabel(node) {
  return node.long_name || node.short_name || node.node_id || `!${Number(node.num).toString(16).padStart(8, "0")}`;
}

function shortId(num) {
  return `!${Number(num).toString(16).padStart(8, "0")}`;
}

function nodeNumFromId(value) {
  if (value === null || value === undefined) return null;
  const text = String(value).trim();
  if (!text) return null;
  const hex = text.startsWith("!") ? text.slice(1) : text;
  if (!/^[0-9a-fA-F]{1,8}$/.test(hex)) return null;
  return parseInt(hex, 16);
}

/** Resolve a gateway id to its known node name, falling back to the id. */
function gatewayLabel(value) {
  const num = nodeNumFromId(value);
  if (num !== null) {
    const name = state.nodeNames.get(num);
    if (name) return name;
  }
  return value || "unknown";
}

/** Resolve a comma-separated gateway list from the Nodes query. */
function gatewayLabels(value) {
  const parts = String(value || "")
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean);
  return parts.length ? parts.map(gatewayLabel).join(", ") : "";
}

/** How a packet reached Muxtastic. */
function packetSourceLabel(source) {
  return { mqtt: "MQTT", client: "Client", udp: "UDP" }[source] || "LoRa";
}

function relayId(value) {
  const node = Number(value ?? 0);
  if (!node) return null;
  return `0x${(node & 0xff).toString(16).padStart(2, "0")}`;
}

/**
 * Fetch JSON with a hard timeout. `signal` (optional) cancels the request from
 * outside; a cancelled request rejects with an AbortError.
 */
/** url -> { etag, data } of the latest JSON response. */
const jsonCache = new Map();
const JSON_CACHE_ENTRIES = 40;

async function getJson(url, signal) {
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, FETCH_TIMEOUT_MS);
  const onAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) controller.abort();
    else signal.addEventListener("abort", onAbort, { once: true });
  }
  try {
    // The server tags API responses; an unchanged one is answered with 304
    // and the parsed object from last time is returned as is.
    const cached = jsonCache.get(url);
    const headers = cached ? { "If-None-Match": cached.etag } : {};
    const response = await fetch(url, { cache: "no-store", headers, signal: controller.signal });
    if (response.status === 304 && cached) {
      jsonCache.delete(url);
      cached.fetchedAt = Date.now();
      jsonCache.set(url, cached);
      return cached.data;
    }
    if (!response.ok) throw new Error(`${response.status} ${response.statusText}`);
    const data = await response.json();
    const etag = response.headers.get("ETag");
    jsonCache.delete(url);
    if (etag) {
      jsonCache.set(url, { etag, data, fetchedAt: Date.now() });
      // Oldest first: keep the cache to the most recent URLs.
      while (jsonCache.size > JSON_CACHE_ENTRIES) jsonCache.delete(jsonCache.keys().next().value);
    }
    return data;
  } catch (error) {
    if (timedOut) throw new Error(`request timed out after ${FETCH_TIMEOUT_MS / 1000}s`);
    throw error;
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener("abort", onAbort);
  }
}

/**
 * getJson for one refresh run: rejects if the run was superseded while the
 * request was in flight, so a stale response can never be rendered.
 */
async function fetchJson(run, url) {
  const data = await getJson(url, run ? run.signal : undefined);
  if (run && run.signal.aborted) throw new DOMException("superseded", "AbortError");
  return data;
}

/** fetchJson, but a response fetched within `maxAgeMs` is reused without asking. */
async function fetchJsonMaxAge(run, url, maxAgeMs) {
  const cached = jsonCache.get(url);
  if (cached && Date.now() - cached.fetchedAt < maxAgeMs) return cached.data;
  return fetchJson(run, url);
}

/**
 * A last row under a long list: how many rows are drawn, and buttons for the
 * next page and for everything. `onMore`/`onAll` redraw the list.
 */
function listMoreRow(shown, total, colSpan, unit, onMore, onAll) {
  const row = element("tr", "list-more");
  const cell = element("td", "");
  cell.colSpan = colSpan;
  cell.appendChild(element("span", "muted", `Showing ${fmtNum(shown)} of ${fmtNum(total)} ${unit}. `));
  const more = element("button", "button", `Show ${fmtNum(Math.min(LIST_PAGE, total - shown))} more`);
  more.type = "button";
  more.addEventListener("click", onMore);
  cell.appendChild(more);
  const all = element("button", "button", `Show all ${fmtNum(total)}`);
  all.type = "button";
  all.title = "Draws every row: can take a second or more with thousands";
  all.addEventListener("click", onAll);
  cell.appendChild(all);
  row.appendChild(cell);
  return row;
}

function empty(text) {
  return element("div", "empty", text);
}

function decryptedTag() {
  return element("span", "decrypted", "decrypted");
}

function contrastText(hex) {
  if (!/^#[0-9a-f]{6}$/i.test(hex || "")) return "#fff";
  const red = parseInt(hex.slice(1, 3), 16);
  const green = parseInt(hex.slice(3, 5), 16);
  const blue = parseInt(hex.slice(5, 7), 16);
  return 0.299 * red + 0.587 * green + 0.114 * blue > 150 ? "#000" : "#fff";
}

function renderNodeStrips(nodes) {
  const container = $("node-strips");
  container.innerHTML = "";
  if (!nodes || !nodes.length) return;

  for (const status of nodes) {
    const node = status.node;
    const strip = element("section", "node-strip");
    strip.setAttribute("role", "listitem");
    const badge = element("div", "node-badge");
    badge.textContent = node?.short_name || "??";
    badge.style.background = node?.color || "#45475a";
    badge.style.color = contrastText(node?.color);

    const details = element("div", "node-details");
    const title = element("div", "node-title");
    const nodeName = node?.long_name || status.name || "Node";
    title.title = nodeName;
    title.appendChild(element("strong", "", nodeName));
    const stateLabel = !status.connected
      ? "offline"
      : node
        ? "connected"
        : "waiting for node info";
    const stateClass = !status.connected ? "off" : node ? "ok" : "warn";
    strip.title = `${nodeName} · ${stateLabel}`;
    // Connected is the normal case: a green dot. Anything else is spelled out.
    if (stateClass === "ok") {
      const dot = element("span", "node-dot");
      dot.setAttribute("aria-label", stateLabel);
      details.appendChild(dot);
    }
    details.appendChild(title);
    if (stateClass !== "ok") {
      strip.classList.add(stateClass);
      details.appendChild(element("span", `node-state ${stateClass}`, stateLabel));
    }

    strip.appendChild(badge);
    strip.appendChild(details);
    container.appendChild(strip);
  }
}

function renderStatus(status) {
  const strips = status.nodes || [];
  renderIfChanged("node-strips", strips, "", () => renderNodeStrips(strips));
  $("version").textContent = `v${status.version} · up ${status.uptime_secs}s`;
  const pills = $("status-pills");
  pills.innerHTML = "";
  const pill = (text, className) => {
    const node = element("span", `pill ${className || ""}`, text);
    pills.appendChild(node);
  };
  pill(status.physical_connected ? "node online" : "node offline", status.physical_connected ? "ok" : "off");
  if (status.mqtt_enabled) {
    pill(status.mqtt_connected ? "mqtt online" : "mqtt reconnecting", status.mqtt_connected ? "ok" : "warn");
  } else {
    pill("mqtt off", "off");
  }
  pill(`${status.active_clients} clients`);
  $("db-note").textContent = status.database ? `database: ${status.database}` : "";
}

/* ---------- Mesh Stats time charts ---------- */

/** Time ranges offered for the Mesh Stats charts: [seconds, button label]. */
const RANGE_PRESETS = [
  [3600, "1h"],
  [6 * 3600, "6h"],
  [86400, "24h"],
  [3 * 86400, "3d"],
  [7 * 86400, "7d"],
  [30 * 86400, "30d"],
];
/** Same limits as the server (BREAKDOWN_RANGE_SECS). */
const RANGE_MIN_SECS = 300;
const RANGE_MAX_SECS = 90 * 86400;
/** Most buckets per chart on the page; the large view asks for more. */
const PANEL_BUCKETS = 60;
const VIEW_BUCKETS_MIN = 60;
const VIEW_BUCKETS_MAX = 300;
const PANEL_HEIGHT = 150;
const RANGE_STORAGE_KEY = "muxtastic.statsRange";
const TOTAL_COLOR = "var(--blue)";
const CHART_PAD = { left: 46, right: 10, top: 10, bottom: 22 };
/** Spacing between x-axis labels, smallest first; one is picked per width. */
const LABEL_INTERVALS = [60, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800];
const SVG_NS = "http://www.w3.org/2000/svg";

/** True while a drag-to-zoom is in progress: polls must not redraw under it. */
let chartDragging = false;
/** Where the pointer last was over a chart, to keep its tooltip across redraws. */
let chartPointer = null;

function nowSecs() {
  return Math.floor(Date.now() / 1000);
}

function storedStatsRange() {
  try {
    const value = Number(localStorage.getItem(RANGE_STORAGE_KEY));
    if (RANGE_PRESETS.some(([secs]) => secs === value)) return value;
  } catch {
    // Storage blocked: the default range it is.
  }
  return 86400;
}

/** "30 min", "1 hour", "3 h", "1 day", "2 days". */
function fmtStep(secs) {
  if (secs % 86400 === 0) return secs === 86400 ? "1 day" : `${secs / 86400} days`;
  if (secs % 3600 === 0) return secs === 3600 ? "1 hour" : `${secs / 3600} h`;
  return `${Math.round(secs / 60)} min`;
}

/** "24 hours", "7 days", "1 hour", "45 min". */
function fmtSpan(secs) {
  if (secs >= 2 * 86400 && secs % 86400 === 0) return `${secs / 86400} days`;
  if (secs >= 3600 && secs % 3600 === 0) return secs === 3600 ? "1 hour" : `${secs / 3600} hours`;
  if (secs >= 3600) return `${(secs / 3600).toFixed(1)} hours`;
  return `${Math.round(secs / 60)} min`;
}

function fmtWhen(secs) {
  return new Date(secs * 1000).toLocaleString([], { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

/** One bucket for a tooltip: "Thu 3 Dec, 10:00 – 10:30" or "Thu 3 Dec". */
function fmtBucket(start, step) {
  const day = (secs) => new Date(secs * 1000).toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" });
  const time = (secs) => new Date(secs * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  if (step === 86400) return day(start);
  if (step > 86400) return `${day(start)} – ${day(start + step - 1)}`;
  return `${day(start)}, ${time(start)} – ${time(start + step)}`;
}

/** Axis numbers: 950, 1.2k, 34k, 1.5M. */
function fmtCompact(value) {
  if (value >= 1e6) return `${+(value / 1e6).toFixed(1)}M`;
  if (value >= 1e3) return `${+(value / 1e3).toFixed(value >= 1e4 ? 0 : 1)}k`;
  return String(value);
}

/** 0, then whole round steps up to at least `max`. */
function niceTicks(max) {
  if (!(max > 0)) return [0, 1];
  const raw = max / 4;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = Math.max(1, [1, 2, 2.5, 5, 10].map((m) => m * power).find((candidate) => candidate >= raw));
  const ticks = [];
  for (let value = 0; value < max + step; value += step) {
    ticks.push(value);
    if (value >= max) break;
  }
  return ticks;
}

function svgEl(tag, attributes = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  return node;
}

function breakdownKind(family) {
  // ADS-B is 4: kind 3 is the Meshtastic raw feed elsewhere in the API.
  return { mt: 0, mc: 1, rnode: 2, adsb: 4 }[family] ?? 0;
}

function breakdownUrl(family, buckets) {
  const { range, end } = state.statsRange;
  const params = new URLSearchParams({
    kind: String(breakdownKind(family)),
    range: String(range),
    buckets: String(buckets),
    tz: String(-new Date().getTimezoneOffset()),
  });
  if (end != null) params.set("end", String(end));
  return `/api/hourly-breakdown?${params}`;
}

function rangeKey() {
  return `${state.statsRange.range}|${state.statsRange.end ?? "now"}`;
}

function rangeTitle() {
  return state.statsRange.end == null ? `last ${fmtSpan(state.statsRange.range)}` : "selected window";
}

/**
 * Move the Mesh Stats charts to another window. `end` null follows the
 * present; a window reaching into the future does too.
 */
function setStatsRange(next) {
  const range = Math.min(RANGE_MAX_SECS, Math.max(RANGE_MIN_SECS, Math.round(next.range)));
  let end = next.end == null ? null : Math.round(next.end);
  if (end != null && end >= nowSecs() - 1) end = null;
  state.statsRange = { range, end };
  if (end == null && RANGE_PRESETS.some(([secs]) => secs === range)) {
    try {
      localStorage.setItem(RANGE_STORAGE_KEY, String(range));
    } catch {
      // Not remembered; nothing else depends on it.
    }
  }
  updateRangeBars();
  refreshActive(true);
}

/** The window currently shown ends here. */
function rangeEnd() {
  return state.statsRange.end ?? nowSecs();
}

function shiftRange(direction) {
  const { range } = state.statsRange;
  setStatsRange({ range, end: rangeEnd() + (direction * range) / 2 });
}

function zoomOutRange() {
  const { range } = state.statsRange;
  setStatsRange({ range: range * 2, end: rangeEnd() + range / 2 });
}

/** Preset buttons, earlier/later/zoom-out and the window label, in `container`. */
function buildRangeBar(container) {
  container.replaceChildren();
  container.classList.add("range-bar");
  const presets = element("div", "seg range-presets");
  for (const [secs, label] of RANGE_PRESETS) {
    const button = element("button", "", label);
    button.type = "button";
    button.dataset.range = String(secs);
    button.title = `Last ${fmtSpan(secs)}`;
    button.addEventListener("click", () => setStatsRange({ range: secs, end: null }));
    presets.appendChild(button);
  }
  container.appendChild(presets);
  const nav = element("div", "seg range-nav");
  const navButton = (text, className, title, onClick) => {
    const button = element("button", className, text);
    button.type = "button";
    button.title = title;
    button.setAttribute("aria-label", title);
    button.addEventListener("click", onClick);
    nav.appendChild(button);
  };
  navButton("◀", "range-earlier", "Earlier (half a window back)", () => shiftRange(-1));
  navButton("▶", "range-later", "Later (half a window forward)", () => shiftRange(1));
  navButton("−", "range-out", "Zoom out (twice the window)", zoomOutRange);
  navButton("now", "range-now", "Back to the present", () => setStatsRange({ range: state.statsRange.range, end: null }));
  container.appendChild(nav);
  container.appendChild(element("span", "range-label muted"));
}

function updateRangeBars() {
  const { range, end } = state.statsRange;
  for (const bar of document.querySelectorAll(".range-bar")) {
    for (const button of bar.querySelectorAll("[data-range]")) {
      const active = end == null && Number(button.dataset.range) === range;
      button.classList.toggle("active", active);
      button.setAttribute("aria-pressed", active ? "true" : "false");
    }
    bar.querySelector(".range-later").disabled = end == null;
    bar.querySelector(".range-now").hidden = end == null;
    bar.querySelector(".range-out").disabled = range >= RANGE_MAX_SECS;
    const view = state.chartView;
    const data = bar.id === "chart-dialog-range" && view
      ? view.data || state.breakdowns[view.family]
      : bar.id === "telemetry-range" ? state.telemetrySeries
      : bar.id === "nexus-range" ? state.nexusSeries : state.breakdowns[state.statsFamily];
    // The last bucket of a live window ends in the future: say "now".
    const span = data ? `${fmtWhen(data.start)} – ${data.end > nowSecs() ? "now" : fmtWhen(data.end)}` : "";
    const label = end == null ? `last ${fmtSpan(range)}${span ? ` · ${span}` : ""}` : span || "selected window";
    bar.querySelector(".range-label").textContent = data ? `${label} · ${fmtStep(data.step)} buckets` : label;
  }
}

function seriesMuted(label, other) {
  return other || /\((no key|unknown)\)$|^unknown$|^encrypted$/.test(label);
}

/**
 * The charts of one breakdown: every packet or frame first, then one per
 * property. Colours follow the legend order, the folded rest is grey.
 */
function breakdownPanels(data) {
  const unit = data.unit;
  const Unit = unit === "frames" ? "Frames" : "Packets";
  const totals = data.totals || [];
  const sum = totals.reduce((total, count) => total + count, 0);
  const panels = [
    {
      key: "total",
      title: `${Unit}, ${rangeTitle()}`,
      note: unit === "frames" ? "every copy" : "",
      total: sum,
      series: [{ label: `all ${unit}`, counts: totals, total: sum, color: TOTAL_COLOR, other: false, muted: false }],
    },
  ];
  for (const chart of data.charts || []) {
    let named = 0;
    panels.push({
      key: chart.key,
      title: `${Unit} ${chart.title.toLowerCase()}`,
      note: chart.note,
      total: chart.total,
      series: chart.series.map((item) => ({
        label: item.label,
        counts: item.counts,
        total: item.total,
        other: item.other,
        muted: seriesMuted(item.label, item.other),
        color: item.other ? PIE_REMAINDER_COLOR : PIE_COLORS[named++ % PIE_COLORS.length],
      })),
    });
  }
  return panels;
}

function hiddenSeries(id) {
  return state.chartHidden.get(id) || new Set();
}

/**
 * Legend click, as in Grafana: a plain click shows only that series (again
 * shows all), Ctrl/⌘/Shift-click adds or removes just that one.
 */
function toggleSeries(id, labels, label, additive) {
  const hidden = new Set(hiddenSeries(id));
  if (additive) {
    if (hidden.has(label)) hidden.delete(label);
    else hidden.add(label);
  } else {
    const isolated = labels.every((other) => (other === label ? !hidden.has(other) : hidden.has(other)));
    hidden.clear();
    if (!isolated) for (const other of labels) if (other !== label) hidden.add(other);
  }
  state.chartHidden.set(id, hidden);
  const family = id.split(":")[0];
  if (state.breakdowns[family]) renderBreakdown(family, state.breakdowns[family]);
  if (state.chartView) renderChartView();
}

function chartMode(id) {
  return state.chartModes.get(id) || "bars";
}

/** Stop watching the size of charts about to be removed. */
function clearCharts(container) {
  for (const wrap of container.querySelectorAll(".tchart")) wrap._chart?.observer.disconnect();
}

/**
 * A time chart: stacked bars (or one line per series) over the buckets of
 * `data`, with a y axis, a crosshair tooltip and drag-to-zoom. It draws at
 * the width it is given and redraws when that changes.
 */
function timeChart({ uid, id, data, series, height, title }) {
  const wrap = element("div", "tchart");
  wrap.style.height = `${height}px`;
  const tip = element("div", "tchart-tip");
  tip.hidden = true;
  wrap.appendChild(tip);
  const ctx = { uid, id, data, series, height, title, wrap, tip, width: 0, layout: null, drag: null };
  ctx.observer = new ResizeObserver(() => {
    if (wrap.clientWidth && wrap.clientWidth !== ctx.width) drawTimeChart(ctx);
  });
  ctx.observer.observe(wrap);
  wrap._chart = ctx;
  bindChartPointer(ctx);
  return wrap;
}

function drawTimeChart(ctx) {
  const { data, wrap, height } = ctx;
  const width = wrap.clientWidth;
  if (!width) return;
  ctx.width = width;
  const slots = data.slots || [];
  const count = slots.length;
  const hidden = hiddenSeries(ctx.id);
  const visible = ctx.series.filter((item) => !hidden.has(item.label));
  const lines = chartMode(ctx.id) === "lines";
  const sums = slots.map((_, slot) => visible.reduce((total, item) => total + (item.counts[slot] || 0), 0));
  const peak = lines ? Math.max(0, ...visible.flatMap((item) => item.counts)) : Math.max(0, ...sums);
  const ticks = niceTicks(peak);
  const top = ticks[ticks.length - 1] || 1;
  const left = CHART_PAD.left;
  const right = width - CHART_PAD.right;
  const plotTop = CHART_PAD.top;
  const bottom = height - CHART_PAD.bottom;
  const slotWidth = (right - left) / Math.max(1, count);
  const y = (value) => bottom - (value / top) * (bottom - plotTop);
  const total = visible.reduce((sum, item) => sum + item.total, 0);

  const svg = svgEl("svg", { width, height, role: "img", "aria-label": `${ctx.title}: ${fmtNum(total)} ${data.unit}, ${fmtStep(data.step)} buckets` });
  for (const tick of ticks) {
    svg.appendChild(svgEl("line", { class: "grid", x1: left, x2: right, y1: y(tick), y2: y(tick) }));
    const label = svgEl("text", { x: left - 6, y: y(tick) + 3, "text-anchor": "end" });
    label.textContent = fmtCompact(tick);
    svg.appendChild(label);
  }

  // X labels on round local times, as far apart as the width needs.
  const offset = -new Date().getTimezoneOffset() * 60;
  const interval = LABEL_INTERVALS.find((secs) => secs >= data.step && secs % data.step === 0 && (secs / data.step) * slotWidth >= 64) || LABEL_INTERVALS[LABEL_INTERVALS.length - 1];
  const multiDay = data.end - data.start > 86400;
  slots.forEach((start, slot) => {
    if ((start + offset) % interval !== 0) return;
    const x = left + slot * slotWidth;
    svg.appendChild(svgEl("line", { class: "axis", x1: x, x2: x, y1: bottom, y2: bottom + 4 }));
    const date = new Date(start * 1000);
    const midnight = (start + offset) % 86400 === 0;
    const label = svgEl("text", { x, y: height - 6, "text-anchor": slot === 0 ? "start" : "middle" });
    label.textContent = data.step >= 86400 || (multiDay && midnight)
      ? date.toLocaleDateString([], { day: "numeric", month: "short" })
      : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    if (multiDay && midnight) label.setAttribute("class", "day");
    svg.appendChild(label);
  });

  const band = svgEl("rect", { class: "band", x: 0, y: plotTop, width: slotWidth, height: bottom - plotTop, visibility: "hidden" });
  svg.appendChild(band);
  if (lines) {
    for (const item of visible) {
      const points = item.counts.map((value, slot) => `${(left + (slot + 0.5) * slotWidth).toFixed(1)},${y(value || 0).toFixed(1)}`);
      svg.appendChild(svgEl("polyline", { points: points.join(" "), fill: "none", stroke: item.color, "stroke-width": 1.6, "stroke-linejoin": "round" }));
    }
  } else {
    const gap = slotWidth > 5 ? Math.min(2, slotWidth * 0.2) : 0;
    slots.forEach((_, slot) => {
      let below = 0;
      for (const item of visible) {
        const value = item.counts[slot] || 0;
        if (!value) continue;
        svg.appendChild(svgEl("rect", {
          x: (left + slot * slotWidth + gap / 2).toFixed(1),
          y: y(below + value).toFixed(1),
          width: Math.max(0.5, slotWidth - gap).toFixed(1),
          height: Math.max(0.5, y(below) - y(below + value)).toFixed(1),
          fill: item.color,
        }));
        below += value;
      }
    });
  }
  svg.appendChild(svgEl("line", { class: "axis", x1: left, x2: right, y1: bottom, y2: bottom }));
  if (!(peak > 0)) {
    const note = svgEl("text", { class: "empty-note", x: (left + right) / 2, y: (plotTop + bottom) / 2, "text-anchor": "middle" });
    note.textContent = ctx.series.length && !visible.length ? "Every series is hidden: click one in the legend" : `No ${data.unit} in this window`;
    svg.appendChild(note);
  }
  const cross = svgEl("line", { class: "cross", y1: plotTop, y2: bottom, visibility: "hidden" });
  const selection = svgEl("rect", { class: "sel", y: plotTop, height: bottom - plotTop, visibility: "hidden" });
  svg.appendChild(cross);
  svg.appendChild(selection);

  ctx.svg?.remove();
  wrap.insertBefore(svg, ctx.tip);
  ctx.svg = svg;
  ctx.layout = { left, right, slotWidth, count, band, cross, selection, visible, lines, sums };
  if (chartPointer && chartPointer.uid === ctx.uid) showChartHover(ctx, chartPointer.clientX);
}

function chartSlotAt(ctx, clientX) {
  const { left, right, slotWidth, count } = ctx.layout;
  const x = clientX - ctx.svg.getBoundingClientRect().left;
  return {
    x,
    slot: Math.max(0, Math.min(count - 1, Math.floor((x - left) / slotWidth))),
    inside: x >= left && x <= right,
  };
}

function showChartHover(ctx, clientX) {
  const layout = ctx.layout;
  if (!layout || !layout.count) return;
  const { slot, x } = chartSlotAt(ctx, clientX);
  const { left, slotWidth, band, cross } = layout;
  band.setAttribute("x", left + slot * slotWidth);
  band.setAttribute("width", slotWidth);
  band.setAttribute("visibility", "visible");
  cross.setAttribute("x1", left + (slot + 0.5) * slotWidth);
  cross.setAttribute("x2", left + (slot + 0.5) * slotWidth);
  cross.setAttribute("visibility", "visible");

  const { data, tip } = ctx;
  tip.replaceChildren(element("div", "tip-title", fmtBucket(data.slots[slot], data.step)));
  const rows = layout.visible
    .map((item) => ({ item, value: item.counts[slot] || 0 }))
    .filter((row) => row.value > 0)
    .sort((a, b) => b.value - a.value);
  for (const { item, value } of rows) {
    const row = element("div", "tip-row");
    const swatch = element("span", "swatch");
    swatch.style.background = item.color;
    row.appendChild(swatch);
    row.appendChild(element("span", item.muted ? "muted" : "", item.label));
    row.appendChild(element("b", "", fmtNum(value)));
    tip.appendChild(row);
  }
  if (!rows.length) tip.appendChild(element("div", "muted", `no ${data.unit}`));
  if (layout.visible.length > 1) {
    const sum = element("div", "tip-row tip-total");
    sum.appendChild(element("span", "", "Total"));
    sum.appendChild(element("b", "", `${fmtNum(layout.sums[slot])} ${data.unit}`));
    tip.appendChild(sum);
  }
  if (data.end > nowSecs() && slot === layout.count - 1) tip.appendChild(element("div", "muted tip-note", "still filling"));
  tip.hidden = false;
  const room = ctx.wrap.clientWidth;
  const wide = tip.offsetWidth;
  const place = x + 14 + wide <= room ? x + 14 : Math.max(0, x - 14 - wide);
  tip.style.left = `${place}px`;
}

function hideChartHover(ctx) {
  ctx.tip.hidden = true;
  if (!ctx.layout) return;
  ctx.layout.band.setAttribute("visibility", "hidden");
  ctx.layout.cross.setAttribute("visibility", "hidden");
}

function drawChartSelection(ctx) {
  const { selection, left, slotWidth } = ctx.layout;
  if (!ctx.drag) {
    selection.setAttribute("visibility", "hidden");
    return;
  }
  const from = Math.min(ctx.drag.from, ctx.drag.to);
  const to = Math.max(ctx.drag.from, ctx.drag.to);
  selection.setAttribute("x", left + from * slotWidth);
  selection.setAttribute("width", (to - from + 1) * slotWidth);
  selection.setAttribute("visibility", "visible");
}

function bindChartPointer(ctx) {
  const { wrap } = ctx;
  wrap.addEventListener("pointermove", (event) => {
    if (!ctx.layout) return;
    chartPointer = { uid: ctx.uid, clientX: event.clientX };
    if (ctx.drag) {
      ctx.drag.to = chartSlotAt(ctx, event.clientX).slot;
      drawChartSelection(ctx);
    }
    showChartHover(ctx, event.clientX);
  });
  wrap.addEventListener("pointerleave", () => {
    if (ctx.drag) return;
    chartPointer = null;
    hideChartHover(ctx);
  });
  wrap.addEventListener("pointerdown", (event) => {
    if (event.button !== 0 || !ctx.layout || !ctx.layout.count) return;
    const at = chartSlotAt(ctx, event.clientX);
    if (!at.inside) return;
    ctx.drag = { from: at.slot, to: at.slot, startX: event.clientX };
    chartDragging = true;
    wrap.setPointerCapture(event.pointerId);
    event.preventDefault();
  });
  const finish = (event, cancelled) => {
    const drag = ctx.drag;
    if (!drag) return;
    ctx.drag = null;
    chartDragging = false;
    if (ctx.layout) drawChartSelection(ctx);
    // A click (no real drag) only shows the tooltip.
    if (cancelled || Math.abs(event.clientX - drag.startX) < 6) return;
    const { slots, step } = ctx.data;
    const start = slots[Math.min(drag.from, drag.to)];
    const stop = slots[Math.max(drag.from, drag.to)] + step;
    setStatsRange({ range: stop - start, end: stop - 1 });
  };
  wrap.addEventListener("pointerup", (event) => finish(event, false));
  wrap.addEventListener("pointercancel", (event) => finish(event, true));
}

/** Clickable legend under a page chart. */
function compactLegend(id, panel, unit) {
  const legend = element("div", "breakdown-legend");
  if (!panel.series.length) legend.appendChild(empty(`No ${unit} in this window.`));
  const hidden = hiddenSeries(id);
  const labels = panel.series.map((item) => item.label);
  for (const item of panel.series) {
    const entry = element("div", `entry${hidden.has(item.label) ? " off" : ""}`);
    entry.tabIndex = 0;
    entry.setAttribute("role", "button");
    entry.setAttribute("aria-pressed", hidden.has(item.label) ? "false" : "true");
    entry.title = "Click: show only this · Ctrl/⌘/Shift-click: show or hide it";
    const swatch = element("span", "swatch");
    swatch.style.background = item.color;
    entry.appendChild(swatch);
    entry.appendChild(element("span", item.muted ? "muted" : "", item.label));
    entry.appendChild(element("b", "", fmtNum(item.total)));
    entry.appendChild(element("span", "muted", fmtPercent(panel.total ? (item.total / panel.total) * 100 : 0)));
    const toggle = (event) => toggleSeries(id, labels, item.label, event.ctrlKey || event.metaKey || event.shiftKey);
    entry.addEventListener("click", toggle);
    entry.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      toggle(event);
    });
    legend.appendChild(entry);
  }
  return legend;
}

/** Title, counts, the open-large button and the chart of one page panel. */
function fillPanel(block, family, data, panel, withLegend, height = PANEL_HEIGHT) {
  clearCharts(block);
  const id = `${family}:${panel.key}`;
  const head = element("div", "block-head");
  head.appendChild(element("h2", "", panel.title));
  const tools = element("div", "panel-tools");
  tools.appendChild(element("span", "muted", `${fmtNum(panel.total)} · per ${fmtStep(data.step)}`));
  const expand = element("button", "panel-expand", "⤢");
  expand.type = "button";
  expand.title = "Open large: zoom, hover, per-series totals";
  expand.setAttribute("aria-label", `Open ${panel.title} large`);
  expand.addEventListener("click", () => openChartView(family, panel.key));
  tools.appendChild(expand);
  head.appendChild(tools);
  block.replaceChildren(head);
  if (panel.note) block.appendChild(element("div", "muted panel-note", panel.note));
  block.appendChild(timeChart({ uid: id, id, data, series: panel.series, height, title: panel.title }));
  if (withLegend) block.appendChild(compactLegend(id, panel, data.unit));
}

/** Every Mesh Stats chart of one family, from `/api/hourly-breakdown`. */
function renderBreakdown(family, data) {
  const panels = breakdownPanels(data);
  // The Meshtastic total sits beside the channel pie: tall enough to match it.
  fillPanel($(family === "mt" ? "mt-total-block" : "jraw-total-block"), family, data, panels[0], false, family === "mt" ? 330 : 200);
  const container = $(family === "mt" ? "mt-breakdown" : "jraw-breakdown");
  clearCharts(container);
  container.replaceChildren();
  for (const panel of panels.slice(1)) {
    const block = element("section", "block");
    fillPanel(block, family, data, panel, true);
    container.appendChild(block);
  }
  updateRangeBars();
}

async function loadBreakdown(run, family) {
  const data = await fetchJson(run, breakdownUrl(family, PANEL_BUCKETS));
  state.breakdowns[family] = data;
  // Redrawing would drop a selection being dragged; the next poll catches up.
  if (!chartDragging) {
    const target = family === "mt" ? "mt-breakdown" : "jraw-breakdown";
    renderIfChanged(target, data, `${family}|${rangeKey()}`, () => renderBreakdown(family, data));
  }
  if (state.chartView && state.chartView.family === family) await loadChartView(run);
}

/* ---------- Telemetry ---------- */

/** How far back the node list looks. */
const TELEMETRY_LIST_AGE = 7 * 86400;
/** A source silent for this long is flagged (it reports the queue every minute). */
const TELEMETRY_STALE_SECS = 300;
/** Buckets per telemetry chart. */
const TELEMETRY_BUCKETS = 120;
/** Points closer than this are joined; a longer silence is drawn as a gap. */
const TELEMETRY_JOIN_SECS = 1800;
const TELEMETRY_COLORS = ["var(--blue)", "var(--peach)", "var(--green)", "var(--red)", "var(--mauve)", "var(--yellow)", "var(--teal)", "var(--maroon)"];

const fmtPercentValue = (value) => `${Number(value).toFixed(1)}%`;
const fmtDbm = (value) => `${Math.round(Number(value))} dBm`;
const fmtBattery = (value) => (Number(value) === 101 ? "🔌 powered" : `${Math.round(Number(value))}%`);
const fmtVolts = (value) => `${Number(value).toFixed(2)} V`;
const INA_BATTERY_NOTE = "The battery pin reads 101 % (external power, or nothing on it), so the battery shown is INA channel 1: nodes that run their battery through an INA sensor report it there.";
const fmtDecimal = (value) => (Math.abs(Number(value)) >= 100 ? fmtNum(Math.round(Number(value))) : String(Number(Number(value).toFixed(2))));

/**
 * Charts of one node, in order. Each line is `kind.field` from the series
 * (`increases` for counters, which show growth per bucket). Fields no chart
 * names get one chart per kind at the end, so nothing a node sends is hidden.
 */
const TELEMETRY_CHARTS = [
  { title: "Channel utilisation and airtime TX", format: fmtPercentValue, lines: [
    ["device.channel_utilization", "ch util"], ["device.air_util_tx", "airtime TX"],
    ["local.channel_utilization", "ch util (LocalStats)"], ["local.air_util_tx", "airtime TX (LocalStats)"],
  ] },
  { title: "Noise floor", format: fmtDbm, lines: [["local.noise_floor", "noise floor"]] },
  { title: "Heap", format: fmtBytes, lines: [["local.heap_free_bytes", "free"], ["local.heap_total_bytes", "total"]] },
  { title: "Packets per bucket", format: fmtNum, increases: true, lines: [
    ["local.num_packets_rx", "RX"], ["local.num_packets_rx_bad", "RX bad"], ["local.num_rx_dupe", "RX dupes"],
    ["local.num_packets_tx", "TX"], ["local.num_tx_relay", "relayed"], ["local.num_tx_relay_canceled", "relay cancelled"],
    ["local.num_tx_dropped", "TX dropped"],
  ] },
  { title: "Nodes", format: fmtNum, lines: [["local.num_online_nodes", "online"], ["local.num_total_nodes", "in node DB"]] },
  { title: "Battery", format: fmtBattery, lines: [["device.battery_level", "battery"]] },
  { title: "Voltage", format: fmtVolts, lines: [["device.voltage", "battery pin"], ["power.ch1_voltage", "INA 1"], ["environment.voltage", "sensor"]] },
  { title: "Uptime", format: fmtDuration, lines: [["device.uptime_seconds", "device metrics"], ["local.uptime_seconds", "LocalStats"], ["host.uptime_seconds", "host"]] },
  { title: "TX queue", format: fmtNum, lines: [["queue.free", "free"], ["queue.maxlen", "size"]] },
  { title: "Temperature", format: (value) => `${Number(value).toFixed(1)} °C`, lines: [
    ["environment.temperature", "air"], ["environment.soil_temperature", "soil"], ["health.temperature", "body"],
  ] },
  { title: "Humidity", format: fmtPercentValue, lines: [["environment.relative_humidity", "relative humidity"]] },
  { title: "Pressure", format: (value) => `${Number(value).toFixed(1)} hPa`, lines: [["environment.barometric_pressure", "barometric"]] },
];

/**
 * Not charted: identity and firmware facts (they arrive once per connect
 * and are listed in the table and on the Sources cards), and the queue's
 * result code.
 */
const TELEMETRY_UNCHARTED = /^(metadata|myinfo)\.|^queue\.res$/;

const TELEMETRY_KIND_NAMES = {
  device: "device metrics", local: "LocalStats", environment: "environment", power: "power",
  air_quality: "air quality", health: "health", host: "host", traffic: "traffic management",
  queue: "TX queue", myinfo: "node info", metadata: "firmware", invalid: "undecodable", empty: "empty",
};

/** The newest value of `field` among the samples of `kinds`. */
function telemetryNewest(node, kinds, field) {
  let best = null;
  for (const kind of kinds) {
    const sample = node.kinds[kind];
    const value = sample?.metrics?.[field];
    if (value == null) continue;
    if (!best || sample.at > best.at) best = { value, at: sample.at, kind };
  }
  return best;
}

function telemetryFlagFor(node, kind, field) {
  return node.flags.find((flag) => flag.kind === kind && flag.field === field) || null;
}

/** A value with where it came from in its tooltip, red when it cannot be right. */
function telemetrySpan(node, found, field, text) {
  const flag = telemetryFlagFor(node, found.kind, field);
  const span = element("span", flag ? "bad-value" : "", text);
  const kindName = TELEMETRY_KIND_NAMES[found.kind] || found.kind;
  span.title = `${kindName} · ${fmtTime(found.at)}${flag ? ` · ${flag.why}` : ""}`;
  return span;
}

function telemetryCell(node, kinds, field, format) {
  const cell = element("td", "num");
  const found = telemetryNewest(node, kinds, field);
  if (!found) {
    cell.appendChild(element("span", "muted", "—"));
    return cell;
  }
  cell.appendChild(telemetrySpan(node, found, field, typeof found.value === "number" ? format(found.value) : String(found.value)));
  return cell;
}

/** Short summary of sensor telemetry: weather, power, air, host. */
function telemetrySensors(node) {
  const parts = [];
  const add = (kind, field, format) => {
    const value = node.kinds[kind]?.metrics?.[field];
    if (value == null) return;
    const found = { value, at: node.kinds[kind].at, kind };
    parts.push(telemetrySpan(node, found, field, typeof value === "number" ? format(value) : String(value)));
  };
  add("environment", "temperature", (value) => `${value.toFixed(1)} °C`);
  add("environment", "relative_humidity", (value) => `${Math.round(value)}% RH`);
  add("environment", "barometric_pressure", (value) => `${value.toFixed(0)} hPa`);
  add("environment", "lux", (value) => `${fmtDecimal(value)} lx`);
  add("environment", "wind_speed", (value) => `${fmtDecimal(value)} m/s`);
  add("power", "ch1_voltage", (value) => `ch1 ${value.toFixed(2)} V`);
  add("power", "ch1_current", (value) => `${fmtDecimal(value)} mA`);
  add("air_quality", "pm25_standard", (value) => `PM2.5 ${value}`);
  add("air_quality", "co2", (value) => `CO₂ ${value} ppm`);
  add("health", "heart_bpm", (value) => `${value} bpm`);
  add("host", "load1", (value) => `load ${(value / 100).toFixed(2)}`);
  if (node.kinds.invalid) {
    const broken = element("span", "bad-value", "undecodable telemetry");
    broken.title = `${fmtTime(node.kinds.invalid.at)} · payload ${node.kinds.invalid.metrics.payload_hex}`;
    parts.push(broken);
  }
  const cell = element("td", "telemetry-sensors");
  if (!parts.length) cell.appendChild(element("span", "muted", "—"));
  parts.forEach((part, index) => {
    if (index) cell.appendChild(textNode(" · "));
    cell.appendChild(part);
  });
  return cell;
}

/**
 * Firmware the node told the mux when it connected. Only sources do:
 * other nodes never send theirs in the clear.
 */
function telemetryFirmware(node) {
  const cell = element("td", "mono");
  const sample = node.kinds.metadata;
  const version = sample?.metrics?.firmware_version;
  if (!version) {
    const none = element("span", "muted", "—");
    // Sent by the node itself to the mux, not just heard through a source.
    const connected = Object.values(node.kinds).some((item) => item.local && item.source === "physical");
    none.title = connected
      ? "this source has not reported its firmware yet"
      : node.gateway
        ? "heard over MQTT only; MQTT does not carry the firmware version"
        : "only connected sources report their firmware; other nodes never send it in the clear";
    cell.appendChild(none);
    return cell;
  }
  const span = element("span", "", version);
  const hardware = sample.metrics.hw_model && sample.metrics.hw_model !== "UNSET" ? `${sample.metrics.hw_model} · ` : "";
  span.title = `${hardware}reported on connect · ${fmtTime(sample.at)}`;
  cell.appendChild(span);
  return cell;
}

/* ---------- Nexus ---------- */

const NEXUS_FIRMWARE_NAMES = { nexus: "Nexus 2.8", oximesh: "OxiMesh", nexus27: "Nexus 2.7" };
const NEXUS_MARKS = {
  trusted: ["🔒", "The command was signed by a key this node trusts."],
  valid: ["🟢", "The command carried a valid signature from a key this node does not know."],
  failed: ["🟠", "The command carried a signature that does not verify."],
  unsigned: ["🔴", "The command was not signed."],
};
const NEXUS_NOT_MEASURED = "Its sensor prints 0 for what it does not measure, so this is no reading.";
const fmtCelsius = (value) => `${Number(value).toFixed(1)} °C`;
const fmtHpa = (value) => `${Number(value).toFixed(1)} hPa`;

function nexusName(node) {
  return node.long_name || node.short_name || node.node_id;
}

function nexusShown(nodes) {
  const search = state.nexusSearch.trim().toLowerCase();
  return nodes.filter((node) => {
    if (state.nexusFirmware === "pong" ? !node.pong_title : state.nexusFirmware && node.firmware !== state.nexusFirmware) return false;
    if (!search) return true;
    return [node.long_name, node.short_name, node.node_id, node.pong_title].some((text) => text && text.toLowerCase().includes(search));
  });
}

async function loadNexus(run) {
  const data = await fetchJson(run, "/api/nexus/overview");
  state.nexusOverview = data;
  const shown = nexusShown(data.nodes);
  if (!shown.some((node) => node.node_num === state.nexusNode)) state.nexusNode = shown[0]?.node_num ?? null;
  const key = `${state.nexusSearch}|${state.nexusFirmware}|${state.nexusNode}|${state.nexusExScope}|${state.nexusExKind}|${state.nexusExShow}`;
  renderIfChanged("nexus", data, key, () => renderNexus(data));
  if (state.nexusNode == null) {
    state.nexusSeries = null;
    renderIfChanged("nexus-series", null, "", () => renderNexusSeries(null));
    return;
  }
  const { range, end } = state.statsRange;
  const params = new URLSearchParams({
    node: shortId(state.nexusNode),
    range: String(range),
    buckets: String(TELEMETRY_BUCKETS),
    tz: String(-new Date().getTimezoneOffset()),
  });
  if (end != null) params.set("end", String(end));
  const series = await fetchJson(run, `/api/nexus/series?${params}`);
  state.nexusSeries = series;
  updateRangeBars();
  renderIfChanged("nexus-series", series, `${state.nexusNode}|${rangeKey()}`, () => renderNexusSeries(series));
}

/** A value from a node's newest replies, red when it cannot be right. */
function nexusValue(node, group, name, format) {
  const stamped = node[group]?.[name];
  if (!stamped) {
    if (node.not_measured?.includes(name)) {
      const none = element("span", "muted", "not measured");
      none.title = NEXUS_NOT_MEASURED;
      return none;
    }
    return null;
  }
  const flag = node.flags?.find((item) => item.field === name && item.at === stamped.at);
  const span = element("span", flag ? "bad-value" : "", format(stamped.value));
  span.title = `${flag ? `${flag.why} · ` : ""}from ${stamped.kind || "a reply"} · ${fmtTime(stamped.at)}`;
  return span;
}

function nexusCell(node, group, name, format) {
  const cell = element("td", "num");
  cell.appendChild(nexusValue(node, group, name, format) || element("span", "muted", "—"));
  return cell;
}

function nexusFirmwareCell(node) {
  const cell = element("td");
  if (node.firmware) {
    const tag = element("span", "fw-tag", NEXUS_FIRMWARE_NAMES[node.firmware] || node.firmware);
    tag.title = node.firmware === "nexus27" ? "Writes \"Nexus\" before its replies and no signature mark: Nexus 2.7" : `Writes ${node.firmware === "oximesh" ? "OM" : "JT"} before its replies`;
    cell.appendChild(tag);
  }
  if (node.pong_title) {
    const bot = element("span", "pill", `ping bot · ${node.pong_title}`);
    bot.title = "Answers pings with this title and how it heard them";
    cell.appendChild(bot);
  }
  const version = node.text?.version;
  if (version) {
    const span = element("div", "mono muted", version.value);
    span.title = `from ${version.kind} · ${fmtTime(version.at)}`;
    cell.appendChild(span);
  }
  return cell;
}

function nexusMarkElement(mark) {
  const known = NEXUS_MARKS[mark];
  if (!known) return null;
  const span = element("span", "nexus-mark", known[0]);
  span.title = known[1];
  return span;
}

function renderNexus(data) {
  const shown = nexusShown(data.nodes);
  const body = $("nexus-list");
  body.replaceChildren();
  let bad = 0;
  for (const node of shown) {
    const row = element("tr", "clickable");
    if (node.node_num === state.nexusNode) row.classList.add("selected");
    row.title = "Show this node's charts and replies";
    row.addEventListener("click", () => {
      state.nexusNode = node.node_num;
      refreshActive(true);
    });
    const name = element("td");
    name.appendChild(element("strong", "", nexusName(node)));
    name.appendChild(element("span", "mono muted", ` ${node.node_id}`));
    const mark = nexusMarkElement(node.mark);
    if (mark) name.appendChild(mark);
    row.appendChild(name);
    row.appendChild(nexusFirmwareCell(node));

    const battery = element("td", "num");
    const inaVolts = nexusValue(node, "device", "ina_voltage1", (value) => `INA 1 ${fmtVolts(value)}`);
    if (node.device?.battery_level?.value === 101 && inaVolts) {
      // The battery runs through the INA, not the battery pin.
      battery.appendChild(inaVolts);
      const inaAmps = nexusValue(node, "device", "ina_current1", (value) => `${fmtNum(Math.round(value) || 0)} mA`);
      if (inaAmps) {
        battery.appendChild(element("br"));
        battery.appendChild(inaAmps);
      }
      const pin = element("div", "muted", "pin 101 %");
      pin.title = INA_BATTERY_NOTE;
      battery.appendChild(pin);
    } else {
      const level = nexusValue(node, "device", "battery_level", fmtBattery);
      const volts = nexusValue(node, "device", "voltage", fmtVolts);
      if (level) battery.appendChild(level);
      if (level && volts) battery.appendChild(element("br"));
      if (volts) battery.appendChild(volts);
      if (!level && !volts) battery.appendChild(element("span", "muted", "—"));
    }
    row.appendChild(battery);
    row.appendChild(nexusCell(node, "device", "channel_utilization", fmtPercentValue));
    row.appendChild(nexusCell(node, "device", "air_util_tx", fmtPercentValue));

    const temperature = element("td", "num");
    const air = nexusValue(node, "device", "temperature", fmtCelsius);
    const chip = nexusValue(node, "device", "cpu_temperature", (value) => `chip ${fmtCelsius(value)}`);
    if (air) temperature.appendChild(air);
    if (air && chip) temperature.appendChild(element("br"));
    if (chip) temperature.appendChild(chip);
    if (!air && !chip) temperature.appendChild(element("span", "muted", "—"));
    row.appendChild(temperature);
    row.appendChild(nexusCell(node, "device", "relative_humidity", fmtPercentValue));
    row.appendChild(nexusCell(node, "device", "barometric_pressure", fmtHpa));

    const ina = element("td", "num");
    for (const channel of [1, 2, 3]) {
      const volt = nexusValue(node, "device", `ina_voltage${channel}`, fmtVolts);
      const amp = nexusValue(node, "device", `ina_current${channel}`, (value) => `${fmtNum(value)} mA`);
      if (!volt && !amp) continue;
      const line = element("div");
      line.appendChild(element("span", "muted", `${channel}: `));
      if (volt) line.appendChild(volt);
      if (volt && amp) line.appendChild(textNode(" · "));
      if (amp) line.appendChild(amp);
      ina.appendChild(line);
    }
    if (!ina.childElementCount) ina.appendChild(element("span", "muted", "—"));
    row.appendChild(ina);
    row.appendChild(nexusCell(node, "device", "uptime_seconds", fmtDuration));

    const heard = element("td", "num");
    const rssi = nexusValue(node, "heard", "rssi", fmtDbm);
    const snr = nexusValue(node, "heard", "snr", (value) => `SNR ${Number(value).toFixed(1)}`);
    const hops = node.heard?.hops_used;
    if (rssi) heard.appendChild(rssi);
    if (snr) {
      heard.appendChild(element("br"));
      heard.appendChild(snr);
    }
    if (hops) {
      const start = node.heard.hop_start?.value;
      const span = element("div", "muted", `${fmtNum(hops.value)}${start != null ? `/${fmtNum(start)}` : ""} hops`);
      span.title = `hops used / hop start of the command · ${fmtTime(hops.at)}`;
      heard.appendChild(span);
    }
    if (!heard.childElementCount) heard.appendChild(element("span", "muted", "—"));
    row.appendChild(heard);

    const replies = element("td", "num");
    const total = Object.values(node.kinds).reduce((sum, count) => sum + count, 0);
    const counts = element("span", "", fmtNum(total));
    counts.title = Object.entries(node.kinds).map(([kind, count]) => `${kind || "notice"} ${count}`).join(" · ");
    replies.appendChild(counts);
    row.appendChild(replies);
    row.appendChild(timeElement("td", "", node.last_at));
    if (node.flags?.length) bad += 1;
    body.appendChild(row);
  }
  if (!shown.length) {
    const row = element("tr");
    const cell = element("td", "muted", data.nodes.length ? "No node matches." : "No Nexus replies heard in the last 7 days.");
    cell.colSpan = 13;
    row.appendChild(cell);
    body.appendChild(row);
  }
  $("nexus-count").textContent = `${shown.length} of ${data.nodes.length} nodes · ${fmtNum(data.commands)} commands, ${fmtNum(data.replies)} replies, ${fmtNum(data.pages)} pages, ${fmtNum(data.pongs)} pongs`;
  const badNote = $("nexus-bad");
  badNote.hidden = !bad;
  badNote.textContent = bad ? `${bad} with values in red` : "";
  renderNexusExchanges(data);
}

const NEXUS_CHARTS = [
  { title: "Battery", format: fmtBattery, lines: [["telemetry.battery_level", "TELEMETRY"], ["rt.battery_level", "RT"]] },
  { title: "Battery voltage", format: fmtVolts, lines: [
    ["telemetry.voltage", "battery pin"], ["rt.voltage", "battery pin (RT)"], ["telemetry.ina_voltage1", "INA 1"], ["rt.ina_voltage1", "INA 1 (RT)"],
  ] },
  { title: "Channel utilisation and airtime TX", format: fmtPercentValue, lines: [
    ["telemetry.channel_utilization", "ch util"], ["rt.channel_utilization", "ch util (RT)"],
    ["telemetry.air_util_tx", "airtime TX"], ["rt.air_util_tx", "airtime TX (RT)"],
  ] },
  { title: "Temperature", format: fmtCelsius, lines: [
    ["telemetry.temperature", "sensor"], ["rt.temperature", "sensor (RT)"], ["rt.cpu_temperature", "chip"],
  ] },
  { title: "Humidity", format: fmtPercentValue, lines: [["telemetry.relative_humidity", "TELEMETRY"], ["rt.relative_humidity", "RT"]] },
  { title: "Pressure", format: fmtHpa, lines: [["telemetry.barometric_pressure", "TELEMETRY"], ["rt.barometric_pressure", "RT"]] },
  { title: "INA voltage", format: fmtVolts, lines: [
    ["telemetry.ina_voltage1", "1"], ["telemetry.ina_voltage2", "2"], ["telemetry.ina_voltage3", "3"],
    ["rt.ina_voltage1", "1 (RT)"],
  ] },
  { title: "INA current", format: (value) => `${fmtNum(value)} mA`, lines: [
    ["telemetry.ina_current1", "1"], ["telemetry.ina_current2", "2"], ["telemetry.ina_current3", "3"],
    ["rt.ina_current1", "1 (RT)"],
  ] },
  { title: "Uptime", format: fmtDuration, lines: [["uptime.uptime_seconds", "UPTIME"], ["rt.uptime_seconds", "RT (days, 2 decimals)"]] },
  { title: "RSSI of the command (or ping) as heard", format: fmtDbm, lines: [
    ["rt_heard.rssi", "RT"], ["rssi_heard.rssi", "RSSI"], ["pong_heard.rssi", "ping"],
  ] },
  { title: "SNR as heard", format: (value) => `${Number(value).toFixed(1)} dB`, lines: [
    ["rt_heard.snr", "RT"], ["rssi_heard.snr", "RSSI"], ["pong_heard.snr", "ping"],
  ] },
  { title: "Hops used", format: fmtNum, lines: [
    ["rt_heard.hops_used", "RT"], ["rssi_heard.hops_used", "RSSI"], ["pong_heard.hops_used", "ping"],
  ] },
  { title: "Frequency error as heard", format: (value) => `${fmtNum(value)} Hz`, lines: [
    ["rt_heard.frequency_error", "RT"], ["rssi_heard.frequency_error", "RSSI"], ["pong_heard.frequency_error", "ping"],
  ] },
];

function renderNexusSeries(series) {
  const charts = $("nexus-charts");
  charts.replaceChildren();
  const flags = $("nexus-flags");
  flags.replaceChildren();
  const node = state.nexusOverview?.nodes.find((item) => item.node_num === state.nexusNode);
  $("nexus-chart-title").textContent = node ? `Charts of ${nexusName(node)}` : "Charts";
  if (!series) {
    $("nexus-chart-sub").textContent = "";
    charts.appendChild(empty("Pick a node above."));
    return;
  }
  const reboots = series.reboots.filter((at) => at >= series.start && at < series.end);
  $("nexus-chart-sub").textContent = `${fmtNum(series.samples)} readings${reboots.length ? ` · ${reboots.length} reboot${reboots.length === 1 ? "" : "s"} (red lines)` : ""}`;
  if (series.flags.length) {
    const list = element("div", "telemetry-flag-list");
    list.appendChild(element("strong", "bad-value", `${series.flags.length} implausible value${series.flags.length === 1 ? "" : "s"} in this window: `));
    for (const flag of series.flags.slice(-8).reverse()) {
      list.appendChild(element("span", "bad-value", `${fmtClock(flag.at)} ${flag.kind}.${flag.field} = ${JSON.stringify(flag.value)} (${flag.why})`));
    }
    flags.appendChild(list);
  }
  const used = new Set();
  const draw = (title, format, lines) => {
    const present = lines
      .map(([key, label], index) => ({ key, label, values: series.series[key], color: TELEMETRY_COLORS[index % TELEMETRY_COLORS.length] }))
      .filter((line) => line.values && line.values.some((value) => value != null));
    for (const [key] of lines) used.add(key);
    if (present.length) charts.appendChild(gaugeChart({ title, format, lines: present, series, reboots, increases: false }));
  };
  for (const chart of NEXUS_CHARTS) draw(chart.title, chart.format, chart.lines);
  const rest = Object.keys(series.series).filter((key) => !used.has(key));
  if (rest.length) draw("Other values", fmtDecimal, rest.map((key) => [key, key]));
  if (!charts.childElementCount) charts.appendChild(empty("No numbers from this node in this window."));
}

function nexusExchangeMatches(exchange, node) {
  const involves = (num) => exchange.answers.some((answer) => answer.from.node_id === shortId(num))
    || exchange.command?.from.node_id === shortId(num)
    || exchange.command?.command.target === num;
  if (state.nexusExScope === "node" && (node == null || !involves(node))) return false;
  const pong = exchange.answers.some((answer) => answer.kind === "PONG");
  switch (state.nexusExKind) {
    case "answered": return Boolean(exchange.command && exchange.answers.length);
    case "unanswered": return Boolean(exchange.command && !exchange.answers.length);
    case "loose": return !exchange.command && !pong;
    case "pong": return pong;
    default: return true;
  }
}

function nexusAnswerElement(answer, command) {
  const box = element("div", "nexus-answer");
  const head = element("div", "nexus-answer-head");
  const mark = nexusMarkElement(answer.mark);
  if (mark) head.appendChild(mark);
  head.appendChild(element("strong", "", answer.from.long_name || answer.from.short_name || answer.from.node_id));
  head.appendChild(element("span", "mono muted", ` ${answer.from.node_id}`));
  if (answer.firmware) head.appendChild(element("span", "fw-tag", NEXUS_FIRMWARE_NAMES[answer.firmware] || answer.firmware));
  if (answer.kind) head.appendChild(element("span", "pill", answer.kind === "PONG" ? `pong · ${answer.title}` : answer.title || answer.kind));
  const when = command ? `+${fmtNum(answer.first_at - command.at)} s` : fmtTime(answer.first_at);
  const time = element("span", "muted", ` ${when}`);
  time.title = new Date(answer.first_at * 1000).toLocaleString();
  head.appendChild(time);
  if (answer.pages?.length) {
    head.appendChild(element("span", "muted", ` · page${answer.pages.length === 1 ? "" : "s"} ${answer.pages.join(", ")}`));
  }
  if (answer.missing_pages?.length) {
    const lost = element("span", "bad-value", ` · page${answer.missing_pages.length === 1 ? "" : "s"} ${answer.missing_pages.join(", ")} lost`);
    lost.title = "Pages are numbered from 1; these never arrived, so the text around them is incomplete.";
    head.appendChild(lost);
  }
  for (const flag of answer.flags || []) {
    head.appendChild(element("span", "bad-value", ` · ${flag.field} ${JSON.stringify(flag.value)} (${flag.why})`));
  }
  box.appendChild(head);
  box.appendChild(element("pre", "nexus-text", answer.text));
  return box;
}

function renderNexusExchanges(data) {
  const list = $("nexus-exchanges");
  list.replaceChildren();
  const exchanges = data.exchanges.filter((exchange) => nexusExchangeMatches(exchange, state.nexusNode));
  $("nexus-ex-count").textContent = `${fmtNum(exchanges.length)} shown${data.exchange_count > data.exchanges.length ? ` · newest ${fmtNum(data.exchanges.length)} of ${fmtNum(data.exchange_count)}` : ""}`;
  for (const exchange of exchanges.slice(0, state.nexusExShow)) {
    const card = element("div", "nexus-ex");
    const head = element("div", "nexus-ex-head");
    const command = exchange.command;
    if (command) {
      head.appendChild(timeElement("span", "muted", command.at));
      head.appendChild(textNode(" "));
      head.appendChild(element("strong", "", command.from.long_name || command.from.short_name || command.from.node_id));
      head.appendChild(textNode(" → "));
      head.appendChild(element("code", "", command.text));
      head.appendChild(element("span", "muted", ` on ${command.channel_name || "?"}`));
      if (!exchange.answers.length) head.appendChild(element("span", "muted", " · no answer heard"));
    } else {
      head.appendChild(timeElement("span", "muted", exchange.at));
      const pong = exchange.answers.some((answer) => answer.kind === "PONG");
      head.appendChild(element("span", "muted", pong ? " · pong (the ping is not a Nexus command)" : " · no command heard for this"));
    }
    card.appendChild(head);
    for (const answer of exchange.answers) card.appendChild(nexusAnswerElement(answer, command));
    list.appendChild(card);
  }
  if (exchanges.length > state.nexusExShow) {
    const more = element("button", "button", `Show ${fmtNum(Math.min(40, exchanges.length - state.nexusExShow))} more`);
    more.type = "button";
    more.addEventListener("click", () => {
      state.nexusExShow += 40;
      renderNexusExchanges(state.nexusOverview);
    });
    list.appendChild(more);
  }
  if (!exchanges.length) {
    list.appendChild(empty(state.nexusExScope === "node" && state.nexusNode == null ? "Pick a node above." : "Nothing here in the last 7 days."));
  }
}

function telemetryName(node) {
  return node.long_name || node.short_name || node.node_id;
}

function telemetryMatches(node, search) {
  if (!search) return true;
  return [node.long_name, node.short_name, node.node_id].some((text) => text && text.toLowerCase().includes(search));
}

async function loadTelemetry(run) {
  const nodes = await fetchJson(run, `/api/telemetry/latest?max_age=${TELEMETRY_LIST_AGE}`);
  state.telemetryNodes = nodes;
  const shown = telemetryShown(nodes);
  if (!shown.some((node) => node.node_num === state.telemetryNode)) {
    state.telemetryNode = shown[0]?.node_num ?? null;
  }
  renderIfChanged("telemetry", nodes, `${state.telemetryScope}|${state.telemetrySearch}|${state.telemetryNode}`, () => renderTelemetry(nodes));
  if (state.telemetryNode == null) {
    state.telemetrySeries = null;
    renderIfChanged("telemetry-series", null, "", () => renderTelemetrySeries(null));
    return;
  }
  const { range, end } = state.statsRange;
  const params = new URLSearchParams({
    node: shortId(state.telemetryNode),
    range: String(range),
    buckets: String(TELEMETRY_BUCKETS),
    tz: String(-new Date().getTimezoneOffset()),
  });
  if (end != null) params.set("end", String(end));
  const series = await fetchJson(run, `/api/telemetry/series?${params}`);
  state.telemetrySeries = series;
  updateRangeBars();
  renderIfChanged("telemetry-series", series, `${state.telemetryNode}|${rangeKey()}`, () => renderTelemetrySeries(series));
}

/** Router (2), Router client (3) and Router late (11). */
const TELEMETRY_ROUTER_ROLES = new Set([2, 3, 11]);

function telemetryInScope(node) {
  switch (state.telemetryScope) {
    case "all": return true;
    case "routers": return TELEMETRY_ROUTER_ROLES.has(node.role);
    case "favorites": return Boolean(node.favorite_of?.length);
    default: return node.gateway;
  }
}

function telemetryShown(nodes) {
  const search = state.telemetrySearch.trim().toLowerCase();
  return nodes.filter((node) => telemetryInScope(node) && telemetryMatches(node, search));
}

function renderTelemetry(nodes) {
  const shown = telemetryShown(nodes);
  const body = $("telemetry-list");
  body.replaceChildren();
  const now = nowSecs();
  let bad = 0;
  for (const node of shown) {
    const row = element("tr", "clickable");
    if (node.node_num === state.telemetryNode) row.classList.add("selected");
    row.title = "Show this node's charts";
    row.addEventListener("click", () => {
      state.telemetryNode = node.node_num;
      refreshActive(true);
    });

    const name = element("td");
    name.appendChild(element("strong", "", telemetryName(node)));
    name.appendChild(element("span", "mono muted", ` ${node.node_id}`));
    if (node.gateway) name.appendChild(element("span", "pill ok", "source"));
    if (TELEMETRY_ROUTER_ROLES.has(node.role)) name.appendChild(element("span", "pill", nodeRoleLabel(node.role).toLowerCase()));
    if (node.favorite_of?.length) {
      const by = node.favorite_of.map((id) => {
        const source = nodes.find((other) => other.node_id === id);
        return source ? telemetryName(source) : gatewayLabel(id);
      }).join(", ");
      const star = element("span", "pill fav", `★ ${by}`);
      star.title = `Marked as favorite in the node DB of ${by}`;
      name.appendChild(star);
    }
    row.appendChild(name);

    const kinds = element("td", "telemetry-kinds");
    for (const kind of Object.keys(node.kinds)) {
      const pill = element("span", kind === "invalid" ? "pill off" : "pill", TELEMETRY_KIND_NAMES[kind] || kind);
      pill.title = `last ${fmtTime(node.kinds[kind].at)}${node.kinds[kind].local ? " · sent to the mux by the node itself" : ""}`;
      kinds.appendChild(pill);
    }
    row.appendChild(kinds);
    row.appendChild(telemetryFirmware(node));

    row.appendChild(telemetryCell(node, ["device", "local"], "channel_utilization", fmtPercentValue));
    row.appendChild(telemetryCell(node, ["device", "local"], "air_util_tx", fmtPercentValue));
    row.appendChild(telemetryCell(node, ["local"], "noise_floor", fmtDbm));

    const heap = element("td", "num");
    const free = telemetryNewest(node, ["local"], "heap_free_bytes");
    const total = node.kinds.local?.metrics?.heap_total_bytes;
    if (free) heap.appendChild(telemetrySpan(node, free, "heap_free_bytes", total ? `${fmtBytes(free.value)} / ${fmtBytes(total)}` : fmtBytes(free.value)));
    else heap.appendChild(element("span", "muted", "—"));
    row.appendChild(heap);

    row.appendChild(telemetryCell(node, ["device", "local", "host"], "uptime_seconds", fmtDuration));

    const level = telemetryNewest(node, ["device"], "battery_level");
    const inaVolts = telemetryNewest(node, ["power"], "ch1_voltage");
    let battery;
    if (level?.value === 101 && inaVolts && typeof inaVolts.value === "number") {
      // The battery runs through the INA, not the battery pin.
      battery = element("td", "num");
      battery.appendChild(telemetrySpan(node, inaVolts, "ch1_voltage", `INA 1 ${fmtVolts(inaVolts.value)}`));
      const inaAmps = telemetryNewest(node, ["power"], "ch1_current");
      if (inaAmps && typeof inaAmps.value === "number") {
        battery.appendChild(element("br"));
        battery.appendChild(telemetrySpan(node, inaAmps, "ch1_current", `${fmtNum(Math.round(inaAmps.value) || 0)} mA`));
      }
      const pin = element("div", "muted", "pin 101 %");
      pin.title = INA_BATTERY_NOTE;
      battery.appendChild(pin);
    } else {
      battery = telemetryCell(node, ["device"], "battery_level", fmtBattery);
      const voltage = telemetryNewest(node, ["device"], "voltage");
      // On external power the firmware prints 0.00 or -0.00 V: no reading.
      const noReading = level?.value === 101 && typeof voltage?.value === "number" && Math.abs(voltage.value) < 0.05;
      if (voltage && typeof voltage.value === "number" && !noReading) {
        battery.appendChild(element("br"));
        battery.appendChild(telemetrySpan(node, voltage, "voltage", fmtVolts(voltage.value)));
      }
    }
    row.appendChild(battery);

    const queue = element("td", "num");
    const queueSample = node.kinds.queue;
    if (queueSample) {
      const span = element("span", "", `${queueSample.metrics.free ?? "?"}/${queueSample.metrics.maxlen ?? "?"}`);
      span.title = `TX queue free/size · ${fmtTime(queueSample.at)}`;
      queue.appendChild(span);
    } else queue.appendChild(element("span", "muted", "—"));
    row.appendChild(queue);

    const rxBad = element("td", "num");
    const stats = node.kinds.local?.metrics;
    if (stats && stats.num_packets_rx != null) {
      const share = stats.num_packets_rx ? (100 * (stats.num_packets_rx_bad || 0)) / stats.num_packets_rx : 0;
      const span = element("span", "", `${fmtNum(stats.num_packets_rx_bad || 0)} (${share.toFixed(0)}%)`);
      span.title = `${fmtNum(stats.num_packets_rx_bad || 0)} of ${fmtNum(stats.num_packets_rx)} packets received since boot failed to decode (other presets, other networks, noise)`;
      rxBad.appendChild(span);
    } else rxBad.appendChild(element("span", "muted", "—"));
    row.appendChild(rxBad);

    row.appendChild(telemetrySensors(node));

    const last = element("td");
    last.appendChild(timeElement("span", "", node.last_at));
    const silent = now - node.last_at;
    if (node.gateway && silent > TELEMETRY_STALE_SECS) {
      const stale = element("span", "bad-value", " · stale");
      stale.title = `a source reports at least every minute; nothing for ${fmtDuration(silent)}`;
      last.appendChild(stale);
      bad += 1;
    }
    row.appendChild(last);

    if (node.flags.length) bad += 1;
    body.appendChild(row);
  }
  if (!shown.length) {
    const row = element("tr");
    const scopeEmpty = {
      routers: "No router has reported telemetry in the last 7 days.",
      favorites: "No favorite of a source has reported telemetry in the last 7 days. Favorites come from each source's node DB when it connects, and from favorites set through the mux.",
    };
    const cell = element("td", "muted", !nodes.length
      ? "No telemetry yet. It is recorded from now on."
      : state.telemetrySearch.trim() || !scopeEmpty[state.telemetryScope] ? "No node matches." : scopeEmpty[state.telemetryScope]);
    cell.colSpan = 13;
    row.appendChild(cell);
    body.appendChild(row);
  }
  $("telemetry-count").textContent = `${shown.length} of ${nodes.length} nodes`;
  const badLabel = $("telemetry-bad");
  badLabel.hidden = !bad;
  badLabel.textContent = `${bad} with values in red`;
}

function renderTelemetrySeries(series) {
  const charts = $("telemetry-charts");
  charts.replaceChildren();
  const flags = $("telemetry-flags");
  flags.replaceChildren();
  const node = state.telemetryNodes?.find((item) => item.node_num === state.telemetryNode);
  $("telemetry-chart-title").textContent = node ? `Charts of ${telemetryName(node)}` : "Charts";
  if (!series) {
    $("telemetry-chart-sub").textContent = "";
    charts.appendChild(empty("Pick a node above."));
    return;
  }
  const reboots = series.reboots.filter((at) => at >= series.start && at < series.end);
  $("telemetry-chart-sub").textContent = `${fmtNum(series.samples)} reports${reboots.length ? ` · ${reboots.length} reboot${reboots.length === 1 ? "" : "s"} (red lines)` : ""}${series.truncated ? " · oldest left out" : ""}`;
  if (series.flags.length) {
    const list = element("div", "telemetry-flag-list");
    list.appendChild(element("strong", "bad-value", `${series.flags.length} implausible value${series.flags.length === 1 ? "" : "s"} in this window: `));
    for (const flag of series.flags.slice(-8).reverse()) {
      const item = element("span", "bad-value", `${fmtClock(flag.at)} ${flag.kind}.${flag.field} = ${JSON.stringify(flag.value)} (${flag.why})`);
      list.appendChild(item);
    }
    flags.appendChild(list);
  }

  const used = new Set();
  const draw = (title, format, lines, increases) => {
    const source = increases ? series.increases : series.series;
    const present = lines
      .map(([key, label], index) => ({ key, label, values: source[key], color: TELEMETRY_COLORS[index % TELEMETRY_COLORS.length] }))
      .filter((line) => line.values && line.values.some((value) => value != null));
    for (const [key] of lines) used.add(`${increases ? "i" : "s"}:${key}`);
    if (!present.length) return;
    charts.appendChild(gaugeChart({ title, format, lines: present, series, reboots, increases }));
  };
  for (const chart of TELEMETRY_CHARTS) draw(chart.title, chart.format, chart.lines, Boolean(chart.increases));

  // Everything else the node sent, one chart per kind.
  const rest = new Map();
  for (const [prefix, source] of [["s", series.series], ["i", series.increases]]) {
    for (const key of Object.keys(source)) {
      if (used.has(`${prefix}:${key}`) || TELEMETRY_UNCHARTED.test(key)) continue;
      const kind = key.split(".")[0];
      const group = `${prefix}:${kind}`;
      if (!rest.has(group)) rest.set(group, []);
      rest.get(group).push([key, key.slice(kind.length + 1)]);
    }
  }
  for (const [group, lines] of rest) {
    const [prefix, kind] = group.split(":");
    const name = TELEMETRY_KIND_NAMES[kind] || kind;
    draw(prefix === "i" ? `${name} counters per bucket` : `Other ${name} fields`, fmtDecimal, lines, prefix === "i");
  }
  if (!charts.childElementCount) charts.appendChild(empty("No telemetry from this node in this window."));
}

/** Round axis bounds and ticks covering min..max. */
function gaugeTicks(min, max) {
  // Means of a constant can differ in the last bits; that is one value.
  if (max - min <= Math.max(Math.abs(min), Math.abs(max)) * 1e-9) {
    const pad = Math.abs(min) * 0.1 || 1;
    min -= pad;
    max += pad;
  }
  const raw = (max - min) / 4;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * power).find((candidate) => candidate >= raw);
  const low = Math.floor(min / step) * step;
  const ticks = [];
  for (let index = 0; index <= 12; index += 1) {
    const value = Number((low + index * step).toPrecision(12));
    ticks.push(value);
    if (value >= max - step * 0.001 && ticks.length >= 2) break;
  }
  return ticks;
}

/**
 * A line chart of measured values (not counts): its own y range, gaps where
 * the node was silent for long, dots where a point stands alone, and red
 * lines where the node rebooted. Hover shows every line's value.
 */
function gaugeChart({ title, format, lines, series, reboots, increases }) {
  const box = element("div", "telemetry-chart");
  const head = element("div", "telemetry-chart-head");
  head.appendChild(element("h3", "", title));
  const legend = element("div", "telemetry-legend");
  for (const line of lines) {
    const entry = element("span");
    const swatch = element("span", "swatch");
    swatch.style.background = line.color;
    entry.appendChild(swatch);
    entry.appendChild(textNode(` ${line.label}`));
    legend.appendChild(entry);
  }
  head.appendChild(legend);
  box.appendChild(head);
  const wrap = element("div", "tchart");
  wrap.style.height = `${PANEL_HEIGHT}px`;
  const tip = element("div", "tchart-tip");
  tip.hidden = true;
  wrap.appendChild(tip);
  box.appendChild(wrap);

  const ctx = { wrap, tip, width: 0, svg: null, layout: null };
  const slots = series.slots;
  const count = slots.length;
  const join = Math.max(1, Math.ceil(TELEMETRY_JOIN_SECS / series.step));
  const draw = () => {
    const width = wrap.clientWidth;
    if (!width) return;
    ctx.width = width;
    const height = PANEL_HEIGHT;
    const values = lines.flatMap((line) => line.values.filter((value) => value != null));
    const ticks = gaugeTicks(Math.min(...values), Math.max(...values));
    const low = ticks[0];
    const high = ticks[ticks.length - 1];
    const left = CHART_PAD.left + 14;
    const right = width - CHART_PAD.right;
    const plotTop = CHART_PAD.top;
    const bottom = height - CHART_PAD.bottom;
    const slotWidth = (right - left) / Math.max(1, count);
    const x = (slot) => left + (slot + 0.5) * slotWidth;
    const y = (value) => bottom - ((value - low) / (high - low || 1)) * (bottom - plotTop);
    const svg = svgEl("svg", { width, height, role: "img", "aria-label": `${title}: ${lines.map((line) => line.label).join(", ")}` });
    for (const tick of ticks) {
      svg.appendChild(svgEl("line", { class: "grid", x1: left, x2: right, y1: y(tick), y2: y(tick) }));
      const label = svgEl("text", { x: left - 6, y: y(tick) + 3, "text-anchor": "end" });
      label.textContent = format(tick);
      svg.appendChild(label);
    }
    const multiDay = series.end - series.start > 86400;
    const every = Math.max(1, Math.ceil(count / Math.max(2, Math.floor((right - left) / 80))));
    slots.forEach((start, slot) => {
      if (slot % every !== 0) return;
      const label = svgEl("text", { x: x(slot), y: height - 6, "text-anchor": slot === 0 ? "start" : "middle" });
      const date = new Date(start * 1000);
      label.textContent = multiDay
        ? date.toLocaleDateString([], { day: "numeric", month: "short" }) + " " + date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
        : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      svg.appendChild(label);
    });
    for (const at of reboots) {
      const px = left + ((at - series.start) / series.step) * slotWidth;
      const mark = svgEl("line", { class: "reboot", x1: px, x2: px, y1: plotTop, y2: bottom });
      const note = svgEl("title");
      note.textContent = `reboot ≈ ${fmtTime(at)}`;
      mark.appendChild(note);
      svg.appendChild(mark);
    }
    for (const line of lines) {
      // Join points up to `join` buckets apart; a longer gap is a silence.
      let path = "";
      let previous = -Infinity;
      const lonely = [];
      line.values.forEach((value, slot) => {
        if (value == null) return;
        const point = `${x(slot).toFixed(1)},${y(value).toFixed(1)}`;
        path += slot - previous <= join ? ` L${point}` : ` M${point}`;
        previous = slot;
      });
      line.values.forEach((value, slot) => {
        if (value == null) return;
        const before = line.values.slice(Math.max(0, slot - join), slot).some((item) => item != null);
        const after = line.values.slice(slot + 1, slot + 1 + join).some((item) => item != null);
        if (!before && !after) lonely.push(slot);
      });
      if (path) svg.appendChild(svgEl("path", { d: path.trim(), fill: "none", stroke: line.color, "stroke-width": 1.6, "stroke-linejoin": "round" }));
      for (const slot of lonely) svg.appendChild(svgEl("circle", { cx: x(slot), cy: y(line.values[slot]), r: 2.5, fill: line.color }));
    }
    // Buckets holding an implausible value get a red ring on that line.
    for (const flag of series.flags) {
      const line = lines.find((item) => item.key === `${flag.kind}.${flag.field}`);
      const slot = Math.floor((flag.at - series.start) / series.step);
      if (!line || slot < 0 || slot >= count || line.values[slot] == null) continue;
      const ring = svgEl("circle", { class: "flagged", cx: x(slot), cy: y(line.values[slot]), r: 5 });
      const note = svgEl("title");
      note.textContent = `${fmtClock(flag.at)}: ${JSON.stringify(flag.value)} · ${flag.why}`;
      ring.appendChild(note);
      svg.appendChild(ring);
    }
    svg.appendChild(svgEl("line", { class: "axis", x1: left, x2: right, y1: bottom, y2: bottom }));
    const cross = svgEl("line", { class: "cross", y1: plotTop, y2: bottom, visibility: "hidden" });
    svg.appendChild(cross);
    ctx.svg?.remove();
    wrap.insertBefore(svg, tip);
    ctx.svg = svg;
    ctx.layout = { left, slotWidth, cross, x };
  };
  const observer = new ResizeObserver(() => {
    if (wrap.clientWidth && wrap.clientWidth !== ctx.width) draw();
  });
  observer.observe(wrap);
  wrap._chart = { observer };

  wrap.addEventListener("pointermove", (event) => {
    if (!ctx.layout) return;
    const { left, slotWidth, cross, x } = ctx.layout;
    const px = event.clientX - ctx.svg.getBoundingClientRect().left;
    const slot = Math.max(0, Math.min(count - 1, Math.floor((px - left) / slotWidth)));
    cross.setAttribute("x1", x(slot));
    cross.setAttribute("x2", x(slot));
    cross.setAttribute("visibility", "visible");
    tip.replaceChildren();
    const start = slots[slot];
    tip.appendChild(element("div", "tip-title", `${fmtClock(start)} – ${fmtClock(start + series.step)}${increases ? " · growth" : " · mean"}`));
    for (const line of lines) {
      const row = element("div", "tip-row");
      const swatch = element("span", "swatch");
      swatch.style.background = line.color;
      row.appendChild(swatch);
      row.appendChild(element("span", "", line.label));
      const value = line.values[slot];
      row.appendChild(element("b", value == null ? "muted" : "", value == null ? "—" : format(value)));
      tip.appendChild(row);
    }
    const near = reboots.filter((at) => at >= start && at < start + series.step);
    if (near.length) tip.appendChild(element("div", "tip-note bad-value", `rebooted ≈ ${fmtClock(near[0])}`));
    tip.hidden = false;
    const tipWidth = tip.offsetWidth;
    const room = wrap.clientWidth;
    tip.style.left = `${Math.max(0, Math.min(room - tipWidth, x(slot) + 12 > room - tipWidth ? x(slot) - tipWidth - 12 : x(slot) + 12))}px`;
  });
  wrap.addEventListener("pointerleave", () => {
    tip.hidden = true;
    ctx.layout?.cross.setAttribute("visibility", "hidden");
  });
  return box;
}

/** Latest telemetry of one source, for its card on the Sources tab. */
function sourceTelemetryLine(node) {
  const line = element("div", "node-meta source-telemetry");
  const add = (label, kinds, field, format) => {
    const found = telemetryNewest(node, kinds, field);
    if (!found) return;
    const item = element("span");
    item.appendChild(element("b", "", `${label}: `));
    item.appendChild(telemetrySpan(node, found, field, typeof found.value === "number" ? format(found.value) : String(found.value)));
    line.appendChild(item);
  };
  add("Ch util", ["device", "local"], "channel_utilization", fmtPercentValue);
  add("Airtime TX", ["device", "local"], "air_util_tx", fmtPercentValue);
  add("Noise floor", ["local"], "noise_floor", fmtDbm);
  const free = telemetryNewest(node, ["local"], "heap_free_bytes");
  if (free) {
    const item = element("span");
    item.appendChild(element("b", "", "Heap free: "));
    const total = node.kinds.local?.metrics?.heap_total_bytes;
    item.appendChild(telemetrySpan(node, free, "heap_free_bytes", total ? `${fmtBytes(free.value)} / ${fmtBytes(total)}` : fmtBytes(free.value)));
    line.appendChild(item);
  }
  add("Uptime", ["device", "local"], "uptime_seconds", fmtDuration);
  add("Battery", ["device"], "battery_level", fmtBattery);
  add("Voltage", ["device"], "voltage", fmtVolts);
  add("Queue free", ["queue"], "free", (value) => `${value}/${node.kinds.queue?.metrics?.maxlen ?? "?"}`);
  add("Reboots", ["myinfo"], "reboot_count", fmtNum);
  add("Node DB", ["myinfo"], "nodedb_count", fmtNum);
  const silent = nowSecs() - node.last_at;
  const when = element("span");
  when.appendChild(element("b", "", "Last report: "));
  when.appendChild(timeElement("span", "", node.last_at));
  if (silent > TELEMETRY_STALE_SECS) when.appendChild(element("span", "bad-value", " · stale"));
  line.appendChild(when);
  const open = element("button", "button", "Telemetry charts");
  open.type = "button";
  open.addEventListener("click", () => {
    state.telemetryNode = node.node_num;
    state.telemetryScope = "gateways";
    selectTab("telemetry");
  });
  line.appendChild(open);
  return line;
}

/* ---------- Large chart view ---------- */

let chartViewToken = 0;

function openChartView(family, key) {
  state.chartView = { family, key, data: null, sort: "total", dir: "desc" };
  const dialog = $("chart-dialog");
  if (!dialog.open) dialog.showModal();
  renderChartView();
  loadChartView(null).catch((error) => {
    if (error.name !== "AbortError") $("chart-dialog-sub").textContent = `Could not load: ${error.message}`;
  });
}

async function loadChartView(run) {
  const view = state.chartView;
  if (!view) return;
  const token = ++chartViewToken;
  const width = $("chart-dialog-chart").clientWidth || 900;
  const buckets = Math.max(VIEW_BUCKETS_MIN, Math.min(VIEW_BUCKETS_MAX, Math.floor(width / 5)));
  const data = await fetchJson(run, breakdownUrl(view.family, buckets));
  if (token !== chartViewToken || state.chartView !== view || chartDragging || view.data === data) return;
  view.data = data;
  renderChartView();
}

const VIEW_COLUMNS = [
  ["label", "Series", ""],
  ["total", "Total", "num"],
  ["share", "%", "num"],
  ["max", "Max", "num"],
  ["mean", "Mean", "num"],
  ["last", "Last", "num"],
];

function renderChartView() {
  const view = state.chartView;
  if (!view) return;
  const data = view.data || state.breakdowns[view.family];
  const chartBox = $("chart-dialog-chart");
  const legendBox = $("chart-dialog-legend");
  clearCharts(chartBox);
  updateRangeBars();
  for (const button of document.querySelectorAll("#chart-mode button")) {
    const active = button.dataset.mode === chartMode(`${view.family}:${view.key}`);
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", active ? "true" : "false");
  }
  if (!data) {
    chartBox.replaceChildren(empty("Loading…"));
    legendBox.replaceChildren();
    return;
  }
  const panel = breakdownPanels(data).find((candidate) => candidate.key === view.key);
  if (!panel) {
    $("chart-dialog-title").textContent = "Chart";
    chartBox.replaceChildren(empty("This chart is not in the data any more."));
    legendBox.replaceChildren();
    return;
  }
  const id = `${view.family}:${view.key}`;
  const network = view.family === "mt" ? "Meshtastic" : view.family === "mc" ? "MeshCore" : "Reticulum";
  $("chart-dialog-title").textContent = `${network} · ${panel.title}`;
  $("chart-dialog-sub").textContent = `${fmtNum(panel.total)} ${data.unit} · ${fmtStep(data.step)} buckets${data.step >= 7200 ? " (local time)" : ""}${panel.note ? ` · ${panel.note}` : ""}`;
  const height = Math.round(Math.max(240, Math.min(520, window.innerHeight * 0.5)));
  chartBox.replaceChildren(timeChart({ uid: `${id}:large`, id, data, series: panel.series, height, title: panel.title }));

  // Grafana-style legend table: per-series totals, sortable, click to filter.
  const hidden = hiddenSeries(id);
  const labels = panel.series.map((item) => item.label);
  const rows = panel.series.map((item) => ({
    item,
    label: item.label,
    total: item.total,
    share: panel.total ? (item.total / panel.total) * 100 : 0,
    max: Math.max(0, ...item.counts),
    mean: item.counts.length ? item.total / item.counts.length : 0,
    last: item.counts[item.counts.length - 1] || 0,
  }));
  const direction = view.dir === "asc" ? 1 : -1;
  rows.sort((a, b) => {
    const left = a[view.sort];
    const right = b[view.sort];
    return (typeof left === "string" ? left.localeCompare(right) : left - right) * direction;
  });
  const table = element("table", "legend-table");
  const headRow = document.createElement("tr");
  for (const [key, label, className] of VIEW_COLUMNS) {
    const th = element("th", `${className}${view.sort === key ? ` sorted${view.dir === "asc" ? " asc" : ""}` : ""}`.trim(), label);
    th.tabIndex = 0;
    if (key === "last") th.title = "The newest bucket; while the window reaches the present it is still filling";
    if (key === "mean") th.title = `Average per ${fmtStep(data.step)} bucket`;
    const sortBy = () => {
      if (view.sort === key) view.dir = view.dir === "asc" ? "desc" : "asc";
      else {
        view.sort = key;
        view.dir = key === "label" ? "asc" : "desc";
      }
      renderChartView();
    };
    th.addEventListener("click", sortBy);
    th.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      sortBy();
    });
    headRow.appendChild(th);
  }
  const thead = document.createElement("thead");
  thead.appendChild(headRow);
  table.appendChild(thead);
  const body = document.createElement("tbody");
  for (const row of rows) {
    const tr = element("tr", hidden.has(row.label) ? "off" : "");
    tr.tabIndex = 0;
    tr.title = "Click: show only this · Ctrl/⌘/Shift-click: show or hide it";
    const name = element("td", "legend-name");
    const swatch = element("span", "swatch");
    swatch.style.background = row.item.color;
    name.appendChild(swatch);
    name.appendChild(element("span", row.item.muted ? "muted" : "", row.label));
    tr.appendChild(name);
    tr.appendChild(element("td", "num", fmtNum(row.total)));
    tr.appendChild(element("td", "num", fmtPercent(row.share)));
    tr.appendChild(element("td", "num", fmtNum(row.max)));
    tr.appendChild(element("td", "num", row.mean.toFixed(1)));
    tr.appendChild(element("td", "num", fmtNum(row.last)));
    const toggle = (event) => toggleSeries(id, labels, row.label, event.ctrlKey || event.metaKey || event.shiftKey);
    tr.addEventListener("click", toggle);
    tr.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      toggle(event);
    });
    body.appendChild(tr);
  }
  table.appendChild(body);
  legendBox.replaceChildren(table);
}

function bindChartView() {
  buildRangeBar($("stats-range-mt"));
  buildRangeBar($("stats-range-jraw"));
  buildRangeBar($("chart-dialog-range"));
  buildRangeBar($("telemetry-range"));
  buildRangeBar($("nexus-range"));
  state.statsRange = { range: storedStatsRange(), end: null };
  updateRangeBars();
  const dialog = $("chart-dialog");
  $("chart-dialog-close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => {
    clearCharts($("chart-dialog-chart"));
    state.chartView = null;
    chartViewToken += 1;
  });
  for (const button of document.querySelectorAll("#chart-mode button")) {
    button.addEventListener("click", () => {
      const view = state.chartView;
      if (!view) return;
      const id = `${view.family}:${view.key}`;
      state.chartModes.set(id, button.dataset.mode);
      renderChartView();
      if (state.breakdowns[view.family]) renderBreakdown(view.family, state.breakdowns[view.family]);
    });
  }
}

function renderCounts(tbodyId, buckets) {
  const body = $(tbodyId);
  body.innerHTML = "";
  if (!buckets.length) {
    const row = document.createElement("tr");
    const cell = element("td", "muted", "No data yet");
    cell.colSpan = 3;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  for (const bucket of buckets) {
    const row = document.createElement("tr");
    row.appendChild(element("td", "", bucket.label));
    row.appendChild(element("td", "num", fmtNum(bucket.count)));
    row.appendChild(element("td", "num", fmtPercent(bucket.percent)));
    body.appendChild(row);
  }
}

function renderStatChannels(channels) {
  const body = $("stat-channels");
  body.innerHTML = "";
  if (!channels.length) {
    const row = document.createElement("tr");
    const cell = element("td", "muted", "No data yet");
    cell.colSpan = 3;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  for (const channel of channels) {
    const row = document.createElement("tr");
    row.appendChild(element("td", "", channelLabel(channel.channel, channel.name)));
    row.appendChild(element("td", "num", fmtNum(channel.count)));
    row.appendChild(element("td", "num", fmtPercent(channel.percent)));
    body.appendChild(row);
  }
}

function renderTopNodes(nodes) {
  const body = $("top-nodes");
  body.innerHTML = "";
  if (!nodes.length) {
    const row = document.createElement("tr");
    const cell = element("td", "muted", "No data yet");
    cell.colSpan = 3;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  for (const node of nodes) {
    const row = document.createElement("tr");
    row.appendChild(element("td", "", node.name || shortId(node.num)));
    row.appendChild(element("td", "num", fmtNum(node.count)));
    row.appendChild(element("td", "num", fmtPercent(node.percent)));
    body.appendChild(row);
  }
}

/** Distinct slice colours; anything beyond these is folded into the remainder slice. */
const PIE_COLORS = [
  "var(--lavender)", "var(--blue)", "var(--yellow)", "var(--mauve)", "var(--red)", "var(--sapphire)", "var(--peach)",
  "var(--sky)", "var(--green)", "var(--pink)", "var(--teal)", "var(--maroon)", "var(--flamingo)", "var(--rosewater)",
];
const PIE_REMAINDER_COLOR = "var(--surface2)";

/**
 * Draw a pie of `buckets` out of `total` packets. Whatever the buckets do not
 * cover (and any bucket beyond the colour palette) becomes an explicit
 * remainder slice, so no slice is ever stretched to fill the circle.
 */
function renderPie(pieId, legendId, totalId, buckets, labelFor, total, emptyText, showCount = true, remainderLabel = "other") {
  // Either element ids or the elements themselves.
  const pie = typeof pieId === "string" ? $(pieId) : pieId;
  const legend = typeof legendId === "string" ? $(legendId) : legendId;
  legend.innerHTML = "";
  if (totalId) $(totalId).textContent = `${fmtNum(total)} packets`;

  const data = buckets.filter((bucket) => bucket.count > 0);
  if (!data.length) {
    pie.style.background = "var(--panel-2)";
    legend.appendChild(empty(emptyText));
    return;
  }

  const slices = data.slice(0, PIE_COLORS.length).map((bucket, index) => ({
    label: labelFor(bucket),
    count: Number(bucket.count),
    color: PIE_COLORS[index],
  }));
  const drawn = slices.reduce((sum, slice) => sum + slice.count, 0);
  const whole = Math.max(Number(total ?? 0), drawn);
  if (whole > drawn) {
    slices.push({ label: remainderLabel, count: whole - drawn, color: PIE_REMAINDER_COLOR });
  }

  const stops = [];
  let angle = 0;
  slices.forEach((slice, index) => {
    const start = angle;
    angle = index === slices.length - 1 ? 360 : angle + (slice.count / whole) * 360;
    stops.push(`${slice.color} ${start.toFixed(2)}deg ${angle.toFixed(2)}deg`);
  });
  pie.style.background = `conic-gradient(${stops.join(",")})`;

  for (const slice of slices) {
    const entry = element("div", "entry");
    const swatch = element("span", "swatch");
    swatch.style.background = slice.color;
    entry.appendChild(swatch);
    entry.appendChild(element("span", "", slice.label));
    entry.appendChild(element("b", "", fmtPercent((slice.count / whole) * 100)));
    if (showCount) entry.appendChild(element("span", "", `${fmtNum(slice.count)} pkts`));
    legend.appendChild(entry);
  }
}

function renderChannelPie(channels, total) {
  renderPie(
    "channel-pie",
    "pie-legend",
    "pie-total",
    channels,
    (channel) => channelLabel(channel.channel, channel.name),
    total,
    "No packets yet.",
  );
}

function renderPortnumPie(portnums, totalPackets) {
  // Portnum counts only cover decoded packets; the rest of `totalPackets` is
  // drawn as its own slice instead of inflating the last portnum.
  renderPie(
    "portnum-pie",
    "portnum-pie-legend",
    "portnum-pie-total",
    portnums,
    (bucket) => bucket.label,
    totalPackets,
    "No decoded packets yet.",
    false,
    "encrypted / other",
  );
}

/** Render the Mesh Stats tab body from the `stats` half of /api/stats. */
function renderStats(stats) {
  const data = { stats };
  const totals = stats.totals;
  const cards = [
    ["Packets", totals.packets, `${fmtNum(totals.packets_24h)} in 24h · ${fmtHourly(data.stats.packets_per_hour)}`],
    ["Messages", totals.messages, `${fmtNum(totals.messages_24h)} in 24h`],
    ["Data", fmtBytes(totals.bytes), `${fmtBytes(data.stats.bytes_per_hour)}/h · last hour`],
    ["Decoded", totals.decoded_packets, "readable packets"],
    ["Opaque", totals.opaque_packets, "still encrypted"],
    ["Decrypted", totals.decrypted, "via extra channel keys"],
    ["PKI", totals.pki_packets, "direct encrypted"],
    ["Nodes", totals.nodes, "known"],
    ["JenCore raw", totals.jencore_frames, "MeshCore frames"],
    ["JenRNode raw", totals.jenrnode_frames, "Reticulum payloads"],
    ["Meshtastic raw", totals.meshtastic_frames, "packet protobufs"],
    ["Via MQTT", totals.via_mqtt, "via_mqtt flag"],
    ["MQTT source", totals.mqtt_source, "ingested from broker"],
    ["Receptions", totals.receptions, "gateway observations"],
    ["Multi-heard", totals.multi_heard, "heard by >1 gateway"],
  ];
  const container = $("stat-cards");
  container.innerHTML = "";
  for (const [label, value, sub] of cards) {
    const card = element("div", "card");
    card.appendChild(element("div", "label", label));
    card.appendChild(element("div", "value", typeof value === "string" ? value : fmtNum(value)));
    card.appendChild(element("div", "sub", sub));
    container.appendChild(card);
  }

  renderChannelPie(data.stats.channels, totals.packets);
  renderPortnumPie(data.stats.portnums, totals.packets);
  renderCounts("portnums", data.stats.portnums);
  renderCounts("transports", data.stats.transports);
  renderStatChannels(data.stats.channels);
  renderTopNodes(data.stats.top_nodes);
}

const JRAW_PIE_SLICES = 8;

function statCardValue(card) {
  if (card.unit === "bytes") return fmtBytes(card.value);
  if (card.unit === "decimal") return Number(card.value).toFixed(1);
  return fmtNum(card.value);
}

/** Mesh Stats for a raw feed (MeshCore or Reticulum). */
function renderJrawStats(stats) {
  const cards = $("jraw-stat-cards");
  cards.innerHTML = "";
  for (const item of stats.cards) {
    const card = element("div", "card");
    card.appendChild(element("div", "label", item.label));
    card.appendChild(element("div", "value", statCardValue(item)));
    card.appendChild(element("div", "sub", item.sub));
    cards.appendChild(card);
  }

  const tables = $("jraw-stat-tables");
  tables.innerHTML = "";
  for (const table of stats.tables) {
    const block = element("section", "block");
    const head = element("div", "block-head");
    head.appendChild(element("h2", "", table.title));
    head.appendChild(element("span", "muted", table.note));
    block.appendChild(head);
    if (table.pie) {
      const wrap = element("div", "pie-wrap compact");
      const pie = element("div", "pie compact");
      const legend = element("div", "pie-legend");
      wrap.appendChild(pie);
      wrap.appendChild(legend);
      block.appendChild(wrap);
      // The largest slices by name; everything else is one "other" slice.
      renderPie(pie, legend, null, table.rows.slice(0, JRAW_PIE_SLICES), (bucket) => bucket.label, table.total, "No data yet.", false);
    }
    const grid = document.createElement("table");
    const headRow = document.createElement("tr");
    headRow.appendChild(element("th", "", "Name"));
    headRow.appendChild(element("th", "num", "Count"));
    headRow.appendChild(element("th", "num", "%"));
    const thead = document.createElement("thead");
    thead.appendChild(headRow);
    grid.appendChild(thead);
    const body = document.createElement("tbody");
    if (!table.rows.length) {
      const row = document.createElement("tr");
      const cell = element("td", "muted", "No data yet");
      cell.colSpan = 3;
      row.appendChild(cell);
      body.appendChild(row);
    }
    for (const bucket of table.rows) {
      const row = document.createElement("tr");
      const unknown = /\((unknown|no key|\d+ candidates)\)$/.test(bucket.label);
      row.appendChild(element("td", unknown ? "muted" : "", bucket.label));
      row.appendChild(element("td", "num", fmtNum(bucket.count)));
      row.appendChild(element("td", "num", fmtPercent(bucket.percent)));
      body.appendChild(row);
    }
    grid.appendChild(body);
    block.appendChild(grid);
    tables.appendChild(block);
  }
}

async function loadJrawStats(run) {
  const family = state.statsFamily;
  if (family === "adsb") {
    const adsb = await fetchJson(run, "/api/adsb/stats");
    renderIfChanged("jraw-stats", adsb, family, () => renderJrawStats(adsbStatsView(adsb)));
    return;
  }
  const stats = await fetchJson(run, `/api/jraw-stats?kind=${family === "mc" ? 1 : 2}`);
  renderIfChanged("jraw-stats", stats, family, () => renderJrawStats(stats));
}

/** Frame statuses that mean bad data (shown in red). */
const ADSB_BAD_STATUS = new Set(["crc", "not_adsb", "bad_batch"]);

/** /api/adsb/stats in the shape of the raw-feed stats view. */
function adsbStatsView(adsb) {
  const rows = (pairs) => {
    const total = pairs.reduce((sum, [, count]) => sum + count, 0);
    return {
      total,
      rows: pairs.map(([label, count]) => ({ label, count, percent: total ? (count * 100) / total : 0 })),
    };
  };
  const statuses = rows(adsb.statuses.map(([status, count]) => [ADSB_BAD_STATUS.has(status) ? `${status} (bad data)` : status, count]));
  const receivers = rows(adsb.gateways.map(([gateway, count]) => [gatewayLabel(gateway), count]));
  const last = adsb.last_frame_ms ? `last frame ${fmtAgo(adsb.last_frame_ms / 1000)}` : "no frames yet";
  return {
    cards: [
      { label: "Frames, last hour", value: adsb.frames_hour, sub: last },
      { label: "Frames, last 24 h", value: adsb.frames_day, sub: "every receiver, every copy" },
      { label: "Aircraft, last hour", value: adsb.aircraft_hour, sub: "distinct addresses" },
      { label: "Aircraft, last 24 h", value: adsb.aircraft_day, sub: "distinct addresses" },
    ],
    tables: [
      { title: "Frames by status", note: "last 24 h", pie: true, ...statuses },
      { title: "Frames by receiver", note: "last 24 h", pie: false, ...receivers },
    ],
  };
}

const EMERGENCY_SQUAWKS = new Set(["7500", "7600", "7700"]);

function fmtFeet(value) {
  return value == null ? "—" : `${fmtNum(value)} ft`;
}

function fmtKnots(value) {
  return value == null ? "—" : `${Math.round(value)} kt`;
}

function fmtDegrees(value) {
  return value == null ? "—" : `${Math.round(value)}°`;
}

function aircraftMatches(plane, search) {
  if (!search) return true;
  const text = `${plane.callsign || ""} ${plane.icao} ${plane.squawk || ""}`.toLowerCase();
  return text.includes(search);
}

async function loadAircraft(run) {
  const icao = state.aircraftIcao;
  const [aircraft, frames] = await Promise.all([
    fetchJson(run, `/api/adsb/aircraft?max_age=${state.aircraftMaxAge}`),
    fetchJson(run, `/api/adsb/frames?limit=150${icao ? `&icao=${icao}` : ""}`),
  ]);
  renderIfChanged("aircraft", aircraft, `${state.aircraftSearch}|${icao}`, () => renderAircraft(aircraft));
  renderIfChanged("aircraft-frames", frames, icao || "", () => renderAdsbFrames(frames));
}

function renderAircraft(aircraft) {
  const search = state.aircraftSearch.trim().toLowerCase();
  const shown = aircraft.filter((plane) => aircraftMatches(plane, search));
  const body = $("aircraft-list");
  body.innerHTML = "";
  const now = Date.now() / 1000;
  let bad = 0;
  for (const plane of shown) {
    const row = document.createElement("tr");
    row.className = "clickable";
    if (plane.icao === state.aircraftIcao) row.classList.add("selected");
    row.title = "Show this aircraft's frames";
    row.addEventListener("click", () => {
      state.aircraftIcao = state.aircraftIcao === plane.icao ? null : plane.icao;
      refreshActive(true);
    });
    row.appendChild(element("td", plane.callsign ? "" : "muted", plane.callsign || "—"));
    const icao = element("td", plane.non_icao ? "muted" : "", plane.icao);
    if (plane.non_icao) icao.title = "not an ICAO aircraft address (TIS-B or anonymous)";
    row.appendChild(icao);
    const emergency = (plane.squawk && EMERGENCY_SQUAWKS.has(plane.squawk)) || (plane.emergency ?? 0) > 0;
    const squawk = element("td", emergency ? "bad-value" : "", plane.squawk || "—");
    if (emergency) squawk.title = `emergency state ${plane.emergency ?? "?"}`;
    row.appendChild(squawk);
    const altitude = plane.on_ground ? "ground" : fmtFeet(plane.altitude_ft) + (plane.altitude_gnss ? " GNSS" : "");
    row.appendChild(element("td", "num", altitude));
    const speed = plane.ground_speed_kt ?? plane.airspeed_kt;
    const speedCell = element("td", "num", fmtKnots(speed));
    if (plane.ground_speed_kt == null && plane.airspeed_kt != null) {
      speedCell.title = plane.airspeed_true ? "true airspeed" : "indicated airspeed";
      speedCell.textContent += plane.airspeed_true ? " TAS" : " IAS";
    }
    row.appendChild(speedCell);
    row.appendChild(element("td", "num", fmtDegrees(plane.track_deg ?? plane.heading_deg)));
    row.appendChild(element("td", "num", plane.vertical_rate_fpm == null ? "—" : `${plane.vertical_rate_fpm > 0 ? "+" : ""}${fmtNum(plane.vertical_rate_fpm)}`));
    const position = element("td");
    if (plane.latitude != null && plane.longitude != null) {
      const implausible = plane.position_quality === "implausible";
      if (implausible) bad += 1;
      const text = `${plane.latitude.toFixed(4)}, ${plane.longitude.toFixed(4)}`;
      position.appendChild(element("span", implausible ? "bad-value" : "", text));
      const age = plane.position_at ? now - plane.position_at : 0;
      const note = `${plane.position_quality || "?"}${age > 60 ? `, ${fmtDuration(age)} old` : ""}`;
      position.appendChild(element("span", implausible ? "bad-value" : "muted", ` (${note})`));
      if (implausible) position.title = "decoded far from the receiver or after an impossible jump";
    } else {
      position.appendChild(element("span", "muted", "no position yet"));
    }
    row.appendChild(position);
    row.appendChild(element("td", "num", fmtNum(plane.messages)));
    row.appendChild(element("td", "num", plane.last_rssi == null ? "—" : `${plane.last_rssi} dBm`));
    row.appendChild(element("td", "", gatewayLabel(plane.last_gateway)));
    const seen = element("td", "", fmtAgo(plane.last_seen));
    seen.title = fmtTime(plane.last_seen);
    row.appendChild(seen);
    body.appendChild(row);
  }
  if (!shown.length) {
    const row = document.createElement("tr");
    const cell = element("td", "muted", aircraft.length ? "No aircraft match the search." : "No aircraft heard in this time. Is an OxiMesh node in SETADSB ON mode?");
    cell.colSpan = 12;
    row.appendChild(cell);
    body.appendChild(row);
  }
  $("aircraft-count").textContent = `${shown.length} of ${aircraft.length} aircraft`;
  const badLabel = $("aircraft-bad");
  badLabel.hidden = !bad;
  badLabel.textContent = `${bad} with an implausible position`;
}

function renderAdsbFrames(frames) {
  const icao = state.aircraftIcao;
  $("aircraft-frames-title").textContent = icao ? `Latest frames of ${icao}` : "Latest frames";
  $("aircraft-frames-all").hidden = !icao;
  const body = $("aircraft-frames");
  body.innerHTML = "";
  for (const frame of frames) {
    const row = document.createElement("tr");
    const seconds = frame.received_ms / 1000;
    const time = element("td", "", `${fmtClock(seconds)}.${String(frame.received_ms % 1000).padStart(3, "0")}`);
    time.title = fmtTime(seconds);
    row.appendChild(time);
    row.appendChild(element("td", "", gatewayLabel(frame.gateway) + (frame.source === "mqtt" ? " (MQTT)" : "")));
    row.appendChild(element("td", "num", frame.rssi == null ? "—" : `${frame.rssi} dBm`));
    const bad = ADSB_BAD_STATUS.has(frame.status);
    row.appendChild(element("td", bad ? "bad-value" : frame.status === "ok" ? "" : "muted", frame.status));
    row.appendChild(element("td", bad ? "bad-value" : "", frame.summary));
    row.appendChild(element("td", "mono", frame.hex));
    body.appendChild(row);
  }
  if (!frames.length) {
    const row = document.createElement("tr");
    const cell = element("td", "muted", "No ADS-B frames stored.");
    cell.colSpan = 6;
    row.appendChild(cell);
    body.appendChild(row);
  }
}

function showStatsFamily() {
  const meshtastic = state.statsFamily === "mt";
  $("stats-mt").hidden = !meshtastic;
  $("stats-jraw").hidden = meshtastic;
  for (const button of document.querySelectorAll("#stats-family button")) {
    const active = button.dataset.family === state.statsFamily;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
  }
}

function renderChannels(channels) {
  const list = $("channels-list");
  list.innerHTML = "";
  const total = channels.reduce((sum, channel) => sum + channel.count, 0);
  const lastHour = channels.reduce((sum, channel) => sum + Number(channel.packets_per_hour ?? 0), 0);
  $("channels-summary").textContent =
    `${channels.length} channels · ${fmtNum(total)} packets total · ${fmtNum(Math.round(lastHour))} in the last hour`;

  if (!channels.length) {
    list.appendChild(empty("No channel traffic yet."));
    return;
  }

  for (const channel of channels) {
    const card = element("div", "channel-card");
    const head = element("div", "channel-head");
    head.appendChild(element("span", "channel-name", channelLabel(channel.channel, channel.name)));
    const stats = element("div", "channel-stats");
    const stat = (label, value) => {
      const item = element("span");
      item.appendChild(element("b", "", value));
      item.appendChild(document.createTextNode(` ${label}`));
      stats.appendChild(item);
    };
    stat("packets", fmtNum(channel.count));
    stat("share", fmtPercent(channel.percent));
    stat("bytes", fmtBytes(channel.bytes));
    stat("pkts/h", fmtHourly(channel.packets_per_hour));
    stat("bytes/h", fmtBytes(channel.bytes_per_hour));
    head.appendChild(stats);
    card.appendChild(head);

    const details = document.createElement("details");
    const nodeCount = channel.node_count ?? channel.nodes.length;
    details.appendChild(element("summary", "", `Nodes (${fmtNum(nodeCount)})`));
    const nodeBody = element("div");
    details.appendChild(nodeBody);
    // The breakdown is fetched when the channel is opened.
    let nodesLoaded = false;
    details.addEventListener("toggle", async () => {
      if (!details.open || nodesLoaded) return;
      nodesLoaded = true;
      nodeBody.appendChild(empty("loading…"));
      try {
        const nodes = await getJson(`/api/channel-nodes?key=${encodeURIComponent(channel.key)}`);
        nodeBody.innerHTML = "";
        renderChannelNodes(nodeBody, nodes);
      } catch (error) {
        nodesLoaded = false;
        nodeBody.innerHTML = "";
        nodeBody.appendChild(empty(`could not load nodes: ${error.message}`));
      }
    });
    card.appendChild(details);
    list.appendChild(card);
  }
}

function renderChannelNodes(container, nodes) {
  if (!nodes.length) {
    container.appendChild(empty("No node traffic in this channel."));
    return;
  }
  const table = element("table");
  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  for (const [label, className] of [["Node", ""], ["Packets", "num"], ["%", "num"], ["Bytes", "num"]]) {
    headRow.appendChild(element("th", className, label));
  }
  thead.appendChild(headRow);
  table.appendChild(thead);
  const tbody = document.createElement("tbody");
  for (const node of nodes) {
    const row = document.createElement("tr");
    row.appendChild(element("td", "", node.name || shortId(node.num)));
    row.appendChild(element("td", "num", fmtNum(node.count)));
    row.appendChild(element("td", "num", fmtPercent(node.percent)));
    row.appendChild(element("td", "num", fmtBytes(node.bytes)));
    tbody.appendChild(row);
  }
  table.appendChild(tbody);
  container.appendChild(table);
}

function traceSnr(value) {
  return `${(Number(value) / 4).toFixed(1)} dB`;
}

function traceNodeUnknown(num) {
  return Number(num) === TRACE_UNKNOWN_NODE;
}

function traceNodeLabel(num) {
  if (traceNodeUnknown(num)) return "unknown";
  return state.nodeNames.get(Number(num)) || shortId(num);
}

/**
 * A traceroute reply travels target → requester, while its `route` and
 * `snr_towards` are ordered requester → target. Replies carry a request_id.
 */
function traceEndpoints(trace) {
  const isReply = Number(trace.request_id ?? 0) !== 0;
  return isReply
    ? { isReply, requester: trace.to_num, target: trace.from_num }
    : { isReply, requester: trace.from_num, target: trace.to_num };
}

/**
 * Collapse a hop that repeats the previous node, keeping every remaining link
 * paired with its own SNR entry (entry i belongs to the link into hop i + 1).
 * Unknown hops are distinct nodes and are never collapsed.
 */
function traceHops(start, route, end, snrs) {
  const all = end == null ? [start, ...route] : [start, ...route, end];
  const hops = [];
  all.forEach((node, index) => {
    const previous = hops.length ? hops[hops.length - 1].node : null;
    if (index > 0 && Number(node) === Number(previous) && !traceNodeUnknown(node)) return;
    hops.push({ node, snr: index > 0 && snrs ? snrs[index - 1] : null });
  });
  return hops;
}

/**
 * Where a route ends as far as the mux knows. It reached `end` only when our
 * receiver is that node; otherwise the receiver heard it on the way, and
 * nothing after the receiver has happened yet (or we cannot know it did).
 */
function traceRouteEnd(trace, end) {
  const receiver = nodeNumFromId(trace.receiver);
  if (receiver === Number(end)) return { node: end, reached: true };
  return { node: receiver, reached: false, goal: end };
}

/** `end` is a `traceRouteEnd` result, or a node the route surely reached. */
function renderTraceGraph(container, title, start, route, end, snrs) {
  const routeEnd = typeof end === "object" && end !== null ? end : { node: end, reached: true };
  const block = element("div");
  block.appendChild(element("div", "trace-graph-title", routeEnd.reached ? title : `${title} (so far)`));
  const graph = element("div", "trace-graph");
  const hops = traceHops(start, route, routeEnd.node, snrs);
  hops.forEach((hop, index) => {
    if (index > 0) {
      const link = element("div", "trace-link");
      link.appendChild(element("span", "arrow", "→"));
      if (hop.snr != null) {
        if (Number(hop.snr) === TRACE_UNKNOWN_SNR) {
          const unknown = element("span", "bad-value", "SNR ?");
          unknown.title = "SNR not reported for this hop";
          link.appendChild(unknown);
        } else {
          link.appendChild(element("span", "", traceSnr(hop.snr)));
        }
      }
      graph.appendChild(link);
    }
    const classes = ["trace-node"];
    const last = index === hops.length - 1;
    if (index === 0) classes.push("start");
    if (last && routeEnd.reached) classes.push("end");
    else if (last && routeEnd.node != null) classes.push("heard");
    const unknown = traceNodeUnknown(hop.node);
    if (unknown) classes.push("unknown");
    const box = element("div", classes.join(" "), traceNodeLabel(hop.node));
    box.title = unknown ? "hop did not identify itself (0xffffffff)" : shortId(hop.node);
    if (last && !routeEnd.reached && routeEnd.node != null) box.title += " · our receiver heard it here";
    graph.appendChild(box);
  });
  block.appendChild(graph);
  if (!routeEnd.reached) {
    const where = routeEnd.node != null ? `Heard by ${traceNodeLabel(routeEnd.node)} on its way` : "On its way";
    block.appendChild(element(
      "div",
      "trace-empty",
      `${where} to ${traceNodeLabel(routeEnd.goal)}. The rest of the route is not known.`,
    ));
  }
  container.appendChild(block);
}

function renderTraces(traces) {
  const list = $("traces-list");
  list.innerHTML = "";
  $("traces-count").textContent = `${traces.length} traces`;
  if (!traces.length) {
    list.appendChild(empty("No traceroutes recorded yet."));
    return;
  }

  for (const trace of traces) {
    const details = document.createElement("details");
    details.className = "trace";
    const summary = element("summary");
    const { isReply, requester, target } = traceEndpoints(trace);
    summary.appendChild(element("b", "", `${traceNodeLabel(requester)} → ${traceNodeLabel(target)}`));
    const kind = element("span", "", isReply ? "reply" : "request");
    kind.title = isReply
      ? "reply from the target: complete route"
      : "request overheard on its way to the target: route so far";
    summary.appendChild(kind);
    summary.appendChild(timeElement("span", "", trace.received_at));
    summary.appendChild(element("span", "", `direct ${trace.route.length} hop${trace.route.length === 1 ? "" : "s"}`));
    summary.appendChild(element("span", "", `back ${trace.route_back.length} hop${trace.route_back.length === 1 ? "" : "s"}`));
    if (trace.source) summary.appendChild(element("span", "", trace.source));
    if (trace.decrypted) summary.appendChild(decryptedTag());
    if (trace.receiver) {
      const receiver = element("span", "", gatewayLabel(trace.receiver));
      receiver.title = trace.receiver;
      summary.appendChild(receiver);
    }
    details.appendChild(summary);

    const graphs = element("div", "trace-graphs");
    // A reply carries the whole way there; the way back, and a request's way
    // there, only reach their end when our receiver is that end.
    renderTraceGraph(
      graphs,
      "Direct route",
      requester,
      trace.route,
      isReply ? target : traceRouteEnd(trace, target),
      trace.snr_towards,
    );
    const backEnd = isReply ? traceRouteEnd(trace, requester) : null;
    if (isReply && (trace.route_back.length || backEnd.node != null)) {
      renderTraceGraph(graphs, "Back route", target, trace.route_back, backEnd, trace.snr_back);
    } else {
      const emptyBack = element("div");
      emptyBack.appendChild(element("div", "trace-graph-title", "Back route"));
      emptyBack.appendChild(element("div", "trace-empty", "No back route in this traceroute."));
      graphs.appendChild(emptyBack);
    }
    details.appendChild(graphs);
    list.appendChild(details);
  }
}

/** Replace the node-name map; bumps the version only when a name changed. */
function setNodeNames(nodes) {
  const entries = nodes.map((node) => [Number(node.num), nodeLabel(node)]);
  const signature = JSON.stringify(entries);
  if (signature !== state.nodeNamesSignature) {
    state.nodeNames = new Map(entries);
    state.nodeNamesSignature = signature;
    state.nodeNamesVersion += 1;
  }
  state.nodeNamesAt = Date.now();
}

/** Node names change rarely: refetch at most every NODE_NAMES_MAX_AGE_MS. */
async function loadNodeNames(run) {
  if (state.nodeNamesAt && Date.now() - state.nodeNamesAt < NODE_NAMES_MAX_AGE_MS) return;
  setNodeNames(await fetchJson(run, "/api/node-names"));
}

async function loadTraces(run) {
  if (state.tracesFamily === "mc") {
    const entries = await fetchJson(run, "/api/meshcore-traces?limit=200");
    renderIfChanged("traces", entries, "mc", () => renderMeshCoreTraces(entries));
    return;
  }
  await loadNodeNames(run);
  const traces = await fetchJson(run, "/api/traceroutes?limit=200");
  renderIfChanged("traces", traces, `mt|${state.nodeNamesVersion}`, () => renderTraces(traces));
}

/** A MeshCore trace route as boxes, with the SNR each reached hop measured. */
function renderMeshCoreTraceGraph(container, entry, snrs) {
  const block = element("div");
  block.appendChild(element("div", "trace-graph-title", `Route · ${snrs.length} of ${entry.route.length} hops reached`));
  const graph = element("div", "trace-graph");
  const origin = element("div", "trace-node start", "origin");
  origin.title = "a TRACE does not name the node that sent it";
  graph.appendChild(origin);
  entry.route.forEach((hop, index) => {
    const reached = index < snrs.length;
    const link = element("div", "trace-link");
    link.appendChild(element("span", "arrow", "→"));
    link.appendChild(element("span", "", reached ? fmtSnr(snrs[index]) : "not yet"));
    if (reached) link.title = `SNR at which ${hop.names[0] || hop.hash} heard the previous hop`;
    graph.appendChild(link);
    const classes = ["trace-node"];
    if (index === entry.route.length - 1) classes.push("end");
    if (!reached) classes.push("pending");
    if (!hop.candidates) classes.push("unknown");
    const box = element("div", classes.join(" "));
    box.appendChild(hashMatchElement(hop));
    graph.appendChild(box);
  });
  block.appendChild(graph);
  container.appendChild(block);
}

function meshCoreCopyLine(copy, extra) {
  const line = element("div", "chat-path");
  line.appendChild(clockElement("span", "muted", copy.received_at));
  const gateway = element("span", "muted", ` · ${gatewayLabel(copy.gateway_id)} · SNR ${fmtSnr(copy.rx_snr)} · RSSI ${fmtRssi(copy.rx_rssi)}`);
  gateway.title = copy.gateway_id;
  line.appendChild(gateway);
  const diagnostics = rxDiagnosticsElement(copy);
  if (diagnostics) {
    line.appendChild(element("span", "muted", " · "));
    line.appendChild(diagnostics);
  }
  if (extra) {
    line.appendChild(textNode(" · "));
    line.appendChild(extra);
  }
  return line;
}

function renderMeshCoreTraces(entries) {
  const list = $("traces-list");
  list.innerHTML = "";
  const traces = entries.filter((entry) => entry.kind === "trace").length;
  $("traces-count").textContent = `${traces} traces · ${entries.length - traces} discovery rounds`;
  if (!entries.length) {
    list.appendChild(empty("No MeshCore TRACE or node discovery frames heard yet."));
    return;
  }
  for (const entry of entries) {
    const details = document.createElement("details");
    details.className = "trace";
    const summary = element("summary");
    if (entry.kind === "trace") {
      // The copy that got furthest shows how far the trace went.
      const furthest = entry.copies.reduce((best, copy) => (copy.snrs.length > best.snrs.length ? copy : best), entry.copies[0]);
      const names = entry.route.map((hop) => hop.names[0] || hop.hash).join(" → ");
      summary.appendChild(element("b", "", `Trace ${names || "(empty route)"}`));
      const reached = furthest.snrs.length;
      const progress = element("span", reached >= entry.route.length ? "" : "muted", `${reached}/${entry.route.length} hops`);
      progress.title = reached >= entry.route.length ? "the trace reached the end of its route" : "hops reached by the furthest copy heard";
      summary.appendChild(progress);
      summary.appendChild(element("span", "", `heard ${entry.copies.length}×`));
      summary.appendChild(element("span", "mono", `#${entry.tag}`));
      summary.appendChild(timeElement("span", "", entry.last_heard));
      details.appendChild(summary);
      const body = element("div", "trace-graphs");
      renderMeshCoreTraceGraph(body, entry, furthest.snrs);
      const copies = element("div");
      copies.appendChild(element("div", "trace-graph-title", "Copies heard"));
      for (const copy of entry.copies) {
        const hops = element("span", "");
        hops.appendChild(textNode(`${copy.snrs.length} hop${copy.snrs.length === 1 ? "" : "s"} · from `));
        hops.appendChild(lastHopElement(copy.last_hop));
        copies.appendChild(meshCoreCopyLine(copy, hops));
      }
      body.appendChild(copies);
      details.appendChild(body);
    } else {
      summary.appendChild(element("b", "", `Node discovery · ${entry.responses.length} answer${entry.responses.length === 1 ? "" : "s"}`));
      const request = element("span", entry.requests.length ? "" : "muted", entry.requests.length ? "request heard" : "request not heard");
      request.title = entry.requests.length
        ? "the zero-hop request itself was heard"
        : "only the answers were heard; the requester is out of range of our gateways";
      summary.appendChild(request);
      summary.appendChild(element("span", "mono", `#${entry.tag}`));
      summary.appendChild(timeElement("span", "", entry.last_heard));
      details.appendChild(summary);
      const body = element("div", "trace-graphs");
      if (entry.responses.length) {
        const table = element("table", "detail-table");
        const head = document.createElement("tr");
        for (const [label, className] of [["Heard", ""], ["Answering node", ""], ["Type", ""], ["Heard requester at", "num"], ["We heard it at", "num"], ["RSSI", "num"], ["Δf", "num"], ["CR", "num"], ["SF", ""], ["Gateway", ""]]) {
          head.appendChild(element("th", className, label));
        }
        const thead = document.createElement("thead");
        thead.appendChild(head);
        table.appendChild(thead);
        const tbody = document.createElement("tbody");
        for (const answer of entry.responses) {
          const row = document.createElement("tr");
          row.appendChild(clockElement("td", "clock-time", answer.received_at));
          const node = element("td");
          if (answer.node) node.appendChild(hashMatchElement(answer.node));
          else node.appendChild(element("span", "bad-value", "no key in answer"));
          if (answer.prefix_only) node.appendChild(element("span", "muted", " (key prefix)"));
          row.appendChild(node);
          row.appendChild(element("td", "", meshCoreNodeTypeLabel(answer.node_type)));
          row.appendChild(element("td", "num", fmtSnr(answer.snr_at_node)));
          row.appendChild(element("td", "num", fmtSnr(answer.rx_snr)));
          row.appendChild(element("td", "num", fmtRssi(answer.rx_rssi)));
          for (const td of rxDiagnosticsCells(answer)) row.appendChild(td);
          const gateway = element("td", "", gatewayLabel(answer.gateway_id));
          gateway.title = answer.gateway_id;
          row.appendChild(gateway);
          tbody.appendChild(row);
        }
        table.appendChild(tbody);
        body.appendChild(table);
      } else {
        body.appendChild(element("div", "trace-empty", "No answers heard."));
      }
      for (const heard of entry.requests) {
        body.appendChild(meshCoreCopyLine(heard, element("span", "", "request")));
      }
      details.appendChild(body);
    }
    list.appendChild(details);
  }
}

function renderSources(sources, telemetry = []) {
  const list = $("sources-list");
  list.innerHTML = "";
  $("sources-count").textContent = `${sources.length} sources`;
  if (!sources.length) {
    list.appendChild(empty("No sources configured."));
    return;
  }

  for (const source of sources) {
    const node = source.node;
    const card = element("div", "source-card");

    const badge = element("div", "node-badge");
    badge.textContent = node?.short_name || (source.kind === "mqtt" ? "MQ" : source.kind === "udp" ? "UDP" : "PHY");
    badge.style.background = node?.color || "#45475a";
    badge.style.color = contrastText(node?.color);

    const details = element("div", "node-details");
    const title = element("div", "node-title");
    const titleText = node?.long_name || source.name;
    title.appendChild(element("strong", "", titleText));
    if (node?.short_name) title.appendChild(element("span", "muted", `(${node.short_name})`));
    if (node?.node_num) title.appendChild(element("span", "mono", shortId(node.node_num)));
    if (source.name !== titleText) title.appendChild(element("span", "muted", source.name));
    details.appendChild(title);

    const meta = element("div", "node-meta");
    details.appendChild(meta);
    const add = (label, value) => {
      if (value === null || value === undefined || value === "" || value === "unknown") return;
      const item = element("span");
      item.appendChild(element("b", "", `${label}: `));
      item.appendChild(value instanceof Node ? value : textNode(value));
      meta.appendChild(item);
    };
    add("Kind", source.kind.toUpperCase());
    add("Endpoint", source.endpoint);
    add("Virtual endpoint", source.virtual_endpoint);
    const status = element(
      "span",
      `pill ${source.connected ? "ok" : "off"}`,
      source.connected ? "connected" : "offline",
    );
    meta.appendChild(status);
    add("Details", source.details);
    if (node) {
      add("Firmware", node.firmware_version);
      if (node.lora) add("LoRa", node.lora.summary);
      if (node.lora) add("Region", node.lora.region);
      add("Hardware", node.hw_model);
      add("PlatformIO", node.pio_env);
    }
    if (source.topics && source.topics.length) add("Topics", source.topics.join(", "));
    const reported = node?.node_num != null && telemetry.find((item) => item.node_num === node.node_num);
    if (reported) details.appendChild(sourceTelemetryLine(reported));

    if (source.kind === "physical") {
      const clients = Array.isArray(source.clients) ? source.clients : [];
      const block = document.createElement("details");
      block.className = "source-direct";
      block.appendChild(element("summary", "", `Clients (${clients.length})`));
      const body = element("div");
      if (clients.length) body.appendChild(renderClients(clients));
      else body.appendChild(empty("No clients connected."));
      block.appendChild(body);
      details.appendChild(block);
    }

    if (source.kind === "physical" && source.receiver) {
      const relays = document.createElement("details");
      relays.className = "source-direct";
      relays.appendChild(element("summary", "", "Relay stats"));
      const relayBody = element("div");
      relays.appendChild(relayBody);
      let relaysLoaded = false;
      relays.addEventListener("toggle", async () => {
        if (!relays.open || relaysLoaded) return;
        relaysLoaded = true;
        relayBody.appendChild(empty("loading…"));
        try {
          const receiver = encodeURIComponent(source.receiver);
          const [stats, directNodes, series] = await Promise.all([
            getJson(`/api/relay-stats?receiver=${receiver}&limit=100`),
            getJson(`/api/direct-nodes?receiver=${receiver}&limit=100`).catch(() => []),
            getJson(`/api/relay-series?receiver=${receiver}&limit=2000`).catch(() => []),
          ]);
          relayBody.innerHTML = "";
          relayBody.appendChild(renderRelayStats(stats, meshtasticRelays(directNodes), series));
        } catch (error) {
          relayBody.innerHTML = "";
          relayBody.appendChild(empty(`could not load relay stats: ${error.message}`));
        }
      });
      details.appendChild(relays);

      if (state.meshCoreGateways.includes(source.receiver)) {
        const lastHops = document.createElement("details");
        lastHops.className = "source-direct";
        lastHops.appendChild(element("summary", "", "MeshCore last hops"));
        const lastHopBody = element("div");
        lastHops.appendChild(lastHopBody);
        let lastHopsLoaded = false;
        lastHops.addEventListener("toggle", async () => {
          if (!lastHops.open || lastHopsLoaded) return;
          lastHopsLoaded = true;
          lastHopBody.appendChild(empty("loading…"));
          try {
            const gateway = encodeURIComponent(source.receiver);
            const data = await getJson(`/api/meshcore-relays?gateway=${gateway}&limit=100`);
            lastHopBody.innerHTML = "";
            lastHopBody.appendChild(renderMeshCoreRelays(data));
          } catch (error) {
            lastHopBody.innerHTML = "";
            lastHopBody.appendChild(empty(`could not load MeshCore last hops: ${error.message}`));
          }
        });
        details.appendChild(lastHops);
      }

      const direct = document.createElement("details");
      direct.className = "source-direct";
      direct.appendChild(element("summary", "", "Direct nodes (zero hop)"));
      const directBody = element("div");
      direct.appendChild(directBody);
      let loaded = false;
      direct.addEventListener("toggle", async () => {
        if (!direct.open || loaded) return;
        loaded = true;
        directBody.appendChild(empty("loading…"));
        try {
          const query = `receiver=${encodeURIComponent(source.receiver)}&limit=200`;
          const nodes = await getJson(`/api/direct-nodes?${query}`);
          renderDirectNodes(directBody, nodes);
        } catch (error) {
          directBody.innerHTML = "";
          directBody.appendChild(empty(`could not load direct nodes: ${error.message}`));
        }
      });
      details.appendChild(direct);
    }

    if (source.kind === "mqtt") {
      const localGateways = source.gateways || [];
      const gateways = document.createElement("details");
      gateways.className = "source-direct";
      const summary = element("summary", "", `Gateways (${localGateways.length})`);
      gateways.appendChild(summary);
      const gatewayBody = element("div");
      gateways.appendChild(gatewayBody);
      const renderGateways = (list) => {
        gatewayBody.innerHTML = "";
        if (list.length) {
          gatewayBody.appendChild(renderMqttGateways(list));
        } else {
          gatewayBody.appendChild(empty("No MQTT gateways seen yet."));
        }
        summary.textContent = `Gateways (${list.length})`;
      };
      if (localGateways.length) {
        renderGateways(localGateways);
      }
      let loaded = false;
      gateways.addEventListener("toggle", async () => {
        if (!gateways.open || loaded) return;
        loaded = true;
        if (!localGateways.length) {
          gatewayBody.innerHTML = "";
          gatewayBody.appendChild(empty("loading…"));
        }
        try {
          const remote = await getJson("/api/mqtt-gateways?limit=500");
          renderGateways(mergeMqttGateways(localGateways, remote));
        } catch (error) {
          gatewayBody.innerHTML = "";
          gatewayBody.appendChild(empty(`could not load MQTT gateways: ${error.message}`));
        }
      });
      details.appendChild(gateways);
    }

    card.appendChild(badge);
    card.appendChild(details);
    list.appendChild(card);
  }
}

function mergeMqttGateways(localGateways, remoteGateways) {
  const merged = new Map();
  for (const gateway of localGateways) {
    const key =
      gateway.receiver ||
      (gateway.node?.node_num != null ? shortId(gateway.node.node_num) : gateway.name);
    if (key) merged.set(key, { ...gateway });
  }
  for (const gateway of remoteGateways) {
    const key = gateway.receiver;
    if (!key) continue;
    const node = {
      node_num: gateway.num,
      long_name: gateway.long_name,
      short_name: gateway.short_name,
      hardware: gateway.hardware,
      color:
        gateway.num == null
          ? undefined
          : `#${(Number(gateway.num) & 0xffffff).toString(16).padStart(6, "0")}`,
    };
    const details =
      gateway.packets == null
        ? ""
        : `${fmtNum(gateway.packets)} MQTT packet${gateway.packets === 1 ? "" : "s"} · ${fmtAgo(gateway.last_heard)}`;
    const existing = merged.get(key);
    if (existing) {
      const combinedDetails =
        existing.details && details ? `${existing.details} · ${details}` : existing.details || details;
      merged.set(key, {
        ...existing,
        node: existing.node || node,
        packets: gateway.packets,
        last_heard: gateway.last_heard,
        details: combinedDetails,
      });
    } else {
      merged.set(key, {
        name: gateway.long_name || gateway.short_name || key,
        receiver: key,
        node,
        connected: null,
        packets: gateway.packets,
        last_heard: gateway.last_heard,
        details,
      });
    }
  }
  return [...merged.values()].sort((left, right) => {
    const byPackets = Number(right.packets ?? 0) - Number(left.packets ?? 0);
    if (byPackets !== 0) return byPackets;
    return gatewayDisplayName(left).localeCompare(gatewayDisplayName(right));
  });
}

function gatewayDisplayName(gateway) {
  return gateway.node?.long_name || gateway.name || gateway.receiver || "unknown";
}

function renderMqttGateways(gateways) {
  const table = element("table", "detail-table");
  const thead = document.createElement("thead");
  const head = document.createElement("tr");
  for (const [label, className] of [["Gateway", ""], ["Status", ""], ["Details", ""]]) {
    head.appendChild(element("th", className, label));
  }
  thead.appendChild(head);
  table.appendChild(thead);
  const tbody = document.createElement("tbody");
  for (const gateway of gateways) {
    const row = document.createElement("tr");
    const nameCell = element("td", "", gatewayDisplayName(gateway));
    if (gateway.receiver) nameCell.title = gateway.receiver;
    row.appendChild(nameCell);
    const status = element("td");
    const connected = gateway.connected === true;
    const offline = gateway.connected === false;
    status.appendChild(
      element(
        "span",
        `pill ${connected ? "ok" : offline ? "off" : "warn"}`,
        connected ? "connected" : offline ? "offline" : "seen",
      ),
    );
    row.appendChild(status);
    row.appendChild(element("td", "muted", gateway.details || "—"));
    tbody.appendChild(row);
  }
  table.appendChild(tbody);
  return table;
}

function fmtFreqError(value) {
  return value == null ? "—" : `${fmtOneDecimal(value)} Hz`;
}

const RELAY_METRICS = [
  { key: "rssi", label: "RSSI", color: "var(--blue)", format: (value) => fmtRssi(value) },
  { key: "snr", label: "SNR", color: "var(--green)", format: (value) => fmtSnr(value) },
  { key: "frequency_error", label: "Δf", color: "var(--yellow)", format: fmtFreqError, centerZero: true },
];

const SIGNAL_METRICS = [
  { key: "rx_rssi", label: "RSSI", color: "var(--blue)", format: (value) => fmtRssi(value) },
  { key: "rx_snr", label: "SNR", color: "var(--green)", format: (value) => fmtSnr(value) },
  { key: "rx_frequency_error", label: "Δf", color: "var(--yellow)", format: fmtFreqError, centerZero: true },
];

function directNodeLabel(node) {
  return node.long_name || node.short_name || node.node_id || shortId(node.num);
}

function relayMatches(relay, directNodes) {
  const byte = Number(relay.relay_node) & 0xff;
  return directNodes.filter((node) => (Number(node.num) & 0xff) === byte);
}

/**
 * How a relay row is named and keyed. Meshtastic relays are the last byte of
 * a node number; MeshCore last hops are path hashes (or the sender itself).
 */
function meshtasticRelays(directNodes) {
  return {
    title: "Relay",
    countLabel: "Packets",
    id: (relay) => relayId(relay.relay_node) || "0x00",
    names: (relay) => relayMatches(relay, directNodes).map(directNodeLabel).join(", "),
    count: (relay) => relay.packets,
    key: (relay) => String(Number(relay.relay_node)),
    sampleKey: (sample) => String(Number(sample.relay_node)),
  };
}

function meshCoreRelays() {
  return {
    title: "Last hop",
    countLabel: "Frames",
    id: (relay) => relay.node.hash,
    names: (relay) => {
      const more = relay.node.candidates - relay.node.names.length;
      const names = `${relay.node.names.join(" | ")}${more > 0 ? ` +${more}` : ""}`;
      return relay.via === "sender" ? `${names || "unknown"} (sender, no repeater)` : names;
    },
    count: (relay) => relay.frames,
    key: (relay) => relay.key,
    sampleKey: (sample) => sample.key,
  };
}

function relayLabel(relay, describe) {
  const names = describe.names(relay);
  return names ? `${describe.id(relay)} ${names}` : describe.id(relay);
}

function relayMetricValue(metric, relay, field) {
  const stats = relay[metric.key];
  return stats && stats.count ? metric.format(stats[field]) : "—";
}

function renderRelayTable(stats, describe) {
  const table = element("table", "detail-table relay-table");
  const thead = document.createElement("thead");
  const head = document.createElement("tr");
  for (const [label, className] of [
    [describe.title, ""], [describe.countLabel, "num"], ["Metric", ""],
    ["Avg", "num"], ["Min", "num"], ["Max", "num"], ["σ", "num"],
  ]) {
    head.appendChild(element("th", className, label));
  }
  thead.appendChild(head);
  table.appendChild(thead);
  const tbody = document.createElement("tbody");
  for (const relay of stats) {
    RELAY_METRICS.forEach((metric, index) => {
      const row = document.createElement("tr");
      if (index === 0) {
        const relayCell = element("td");
        relayCell.rowSpan = RELAY_METRICS.length;
        relayCell.appendChild(element("span", "mono", describe.id(relay)));
        const names = describe.names(relay);
        relayCell.appendChild(element("div", names ? "relay-candidates" : "relay-candidates muted", names || "unknown"));
        row.appendChild(relayCell);
        const packetCell = element("td", "num", fmtNum(describe.count(relay)));
        packetCell.rowSpan = RELAY_METRICS.length;
        row.appendChild(packetCell);
      }
      const metricCell = element("td", "relay-metric", metric.label);
      metricCell.style.color = metric.color;
      row.appendChild(metricCell);
      for (const field of ["avg", "min", "max", "stddev"]) {
        row.appendChild(element("td", "num", relayMetricValue(metric, relay, field)));
      }
      tbody.appendChild(row);
    });
  }
  table.appendChild(tbody);
  return table;
}

function renderRelayChart(stats, metric, describe) {
  const data = stats.filter((relay) => relay[metric.key] && relay[metric.key].count);
  if (!data.length) return null;
  let globalMin = Math.min(...data.map((relay) => Number(relay[metric.key].min)));
  let globalMax = Math.max(...data.map((relay) => Number(relay[metric.key].max)));
  let clipped = false;
  if (metric.centerZero) {
    const values = data
      .flatMap((relay) => [relay[metric.key].min, relay[metric.key].max])
      .filter((value) => value != null)
      .map((value) => Math.abs(Number(value)));
    const bound = Math.max(1, percentile(values, 0.9));
    clipped = values.some((value) => value > bound);
    globalMin = -bound;
    globalMax = bound;
  } else if (globalMin === globalMax) {
    globalMin -= 1;
    globalMax += 1;
  }
  const range = globalMax - globalMin;
  const block = element("div", "relay-chart");
  block.appendChild(
    element(
      "div",
      "relay-chart-title",
      `${metric.label} · ${metric.format(globalMin)} … ${metric.format(globalMax)}${clipped ? " · clipped" : ""}`,
    ),
  );
  for (const relay of data) {
    const statsForMetric = relay[metric.key];
    const row = element("div", "relay-chart-row");
    const label = element("span", "relay-chart-label", relayLabel(relay, describe));
    label.title = relayLabel(relay, describe);
    row.appendChild(label);
    const track = element("div", "relay-range-track");
    const minPct = Math.max(0, Math.min(100, ((Number(statsForMetric.min) - globalMin) / range) * 100));
    const maxPct = Math.max(0, Math.min(100, ((Number(statsForMetric.max) - globalMin) / range) * 100));
    const avgPct = Math.max(0, Math.min(100, ((Number(statsForMetric.avg) - globalMin) / range) * 100));
    const fill = element("div", "relay-range-fill");
    fill.style.left = `${minPct}%`;
    fill.style.width = `${Math.max(2, maxPct - minPct)}%`;
    fill.style.background = metric.color;
    track.appendChild(fill);
    const marker = element("div", "relay-range-marker");
    marker.style.left = `${avgPct}%`;
    track.appendChild(marker);
    track.title = `min ${metric.format(statsForMetric.min)} · max ${metric.format(statsForMetric.max)} · avg ${metric.format(statsForMetric.avg)} · σ ${metric.format(statsForMetric.stddev)}`;
    row.appendChild(track);
    row.appendChild(element("span", "num", metric.format(statsForMetric.avg)));
    block.appendChild(row);
  }
  const legend = element("div", "relay-chart-legend");
  const rangeSwatch = element("span", "relay-legend-swatch range");
  rangeSwatch.style.background = metric.color;
  legend.appendChild(rangeSwatch);
  legend.appendChild(element("span", "", "min–max"));
  legend.appendChild(element("span", "relay-legend-swatch marker"));
  legend.appendChild(element("span", "", "average"));
  block.appendChild(legend);
  return block;
}

function renderRelayTimelines(series, stats, describe) {
  if (!series || !series.length) return null;
  const groups = new Map();
  for (const sample of series) {
    const key = describe.sampleKey(sample);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(sample);
  }
  if (!groups.size) return null;
  const wrap = element("div", "relay-timelines");
  wrap.appendChild(element("div", "relay-chart-title", "Relay timelines"));
  for (const relay of stats) {
    const samples = groups.get(describe.key(relay));
    if (!samples || !samples.length) continue;
    samples.sort((left, right) => left.received_at - right.received_at);
    const details = document.createElement("details");
    details.className = "relay-timeline";
    details.appendChild(element("summary", "", `${relayLabel(relay, describe)} · ${samples.length} samples`));
    const metrics = SIGNAL_METRICS.map((metric) => ({ ...metric }));
    const svg = svgElement("svg", { class: "signal-chart", viewBox: "0 0 520 150" });
    metrics.forEach((metric, index) => {
      renderSignalTrack(svg, samples, metric, metric.label, metric.color, 8 + index * 50);
    });
    details.appendChild(svg);
    const legend = renderSignalLegend(samples, metrics);
    if (legend.childElementCount) details.appendChild(legend);
    wrap.appendChild(details);
  }
  return wrap;
}

function renderRelayStats(stats, describe, series, emptyText = "No relay observations for this source.") {
  if (!stats.length) return empty(emptyText);
  const wrap = element("div", "relay-stats");
  wrap.appendChild(renderRelayTable(stats, describe));
  const charts = element("div", "relay-charts");
  for (const metric of RELAY_METRICS) {
    const chart = renderRelayChart(stats, metric, describe);
    if (chart) charts.appendChild(chart);
  }
  if (charts.childElementCount) wrap.appendChild(charts);
  const timelines = renderRelayTimelines(series, stats, describe);
  if (timelines) wrap.appendChild(timelines);
  return wrap;
}

/** MeshCore last-hop statistics of one gateway. */
function renderMeshCoreRelays(data) {
  const wrap = element("div");
  const since = data.since ? ` since ${fmtTime(data.since)}` : "";
  const note = element(
    "p",
    "muted relay-note",
    `Newest ${fmtNum(data.frames)} MeshCore frames${since}. The last hop is the final repeater of a flood path, or the sender when no repeater relayed it.`,
  );
  wrap.appendChild(note);
  if (data.unattributed) {
    const skipped = element(
      "p",
      "muted relay-note",
      `${fmtNum(data.unattributed)} frames do not say who sent them last (direct routes drop each hop from their path; zero-hop group text carries no sender) and are not counted below.`,
    );
    wrap.appendChild(skipped);
  }
  wrap.appendChild(renderRelayStats(data.relays, meshCoreRelays(), data.series, "No MeshCore frames from this gateway."));
  return wrap;
}

function renderClients(clients) {
  const table = element("table", "detail-table");
  const thead = document.createElement("thead");
  const head = document.createElement("tr");
  for (const [label, className] of [["Client", ""], ["Connected", ""], ["Idle", ""], ["RX", "num"], ["TX", "num"]]) {
    head.appendChild(element("th", className, label));
  }
  thead.appendChild(head);
  table.appendChild(thead);
  const tbody = document.createElement("tbody");
  for (const client of clients) {
    const row = document.createElement("tr");
    const peer = element("td", "mono", client.peer);
    peer.title = `client #${client.id}`;
    row.appendChild(peer);
    row.appendChild(element("td", "", fmtDuration(client.connected_secs)));
    row.appendChild(element("td", "", fmtDuration(client.idle_secs)));
    row.appendChild(
      element("td", "num", `${fmtBytes(client.rx_bytes)} · ${fmtNum(client.rx_frames)} frames`),
    );
    row.appendChild(
      element("td", "num", `${fmtBytes(client.tx_bytes)} · ${fmtNum(client.tx_frames)} frames`),
    );
    tbody.appendChild(row);
  }
  table.appendChild(tbody);
  return table;
}

function renderDirectNodes(container, nodes) {
  container.innerHTML = "";
  if (!nodes.length) {
    container.appendChild(empty("No direct nodes heard by this source."));
    return;
  }
  const table = element("table", "detail-table");
  const thead = document.createElement("thead");
  const head = document.createElement("tr");
  for (const [label, className] of [["Node", ""], ["Hardware", ""], ["SNR", "num"], ["RSSI", "num"], ["Packets", "num"], ["Last heard", ""]]) {
    head.appendChild(element("th", className, label));
  }
  thead.appendChild(head);
  table.appendChild(thead);
  const tbody = document.createElement("tbody");
  for (const node of nodes) {
    const row = document.createElement("tr");
    row.appendChild(element("td", "", node.long_name || node.short_name || node.node_id || shortId(node.num)));
    row.appendChild(element("td", "muted", node.hardware || "—"));
    row.appendChild(element("td", "num", fmtSnr(node.snr)));
    row.appendChild(element("td", "num", fmtRssi(node.rssi)));
    row.appendChild(element("td", "num", fmtNum(node.packets)));
    row.appendChild(timeElement("td", "", node.last_heard));
    tbody.appendChild(row);
  }
  table.appendChild(tbody);
  container.appendChild(table);
}

function renderMessages(messages) {
  const list = $("chat-list");
  list.innerHTML = "";
  $("chat-count").textContent = `${messages.length} shown`;
  if (!messages.length) {
    list.appendChild(empty("No messages yet."));
    return;
  }
  for (const message of messages) {
    const card = element("div", "message");
    const head = element("div", "head");
    const meshCore = message.network === "meshcore";
    head.appendChild(element("span", "sender", message.sender || (meshCore ? "unknown sender" : shortId(message.from_num))));
    head.appendChild(element("span", "chan", channelLabel(message.channel, message.channel_name)));
    // The server receive time orders the list; rx_time is the radio's own clock.
    head.appendChild(timeElement("span", "time", message.received_at || message.rx_time));
    card.appendChild(head);
    card.appendChild(element("div", "text", message.text));

    const meta = element("div", "meta");
    meta.appendChild(element("span", "", `SNR ${fmtSnr(message.rx_snr)}`));
    meta.appendChild(element("span", "", `RSSI ${fmtRssi(message.rx_rssi)}`));
    if (message.rx_frequency_error != null) {
      meta.appendChild(element("span", "", `Δf ${Math.round(Number(message.rx_frequency_error))} Hz`));
    }
    if (message.rx_coding_rate != null) {
      meta.appendChild(element("span", "", `CR ${Number(message.rx_coding_rate) + 4}`));
    }
    if (message.rx_sf_tier != null) meta.appendChild(sfTierElement("span", "", message.rx_sf_tier));
    if (message.region_code != null) {
      const region = element("span", "region-tag");
      region.appendChild(textNode("region "));
      region.appendChild(meshCoreRegionElement(message));
      meta.appendChild(region);
    }
    if (meshCore) {
      // MeshCore has no hop limit: the path length is the number of hops used.
      if (message.hop_start != null) meta.appendChild(element("span", "", `hops ${message.hop_start}`));
      const sentProblem = message.sent_at == null ? null : rxTimeProblem(message.sent_at, message.received_at);
      if (sentProblem) meta.appendChild(element("span", "bad-value", `sender clock ${fmtTime(message.sent_at)} · ${sentProblem}`));
    } else {
      const messageHops = hopsInfo(message.hop_start, message.hop_limit);
      if (messageHops) meta.appendChild(hopsElement("span", "", messageHops, "hops "));
    }
    const rxProblem = rxTimeProblem(message.rx_time, message.received_at);
    if (rxProblem) {
      meta.appendChild(element("span", "bad-value", `rx time ${fmtTime(message.rx_time)} · ${rxProblem}`));
    }
    if (message.relay_node) meta.appendChild(element("span", "", `relay ${relayId(message.relay_node)}`));
    if (message.source === "mqtt") meta.appendChild(element("span", "", "source MQTT"));
    if (message.source === "udp") meta.appendChild(element("span", "", "source UDP"));
    if (message.source === "client") meta.appendChild(element("span", "", "source client"));
    if (message.via_mqtt) meta.appendChild(element("span", "", "via MQTT"));
    if (message.decrypted) meta.appendChild(decryptedTag());
    if (message.reception_count > 0) {
      const best = message.best_snr == null ? "" : ` · best ${fmtSnr(message.best_snr)}`;
      meta.appendChild(
        element(
          "span",
          "",
          `heard ${message.reception_count} time${message.reception_count === 1 ? "" : "s"} · ${message.gateway_count} gateway${message.gateway_count === 1 ? "" : "s"}${best}`,
        ),
      );
    }
    card.appendChild(meta);

    // The path the MeshCore frame took: the first copy heard inline, every
    // copy (a flood arrives over several paths) in an expandable list.
    const heard = message.meshcore_receptions || [];
    if (heard.length) {
      const line = element("div", "chat-path");
      line.appendChild(element("span", "muted", "path "));
      line.appendChild(meshCorePathElement(heard[0]));
      card.appendChild(line);
    }
    if (heard.length > 1) {
      const details = document.createElement("details");
      details.className = "receptions";
      details.appendChild(element("summary", "", `MeshCore: heard ${heard.length} times over ${new Set(heard.map((copy) => copy.path.map((hop) => hop.hash).join(">"))).size} paths`));
      const container = element("div", "reception-list");
      for (const copy of heard) {
        const row = element("div", "chat-path");
        row.appendChild(timeElement("span", "muted", copy.received_at));
        row.appendChild(element("span", "muted", ` · ${gatewayLabel(copy.gateway_id)} · SNR ${fmtSnr(copy.rx_snr)} · RSSI ${fmtRssi(copy.rx_rssi)} · `));
        const diagnostics = rxDiagnosticsElement(copy);
        if (diagnostics) {
          row.appendChild(diagnostics);
          row.appendChild(element("span", "muted", " · "));
        }
        row.appendChild(meshCorePathElement(copy));
        container.appendChild(row);
      }
      details.appendChild(container);
      card.appendChild(details);
    }

    // Per-reception details exist for Meshtastic packets only.
    if (message.reception_count > 0 && !meshCore) {
      const details = document.createElement("details");
      details.className = "receptions";
      details.appendChild(
        element(
          "summary",
          "",
          `heard ${message.reception_count} time${message.reception_count === 1 ? "" : "s"} by ${message.gateway_count} gateway${message.gateway_count === 1 ? "" : "s"}`,
        ),
      );
      const container = element("div", "reception-list");
      details.appendChild(container);
      let loaded = false;
      details.addEventListener("toggle", async () => {
        if (!details.open || loaded) return;
        loaded = true;
        container.appendChild(empty("loading…"));
        try {
          const query = `from_num=${encodeURIComponent(message.from_num)}&packet_id=${encodeURIComponent(message.packet_id)}`;
          const receptions = await getJson(`/api/receptions?${query}`);
          renderReceptions(container, receptions);
        } catch (error) {
          container.innerHTML = "";
          container.appendChild(empty(`could not load receptions: ${error.message}`));
        }
      });
      card.appendChild(details);
    }

    list.appendChild(card);
  }
}

function renderReceptions(container, receptions) {
  container.innerHTML = "";
  if (!receptions.length) {
    container.appendChild(empty("No reception records."));
    return;
  }
  for (const reception of receptions) {
    const row = element("div", "reception");
    const head = element("div", "reception-head");
    const receiver = element("span", "", gatewayLabel(reception.receiver));
    if (reception.receiver) receiver.title = reception.receiver;
    head.appendChild(receiver);
    head.appendChild(element("span", "muted", reception.source));
    if (reception.decrypted) head.appendChild(decryptedTag());
    head.appendChild(timeElement("span", "time", reception.received_at));
    row.appendChild(head);

    const meta = element("div", "reception-meta");
    meta.appendChild(element("span", "", channelLabel(reception.channel, reception.channel_name)));
    meta.appendChild(element("span", "", `SNR ${fmtSnr(reception.rx_snr)}`));
    meta.appendChild(element("span", "", `RSSI ${fmtRssi(reception.rx_rssi)}`));
    if (reception.rx_frequency_error != null) {
      meta.appendChild(element("span", "", `Δf ${Math.round(Number(reception.rx_frequency_error))} Hz`));
    }
    if (reception.rx_coding_rate != null) {
      meta.appendChild(element("span", "", `CR ${Number(reception.rx_coding_rate) + 4}`));
    }
    if (reception.rx_sf_tier != null) meta.appendChild(sfTierElement("span", "", reception.rx_sf_tier));
    const receptionHops = hopsInfo(reception.hop_start, reception.hop_limit);
    if (receptionHops) meta.appendChild(hopsElement("span", "", receptionHops, "hops "));
    if (reception.relay_node) meta.appendChild(element("span", "", `relay ${relayId(reception.relay_node)}`));
    row.appendChild(meta);
    container.appendChild(row);
  }
}

/**
 * Make `select` show `options` ([{ value, label }]) after an "all" entry.
 * The DOM is only touched where something differs, so a poll never closes or
 * resets a dropdown the user has open. A selected value that is no longer
 * offered stays visible instead of silently blanking the control.
 */
function syncSelect(select, allLabel, options, current) {
  const wanted = [{ value: "", label: allLabel }, ...options.map((option) => ({
    value: String(option.value),
    label: clean(option.label),
  }))];
  if (current !== "" && !wanted.some((option) => option.value === current)) {
    wanted.push({ value: current, label: `${clean(current)} (no longer present)` });
  }
  const existing = select.options;
  let sameValues = existing.length === wanted.length;
  for (let index = 0; sameValues && index < wanted.length; index += 1) {
    if (existing[index].value !== wanted[index].value) sameValues = false;
  }
  if (sameValues) {
    wanted.forEach((option, index) => {
      if (existing[index].textContent !== option.label) existing[index].textContent = option.label;
    });
  } else {
    select.replaceChildren(
      ...wanted.map((option) => {
        const item = element("option", "", option.label);
        item.value = option.value;
        return item;
      }),
    );
  }
  if (select.value !== current) select.value = current;
}

function fillChannelSelect(select, current, channels) {
  syncSelect(
    select,
    "All channels",
    channels.map((channel) => ({
      value: channel.key || channelKey(channel.channel, channel.name),
      label: channelLabel(channel.channel, channel.name),
    })),
    current,
  );
}

async function loadChannels(run) {
  const channels = await fetchJsonMaxAge(run, "/api/channels", FILTER_MAX_AGE_MS);
  fillChannelSelect(
    $("chat-channel"),
    state.channel,
    channels.filter((channel) => channel.channel < 256),
  );
  // MeshCore (JC:) channels carry a negative index; they are chat-only here.
  fillChannelSelect($("packet-channel"), state.packetChannel, channels.filter((channel) => channel.channel >= 0));
}

function fillFilterSelect(select, current, allLabel, options) {
  syncSelect(
    select,
    allLabel,
    options.map((option) => ({
      value: option.value,
      label: `${option.label} (${fmtNum(option.count)})`,
    })),
    current,
  );
}

const PACKET_FILTER_IDS = [
  "packet-protocol",
  "packet-channel",
  "packet-gateway",
  "packet-source",
  "packet-decrypted",
  "packet-okmqtt",
];

/** Filters shown for the MeshCore and Reticulum packet lists. */
const JRAW_FILTER_IDS = ["jraw-payload", "jraw-route", "jraw-search"];
/** Filters that only mean something for MeshCore. */
const MESHCORE_FILTER_IDS = ["jraw-channel", "jraw-decrypted", "jraw-region", "jraw-hash-size"];

function meshCoreNodeTypeLabel(type) {
  switch (Number(type)) {
    case 1: return "Companion";
    case 2: return "Repeater";
    case 3: return "Room Server";
    case 4: return "Sensor";
    default: return type == null ? "—" : `Type ${type}`;
  }
}

function fmtHexByte(value) {
  return `0x${Number(value).toString(16).padStart(2, "0")}`;
}

/**
 * A short MeshCore hash with the node(s) it could be. Short hashes collide, so
 * several candidates are listed instead of guessing one.
 */
function hashMatchElement(match) {
  const node = element("span", "hash-match");
  if (!match.candidates) {
    node.classList.add("unknown");
    node.appendChild(element("span", "mono", match.hash));
    node.title = `${match.hash}: no known node has this hash`;
    return node;
  }
  const more = match.candidates - match.names.length;
  node.appendChild(textNode(`${match.names.join(" | ")}${more > 0 ? ` +${more}` : ""} `));
  node.appendChild(element("span", "mono muted", match.hash));
  if (match.candidates > 1) {
    node.classList.add("ambiguous");
    node.title = `${match.hash} matches ${match.candidates} known nodes`;
  } else {
    node.title = `${match.hash} matches only this known node`;
  }
  return node;
}

/** The path of a MeshCore frame: repeaters passed (flood) or still ahead (direct). */
function meshCorePathElement(frame, tag = "span") {
  const container = element(tag, "mc-path");
  const direct = /direct/.test(frame.route_name || "");
  if (frame.trace && frame.trace.length) {
    container.title = "requested trace route; SNR is what each hop measured so far";
    frame.trace.forEach((hop, index) => {
      if (index) container.appendChild(textNode(" → "));
      container.appendChild(hashMatchElement(hop.node));
      if (hop.snr != null) container.appendChild(element("span", "muted", ` ${fmtSnr(hop.snr)}`));
    });
    return container;
  }
  const path = frame.path || [];
  if (!path.length) {
    container.appendChild(textNode(frame.path_hash_size == null ? "—" : direct ? "no hops left" : "no hops yet"));
    container.classList.add("muted");
    return container;
  }
  container.title = direct
    ? `route still ahead (${frame.path_hash_size ?? "?"}-byte hashes)`
    : `repeaters passed, in order (${frame.path_hash_size ?? "?"}-byte hashes)`;
  container.appendChild(element("span", "muted", direct ? "next: " : `${path.length} hop${path.length === 1 ? "" : "s"}: `));
  path.forEach((hop, index) => {
    if (index) container.appendChild(textNode(" → "));
    container.appendChild(hashMatchElement(hop));
  });
  return container;
}

function meshCoreChannelElement(frame, tag = "span") {
  if (frame.channel_hash == null) return element(tag, "", "—");
  const node = element(tag, "");
  node.appendChild(element("span", "mono", fmtHexByte(frame.channel_hash)));
  if (frame.channel_name) {
    node.appendChild(textNode(` JC:${frame.channel_name}`));
    node.title = "decrypted with this channel's key";
  } else if (frame.channel_candidates && frame.channel_candidates.length) {
    node.appendChild(element("span", "muted", ` ${frame.channel_candidates.map((name) => `JC:${name}`).join(" | ")}?`));
    node.title = "a known channel has this hash, but its key did not decrypt the frame";
  } else {
    node.title = "no known channel key has this hash";
  }
  return node;
}

function meshCoreRegionElement(frame, tag = "span") {
  if (frame.region_code == null) {
    const node = element(tag, "muted", "—");
    node.title = "not region-scoped";
    return node;
  }
  const code = `0x${Number(frame.region_code).toString(16).padStart(4, "0")}`;
  if (frame.region) {
    const node = element(tag, "", frame.region);
    node.title = `scope code ${code}`;
    return node;
  }
  const node = element(tag, "mono muted", code);
  node.title = "region-scoped, but no configured region produces this code (see web.meshcore_regions)";
  return node;
}

/** Position of a MeshCore advert or node, in degrees; out-of-range values are flagged. */
function degreesPosition(latitude, longitude) {
  if (latitude == null || longitude == null) return { state: "none" };
  const lat = Number(latitude);
  const lon = Number(longitude);
  if (lat === 0 && lon === 0) return { state: "nofix" };
  if (!Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) {
    return { state: "invalid", text: `${latitude}, ${longitude}` };
  }
  const text = `${lat.toFixed(5)}, ${lon.toFixed(5)}`;
  return { state: "ok", text, latitude: lat.toFixed(5), longitude: lon.toFixed(5) };
}

function degreesPositionContent(latitude, longitude) {
  const position = degreesPosition(latitude, longitude);
  if (position.state === "ok") {
    const link = element("a", "", position.text);
    link.href = `https://www.openstreetmap.org/?mlat=${position.latitude}&mlon=${position.longitude}#map=15/${position.latitude}/${position.longitude}`;
    link.target = "_blank";
    link.rel = "noreferrer";
    return link;
  }
  if (position.state === "invalid") {
    const bad = element("span", "bad-value", `invalid: ${position.text}`);
    bad.title = "coordinates out of range";
    return bad;
  }
  if (position.state === "nofix") {
    const unset = element("span", "muted", "not set");
    unset.title = "node advertised 0, 0 (no position set)";
    return unset;
  }
  return document.createTextNode("—");
}

const JRAW_PACKET_COLUMNS = {
  mc: ["Time", "Payload", "Channel", "Contents", "From", "To", "Region", "Path", "Heard", "Hash size", "Route", "Bytes", "SNR", "RSSI"],
  rnode: ["Time", "Packet type", "Context", "Name", "Destination", "Gateway", "Bytes", "SNR", "RSSI", "Source"],
};

function renderPacketHead(family) {
  const row = $("packets-head").querySelector("tr");
  row.innerHTML = "";
  const labels =
    family === "mt"
      ? ["Time", "From", "To", "Protocol", "Contents", "Channel", "Gateways", "Bytes", "SNR", "RSSI", "MQTT ok", "Source"]
      : JRAW_PACKET_COLUMNS[family];
  labels.forEach((label, index) => {
    const numeric = ["Bytes", "SNR", "RSSI"].includes(label) ? "num" : "";
    row.appendChild(element("th", numeric, label));
  });
}

/** How many packets to fetch for these filters: back to one page when they change. */
function packetLimitFor(key) {
  if (state.packetLimitKey !== key) {
    state.packetLimitKey = key;
    state.packetLimit = PACKET_PAGE;
  }
  return state.packetLimit;
}

/** "Load more" under the packet list while the server may hold older ones. */
function appendPacketMore(count) {
  const limit = state.packetLimit;
  if (count < limit || limit >= PACKET_MAX) return;
  const body = $("packets-body");
  const row = element("tr", "list-more");
  const cell = element("td", "");
  cell.colSpan = body.closest("table").querySelectorAll("thead th").length || 1;
  cell.appendChild(element("span", "muted", `Showing the newest ${fmtNum(count)}. `));
  const more = element("button", "button", `Load ${fmtNum(Math.min(PACKET_PAGE, PACKET_MAX - limit))} more`);
  more.type = "button";
  more.addEventListener("click", () => {
    state.packetLimit = Math.min(PACKET_MAX, limit + PACKET_PAGE);
    refreshActive(true);
  });
  cell.appendChild(more);
  const all = element("button", "button", `Load the newest ${PACKET_MAX}`);
  all.type = "button";
  all.title = "Draws every row: slower to show and to refresh";
  all.addEventListener("click", () => {
    state.packetLimit = PACKET_MAX;
    refreshActive(true);
  });
  cell.appendChild(all);
  row.appendChild(cell);
  body.appendChild(row);
}

async function loadPackets(run) {
  const family = state.packetFamily;
  const isMeshtastic = family === "mt";
  for (const id of PACKET_FILTER_IDS) $(id).hidden = !isMeshtastic;
  await loadNodeNames(run);

  for (const id of JRAW_FILTER_IDS) $(id).hidden = isMeshtastic;
  for (const id of MESHCORE_FILTER_IDS) $(id).hidden = family !== "mc";

  if (!isMeshtastic) {
    const kind = family === "mc" ? 1 : 2;
    const options = await fetchJsonMaxAge(run, `/api/raw-filters?kind=${kind}`, FILTER_MAX_AGE_MS);
    const meshCore = family === "mc";
    fillFilterSelect($("jraw-payload"), state.jrawPayload, meshCore ? "All payload types" : "All contexts", options.payloads);
    fillFilterSelect($("jraw-route"), state.jrawRoute, meshCore ? "All routes" : "All packet types", options.routes);
    fillFilterSelect($("jraw-channel"), state.jrawChannel, "All channels", options.channels);
    syncSelect(
      $("jraw-region"),
      "Any region or none",
      // Only the "any region-scoped" entry has a count.
      options.regions.map((region) => ({ value: region.value, label: region.count >= 0 ? `${region.label} (${fmtNum(region.count)})` : region.label })),
      state.jrawRegion,
    );
    fillFilterSelect($("jraw-hash-size"), state.jrawHashSize, "Any path hash size", options.hash_sizes || []);

    const params = new URLSearchParams({ kind: String(kind) });
    if (state.jrawPayload) params.set("payload", state.jrawPayload);
    if (state.jrawRoute) params.set("route", state.jrawRoute);
    if (meshCore && state.jrawChannel) params.set("channel", state.jrawChannel);
    if (meshCore && state.jrawDecrypted) params.set("decrypted", state.jrawDecrypted);
    if (meshCore && state.jrawRegion) params.set("region", state.jrawRegion);
    if (meshCore && state.jrawHashSize) params.set("hash_size", state.jrawHashSize);
    if (state.jrawSearch.trim()) params.set("q", state.jrawSearch.trim());
    const filtered = [...params.keys()].length > 1;
    // MeshCore: one row per packet, its copies listed as receptions.
    if (meshCore) params.set("group", "true");
    params.set("limit", String(packetLimitFor(`${family}|${params}`)));
    const frames = await fetchJson(run, `/api/raw?${params}`);
    renderIfChanged("packets", frames, `${family}|${params}|${state.nodeNamesVersion}`, () => {
      renderPacketHead(family);
      renderJrawPackets(frames, family, filtered);
      appendPacketMore(frames.length);
    });
    return;
  }

  await loadChannels(run);
  const filters = await fetchJsonMaxAge(run, "/api/packet-filters", FILTER_MAX_AGE_MS);
  fillFilterSelect($("packet-protocol"), state.packetProtocol, "All protocols", filters.portnums);
  fillFilterSelect($("packet-gateway"), state.packetGateway, "All gateways", filters.gateways);

  const params = new URLSearchParams();
  if (state.packetProtocol) params.set("portnum", state.packetProtocol);
  if (state.packetChannel) params.set("channel", state.packetChannel);
  if (state.packetGateway) params.set("gateway", state.packetGateway);
  if (state.packetSource) params.set("source", state.packetSource);
  if (state.packetDecrypted) params.set("decrypted", state.packetDecrypted);
  if (state.packetOkMqtt) params.set("ok_to_mqtt", state.packetOkMqtt);
  params.set("limit", String(packetLimitFor(`mt|${params}`)));
  const packets = await fetchJson(run, `/api/packets?${params}`);
  renderIfChanged("packets", packets, `mt|${params}|${state.nodeNamesVersion}`, () => {
    renderPacketHead("mt");
    renderPackets(packets);
    appendPacketMore(packets.length);
  });
}

/** The node a MeshCore copy was heard from, or why the frame cannot tell. */
function lastHopElement(hop, tag = "span") {
  const container = element(tag, "");
  if (!hop) {
    const unknown = element("span", "muted", "not in frame");
    unknown.title = "direct-routed frames drop each hop from their path; zero-hop group text and requests carry no sender";
    container.appendChild(unknown);
    return container;
  }
  container.appendChild(hashMatchElement(hop.node));
  if (hop.via === "sender") {
    const direct = element("span", "muted", " sender");
    direct.title = "heard straight from the sender, with no repeater in between";
    container.appendChild(direct);
  }
  return container;
}

/** Every copy of a MeshCore packet, in a full-width row under the packet. */
function meshCoreReceptionsRow(frame, columns) {
  const row = element("tr", "reception-row");
  const cell = element("td");
  cell.colSpan = columns;
  const table = element("table", "detail-table");
  const head = document.createElement("tr");
  for (const [label, className] of [["Heard", ""], ["Gateway", ""], ["Source", ""], ["SNR", "num"], ["RSSI", "num"], ["Δf", "num"], ["CR", "num"], ["SF", ""], ["Last hop", ""], ["Path", ""]]) {
    head.appendChild(element("th", className, label));
  }
  const thead = document.createElement("thead");
  thead.appendChild(head);
  table.appendChild(thead);
  const tbody = document.createElement("tbody");
  for (const copy of frame.receptions || []) {
    const line = document.createElement("tr");
    line.appendChild(clockElement("td", "clock-time", copy.received_at));
    const gateway = element("td", "", gatewayLabel(copy.gateway_id));
    gateway.title = copy.gateway_id;
    line.appendChild(gateway);
    line.appendChild(element("td", "muted", copy.source === "mqtt" ? "MQTT" : copy.source === "udp" ? "UDP" : "PHY"));
    line.appendChild(element("td", "num", fmtSnr(copy.rx_snr)));
    line.appendChild(element("td", "num", fmtRssi(copy.rx_rssi)));
    for (const td of rxDiagnosticsCells(copy)) line.appendChild(td);
    line.appendChild(lastHopElement(copy.last_hop, "td"));
    line.appendChild(meshCorePathElement(copy, "td"));
    tbody.appendChild(line);
  }
  table.appendChild(tbody);
  cell.appendChild(table);
  row.appendChild(cell);
  return row;
}

/** How often a MeshCore packet was heard; opens the list of copies. */
function meshCoreHeardCell(frame, row, columns) {
  const cell = element("td", "heard");
  const count = frame.reception_count || 1;
  const gateways = frame.gateway_count || 1;
  const details = document.createElement("details");
  details.className = "heard-toggle";
  const summary = element("summary", "", `${count}×${gateways > 1 ? ` · ${gateways} gateways` : ""}`);
  summary.title = `heard ${count} time${count === 1 ? "" : "s"} by ${gateways} gateway${gateways === 1 ? "" : "s"}; open for every copy and its path`;
  details.appendChild(summary);
  cell.appendChild(details);
  let extra = null;
  details.addEventListener("toggle", () => {
    if (details.open && !extra) {
      extra = meshCoreReceptionsRow(frame, columns);
      row.after(extra);
    } else if (!details.open && extra) {
      extra.remove();
      extra = null;
    }
  });
  return cell;
}

function renderJrawPackets(frames, family, filtered) {
  const body = $("packets-body");
  body.innerHTML = "";
  if (family === "mc") {
    const copies = frames.reduce((sum, frame) => sum + (frame.reception_count || 1), 0);
    $("packet-count").textContent = `${frames.length} packets · ${copies} copies heard${frames.length >= state.packetLimit ? ` (newest ${state.packetLimit})` : ""}`;
  } else {
    $("packet-count").textContent = `${frames.length} shown${frames.length >= state.packetLimit ? ` (newest ${state.packetLimit})` : ""}`;
  }
  if (!frames.length) {
    const row = document.createElement("tr");
    const cell = element("td", "muted", filtered ? "No frames match these filters." : "No frames yet.");
    cell.colSpan = JRAW_PACKET_COLUMNS[family].length;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }

  for (const frame of frames) {
    const row = document.createElement("tr");
    const add = (cell) => row.appendChild(cell);
    add(clockElement("td", "clock-time", frame.received_at, ` · seq ${frame.sequence}`));
    if (family === "mc") {
      add(element("td", "", frame.payload_name || frame.kind_name));
      add(meshCoreChannelElement(frame, "td"));
      // Decrypted text is the point of the row: let it wrap instead of cutting it.
      const text = jrawContents(frame);
      const contents = element("td", frame.decrypted ? "packet-contents readable" : text === "encrypted" || text === "—" ? "packet-contents muted" : "packet-contents", text);
      contents.title = text;
      if (frame.decrypted) contents.appendChild(decryptedTag());
      add(contents);
      const from = element("td", "");
      if (frame.node_name) from.appendChild(textNode(frame.node_name));
      else if (frame.sender) from.appendChild(hashMatchElement(frame.sender));
      else from.appendChild(element("span", "mono", frame.sender_hash || "—"));
      add(from);
      const to = element("td", "");
      if (frame.destination) to.appendChild(hashMatchElement(frame.destination));
      else to.appendChild(element("span", "mono", frame.destination_hash || "—"));
      add(to);
      add(meshCoreRegionElement(frame, "td"));
      // The path of the first copy heard; every copy's path is in "Heard".
      add(meshCorePathElement(frame, "td"));
      add(meshCoreHeardCell(frame, row, JRAW_PACKET_COLUMNS.mc.length));
      add(element("td", "", frame.path_hash_size == null ? "—" : `${frame.path_hash_size} B`));
      add(element("td", "", frame.route_name || "—"));
      add(element("td", "num", fmtBytes(frame.frame_len)));
      const snr = element("td", "num", fmtSnr(frame.best_snr));
      const rssi = element("td", "num", fmtRssi(frame.best_rssi));
      if ((frame.reception_count || 1) > 1) {
        snr.title = "best of all copies";
        rssi.title = "best of all copies";
      }
      add(snr);
      add(rssi);
      body.appendChild(row);
      continue;
    } else {
      add(element("td", "", frame.route_name || "—"));
      add(element("td", "", frame.payload_name || frame.kind_name));
      add(reticulumNameCell(frame));
      const destination = element("td", "mono", frame.destination_hash ? `${frame.destination_hash.slice(0, 16)}…` : "—");
      if (frame.destination_hash) destination.title = frame.destination_hash;
      add(destination);
    }
    add(element("td", "", gatewayLabel(frame.gateway_id)));
    add(element("td", "num", fmtBytes(frame.frame_len)));
    add(element("td", "num", fmtSnr(frame.rx_snr)));
    add(element("td", "num", fmtRssi(frame.rx_rssi)));
    add(element("td", "muted", frame.source === "mqtt" ? "MQTT" : frame.source === "udp" ? "UDP" : "PHY"));
    body.appendChild(row);
  }
}

function jrawContents(frame) {
  if (frame.payload_text) return frame.payload_text;
  if (frame.node_type != null) {
    const position = degreesPosition(frame.latitude, frame.longitude);
    const where = position.state === "ok" ? ` at ${position.text}` : position.state === "invalid" ? ` at invalid position ${position.text}` : "";
    return `${meshCoreNodeTypeLabel(frame.node_type)}${where}`;
  }
  if (frame.trace_tag != null) return `trace #${Number(frame.trace_tag).toString(16).padStart(8, "0")}`;
  if (frame.payload_name === "TXT_MSG" || frame.payload_name === "GRP_TXT") return "encrypted";
  return "—";
}

/** Why RNS would reject a Reticulum announce, or null when it is valid. */
function announceProblem(announce, frame = null) {
  if (!announce) {
    return frame && frame.kind === 2 && frame.route_name === "ANNOUNCE"
      ? "marked ANNOUNCE but too short to hold a key, name hash, random hash and signature"
      : null;
  }
  const problems = [];
  if (!announce.destination_valid) problems.push("destination hash does not match the announced key and name");
  if (!announce.signature_valid) problems.push("signature does not verify");
  return problems.length ? `RNS would reject this announce: ${problems.join("; ")}` : null;
}

/** Name column of the Reticulum packet list: name and destination type. */
function reticulumNameCell(frame) {
  const announce = frame.announce;
  const problem = announceProblem(announce, frame);
  const cell = element("td", problem ? "bad-value" : "");
  cell.appendChild(textNode(frame.node_name || (announce && announce.app ? "" : "—")));
  if (announce && announce.app) {
    cell.appendChild(element("span", "muted", `${frame.node_name ? " · " : ""}${announce.app}`));
  }
  if (problem) {
    cell.appendChild(textNode(" ⚠ invalid"));
    cell.title = problem;
  } else if (announce) {
    cell.title = announce.aspect || `unknown destination type (name hash ${announce.name_hash})`;
  }
  return cell;
}

/**
 * Problem with a time an announce carries. Path responses and relays repeat
 * an announce unchanged, so an old time is normal; a future one is not.
 */
function announceTimeProblem(at, receivedAt) {
  const problem = timeProblem(at);
  if (problem) return problem;
  const ahead = Number(at) - Number(receivedAt);
  if (receivedAt && ahead > RX_TIME_SKEW_SECS) return `${fmtDuration(ahead)} after it was received`;
  return null;
}

/** A time an announce carries, with how long before reception it was. */
function announceTimeText(at, receivedAt) {
  const before = Number(receivedAt) - Number(at);
  if (!receivedAt || !Number.isFinite(before) || before < 60) return fmtTime(at);
  return `${fmtTime(at)} (${fmtDuration(before)} before reception)`;
}

/** Detail rows of a decoded Reticulum announce. */
function addAnnounceDetails(add, frame) {
  const announce = frame.announce;
  if (!announce) return;
  add("destination type", announce.app ? `${announce.app} (${announce.aspect})` : `unknown (name hash ${announce.name_hash})`);
  const problem = announceProblem(announce);
  add("announce", problem ? "invalid" : "valid signature and destination hash", problem);
  add("identity", announce.identity_hash);
  const sentProblem = announceTimeProblem(announce.emitted_at, frame.received_at);
  add("announced at", announceTimeText(announce.emitted_at, frame.received_at), sentProblem ? `sender clock: ${sentProblem}` : null);
  if (announce.ratchet) add("ratchet", "included");
  for (const field of announce.fields || []) {
    let value = field.value;
    let problem = field.problem || null;
    if (field.at != null) {
      value = announceTimeText(field.at, frame.received_at);
      const clockProblem = announceTimeProblem(field.at, frame.received_at);
      if (clockProblem && !problem) problem = `timestamp ${clockProblem}`;
    }
    add(field.label, value, problem);
  }
  add("app data", `${announce.app_data_len} B`);
}

/**
 * One line per gateway that heard a Meshtastic packet: its first copy's
 * signal, hops and relay, and how many copies it heard. Loaded on demand.
 */
function packetGatewayRows(receptions) {
  const byGateway = new Map();
  // Oldest copy first, so each gateway keeps the first one it heard.
  for (const copy of [...receptions].sort((a, b) => a.id - b.id)) {
    const key = `${copy.source}|${copy.receiver}`;
    const known = byGateway.get(key);
    if (known) known.copies += 1;
    else byGateway.set(key, { ...copy, copies: 1 });
  }
  return [...byGateway.values()];
}

function renderPacketGateways(container, packet, receptions) {
  container.replaceChildren();
  const rows = packetGatewayRows(receptions);
  if (!rows.length) {
    container.appendChild(empty("No reception records for this packet."));
    return;
  }
  const first = Math.min(...rows.map((row) => Number(row.received_at)));
  const table = element("table", "detail-table");
  const head = document.createElement("tr");
  for (const [label, className] of [["Gateway", ""], ["Source", ""], ["First heard", ""], ["SNR", "num"], ["RSSI", "num"], ["Δf", "num"], ["CR", "num"], ["SF", ""], ["Hops", ""], ["Relay", ""], ["Copies", "num"]]) {
    head.appendChild(element("th", className, label));
  }
  const thead = document.createElement("thead");
  thead.appendChild(head);
  table.appendChild(thead);
  const tbody = document.createElement("tbody");
  for (const copy of rows) {
    const line = document.createElement("tr");
    const gateway = element("td", "", gatewayLabel(copy.receiver));
    gateway.title = copy.receiver;
    line.appendChild(gateway);
    line.appendChild(element("td", "muted", packetSourceLabel(copy.source)));
    const after = Number(copy.received_at) - first;
    const heard = clockElement("td", "clock-time", copy.received_at);
    if (after > 0) heard.appendChild(element("span", "muted", ` +${fmtDuration(after)}`));
    line.appendChild(heard);
    line.appendChild(element("td", `num ${snrQuality(copy.rx_snr)}`.trim(), fmtSnr(copy.rx_snr)));
    line.appendChild(element("td", "num", fmtRssi(copy.rx_rssi)));
    for (const td of rxDiagnosticsCells(copy)) line.appendChild(td);
    const hops = hopsInfo(copy.hop_start, copy.hop_limit);
    if (nodeNumFromId(copy.receiver) === Number(packet.from_num)) {
      // Sent by this gateway itself, reported with hop_start 0: not a reception.
      const own = element("td", "muted", "own packet");
      own.title = `hop_start ${copy.hop_start ?? "—"}, hop_limit ${copy.hop_limit ?? "—"}`;
      line.appendChild(own);
    } else {
      line.appendChild(hops ? hopsElement("td", "", hops) : element("td", "muted", "?"));
    }
    const relay = matrixRelay(copy);
    const relayCell = element("td", relay && relay.unknown ? "mono" : "", relay ? relay.text : "—");
    if (relay) relayCell.title = relay.title;
    line.appendChild(relayCell);
    line.appendChild(element("td", "num", copy.copies > 1 ? `×${copy.copies}` : "1"));
    tbody.appendChild(line);
  }
  table.appendChild(tbody);
  container.appendChild(table);
}

const UDP_RELAY_NOTE =
  "Seen over Mesh via UDP, which a node sends before the packet waits for its turn on the radio: a relay cancelled there, because another node was faster, is still listed.";

/** The gateways that heard a packet, and the nodes that relayed it over UDP. */
function packetGatewaysCell(packet, row) {
  const cell = packetHeardCell(packet, row);
  if (packet.relayed_by) {
    const relayed = element("div", "relayed-by muted", `↻ ${gatewayLabels(packet.relayed_by)}`);
    relayed.title = `Relayed by ${gatewayLabels(packet.relayed_by)}\n${UDP_RELAY_NOTE}`;
    cell.appendChild(relayed);
  }
  return cell;
}

/** With more than one gateway, opens a per-gateway table. */
function packetHeardCell(packet, row) {
  const names = gatewayLabels(packet.gateways) || (packet.via_mqtt ? "MQTT" : "—");
  const gateways = Number(packet.gateway_count || 0);
  const copies = Number(packet.reception_count || 0);
  const cell = element("td", "heard");
  if (gateways <= 1 || !(packet.packet_id > 0)) {
    cell.appendChild(textNode(names));
    return cell;
  }
  const details = document.createElement("details");
  details.className = "heard-toggle";
  const summary = element("summary", "", `${gateways} gateways${copies > gateways ? ` · ${copies}×` : ""}`);
  summary.title = `${names}\nopen for each gateway's SNR, RSSI, hops and relay`;
  details.appendChild(summary);
  cell.appendChild(details);
  let extra = null;
  details.addEventListener("toggle", async () => {
    if (!details.open) {
      if (extra) extra.remove();
      extra = null;
      return;
    }
    if (extra) return;
    extra = element("tr", "reception-row");
    const td = element("td");
    td.colSpan = row.children.length;
    td.appendChild(empty("loading…"));
    extra.appendChild(td);
    row.after(extra);
    try {
      const query = `from_num=${encodeURIComponent(packet.from_num)}&packet_id=${encodeURIComponent(packet.packet_id)}`;
      renderPacketGateways(td, packet, await getJson(`/api/receptions?${query}`));
    } catch (error) {
      td.replaceChildren(empty(`could not load receptions: ${error.message}`));
    }
  });
  return cell;
}

function renderPackets(packets) {
  const body = $("packets-body");
  body.innerHTML = "";
  $("packet-count").textContent = `${packets.length} shown`;
  if (!packets.length) {
    const row = document.createElement("tr");
    const cell = element("td", "muted", "No matching packets.");
    cell.colSpan = 12;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }

  for (const packet of packets) {
    const row = document.createElement("tr");
    row.appendChild(clockElement("td", "clock-time", packet.received_at, ` · #${packet.packet_id}`));

    const from = element("td", "", packet.from_name || shortId(packet.from_num));
    from.title = shortId(packet.from_num);
    row.appendChild(from);
    row.appendChild(element("td", "", packet.to_name || shortId(packet.to_num)));
    row.appendChild(element("td", "", packet.portnum_name));
    const contents = element("td", "packet-contents", packet.contents || "—");
    contents.title = packet.contents || "";
    row.appendChild(contents);
    row.appendChild(element("td", "", channelLabel(packet.channel, packet.channel_name)));
    row.appendChild(packetGatewaysCell(packet, row));
    row.appendChild(element("td", "num", fmtBytes(packet.bytes)));
    row.appendChild(element("td", "num", fmtSnr(packet.rx_snr)));
    row.appendChild(element("td", "num", fmtRssi(packet.rx_rssi)));
    row.appendChild(packetOkMqttElement("td", packet));

    const source = element("td", "muted");
    source.appendChild(
      document.createTextNode(packetSourceLabel(packet.source)),
    );
    if (packet.via_mqtt && packet.source !== "mqtt") source.appendChild(document.createTextNode(" · via MQTT"));
    if (packet.decrypted) source.appendChild(decryptedTag());
    row.appendChild(source);
    body.appendChild(row);
  }
}

async function loadChat(run) {
  await loadNodeNames(run);
  await loadChannels(run);
  const channel = state.channel;
  const params = new URLSearchParams();
  if (channel !== "") params.set("channel", channel);
  if (state.chatNetwork) params.set("network", state.chatNetwork);
  const query = params.toString() ? `?${params}` : "";
  const messages = await fetchJson(run, `/api/messages${query}`);
  renderIfChanged("chat", messages, `${channel}|${state.chatNetwork}`, () => renderMessages(messages));
}

/** A node's own SF (from direct receptions), with when it was heard. */
function nodeSfElement(tag, raw, heardAt) {
  const node = sfTierElement(tag, "", raw);
  if (raw != null && heardAt) node.title = `${node.title}; heard directly ${fmtTime(heardAt)}`;
  else if (raw == null) node.title = "no packet with an SF heard directly (0 hops) from this node yet";
  return node;
}

function nodeRoleLabel(role) {
  return ROLE_NAMES[role] || (role == null ? "—" : `Role ${role}`);
}

function usedHops(node) {
  if (node.hop_start == null || node.hop_limit == null) return null;
  return Math.max(0, Number(node.hop_start) - Number(node.hop_limit));
}

/** Number for sorting; missing or non-numeric values sort below every real one. */
function sortNumber(value) {
  if (value == null) return Number.NEGATIVE_INFINITY;
  const number = Number(value);
  return Number.isNaN(number) ? Number.NEGATIVE_INFINITY : number;
}

function nodeSortValue(node, key) {
  switch (key) {
    case "name": return nodeLabel(node).toLowerCase();
    case "id": return (node.node_id || shortId(node.num)).toLowerCase();
    case "last_heard": {
      // last_heard is a radio clock; a future value must not pin a node on top.
      const heard = sortNumber(node.last_heard ?? 0);
      return timeProblem(heard) === "in the future" ? sortNumber(node.updated_at ?? 0) : heard;
    }
    case "snr": return sortNumber(node.snr);
    case "hops": return sortNumber(usedHops(node));
    case "sf": return node.sf_tier == null ? Number.NEGATIVE_INFINITY : (Number(node.sf_tier) & 0x0f) * 16 + (Number(node.sf_tier) >> 4);
    case "battery": return sortNumber(node.battery_level);
    case "role": return nodeRoleLabel(node.role).toLowerCase();
    case "hardware": return (node.hardware || "").toLowerCase();
    case "channel": return sortNumber(node.channel);
    case "position": return nodePosition(node).state === "ok" ? 1 : 0;
    case "via": return (node.gateways || "").toLowerCase();
    case "idkind": return node.key_shared ? 0 : node.id_kind === "2.8" ? 3 : node.id_kind === "legacy" ? 2 : 1;
    case "okmqtt": return node.ok_to_mqtt == null ? 0 : node.ok_to_mqtt ? 2 : 1;
    default: return 0;
  }
}

/** Total order over sort values: never NaN, even for two infinities. */
function compareSortValues(a, b) {
  if (typeof a === "string" || typeof b === "string") return String(a).localeCompare(String(b));
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function updateNodeSortHeaders() {
  for (const th of document.querySelectorAll("th[data-sort]")) {
    const sorted = th.dataset.sort === state.nodeSort;
    th.classList.toggle("sorted", sorted);
    th.classList.toggle("asc", sorted && state.nodeSortDir === "asc");
    th.setAttribute("aria-sort", !sorted ? "none" : state.nodeSortDir === "asc" ? "ascending" : "descending");
  }
}

function populateNodeFilters() {
  const roles = [...new Set(state.nodes.map((node) => node.role).filter((role) => role != null))]
    .sort((a, b) => compareSortValues(sortNumber(a), sortNumber(b)));
  syncSelect(
    $("node-role-filter"),
    "All roles",
    roles.map((role) => ({ value: String(role), label: nodeRoleLabel(role) })),
    state.nodeRole,
  );

  const hardware = [...new Set(state.nodes.map((node) => node.hardware).filter((value) => value && value !== "UNKNOWN"))].sort();
  syncSelect(
    $("node-hardware-filter"),
    "All hardware",
    hardware.map((value) => ({ value, label: value })),
    state.nodeHardware,
  );

  const channels = new Map();
  for (const node of state.nodes) {
    if (node.channel == null) continue;
    const key = channelKey(node.channel, node.channel_name);
    if (!channels.has(key)) channels.set(key, channelLabel(node.channel, node.channel_name));
  }
  const channelOptions = [...channels.entries()]
    .map(([value, label]) => ({ value, label }))
    .sort(
      (left, right) =>
        left.label.localeCompare(right.label, undefined, { numeric: true }) ||
        left.value.localeCompare(right.value),
    );
  syncSelect($("node-channel-filter"), "All channels", channelOptions, state.nodeChannel);
}

/** Whether a node was renumbered by its move to 2.8: its key also shows up under crc32(key) or an old number. */
function nodeRenumbered(node) {
  if (node.key_shared || !node.key_twins?.length) return false;
  return node.id_kind === "2.8" || node.key_twins.includes(node.key_num);
}

function nodeIdKindMatches(node, wanted) {
  switch (wanted) {
    case "": return true;
    case "renumbered": return nodeRenumbered(node);
    case "shared": return Boolean(node.key_shared);
    default: return node.id_kind === wanted;
  }
}

/** The NodeID cell: 2.8+ / legacy / —, with the old or new number and shared keys. */
function nodeIdKindElement(tag, node) {
  const cell = element(tag, "");
  const lines = [];
  if (node.id_kind === "2.8") {
    cell.appendChild(element("span", "id-28", "2.8+"));
    lines.push(`NodeNum ${shortId(node.num)} is the CRC-32 of its public key, as Meshtastic 2.8+ sets it.`);
  } else if (node.id_kind === "legacy") {
    cell.appendChild(element("span", "muted", "legacy"));
    lines.push(`NodeNum ${shortId(node.num)} is not the CRC-32 of its key (${shortId(node.key_num)}): firmware before 2.8, which takes it from the MAC address.`);
  } else {
    cell.appendChild(element("span", "muted", "—"));
    lines.push("No public key known for this node, so its NodeID kind cannot be told.");
  }
  if (node.key_shared) {
    const others = node.key_twins.length;
    cell.appendChild(element("span", "bad-value", ` ⚠ key shared ×${others + 1}`));
    lines.push(`Its public key is also used by ${others} other NodeNum${others === 1 ? "" : "s"} (${node.key_twins.map(shortId).join(", ")}) that are not this node's old or 2.8+ number: a copied key or cloned config. Direct messages and PKI to these nodes cannot be told apart.`);
  } else if (node.key_twins?.length) {
    const other = node.key_twins[0];
    const text = node.id_kind === "2.8" ? ` was ${shortId(other)}` : ` → ${shortId(other)}`;
    cell.appendChild(element("span", "muted", text));
    lines.push(node.id_kind === "2.8"
      ? `Before 2.8 this node was ${shortId(other)}: same key, and that number is not derived from it.`
      : `This node moved to 2.8 and is now ${shortId(other)}, the CRC-32 of the same key.`);
  }
  cell.title = lines.join(" ");
  return cell;
}

function nodeOkMqttMatches(node, wanted) {
  switch (wanted) {
    case "": return true;
    case "yes": return node.ok_to_mqtt === true;
    case "no": return node.ok_to_mqtt === false;
    case "unknown": return node.ok_to_mqtt == null;
    case "changed": return Number(node.ok_to_mqtt_changes || 0) > 0;
    default: return true;
  }
}

/** The node's OK to MQTT setting, from the last packet it sent that carries the flag. */
function nodeOkMqttElement(tag, node) {
  const cell = element(tag, "");
  if (node.ok_to_mqtt == null) {
    cell.appendChild(element("span", "muted", "—"));
    cell.title = "Unknown: no decoded packet with the OK to MQTT flag heard from this node (NodeInfo replies do not count, a 2.8 relay may send them in its name).";
    return cell;
  }
  cell.appendChild(node.ok_to_mqtt ? element("span", "mqtt-ok", "✓ OK") : element("span", "muted", "✗ not OK"));
  const changes = Number(node.ok_to_mqtt_changes || 0);
  if (changes) cell.appendChild(element("span", "muted", ` ↺${changes}`));
  const lines = [
    node.ok_to_mqtt
      ? "The node allows MQTT uplink of its packets (config_ok_to_mqtt on)."
      : "The node asks gateways not to upload its packets to public MQTT brokers (config_ok_to_mqtt off).",
    `From its last packet with the flag, ${fmtTime(node.ok_to_mqtt_at)}.`,
  ];
  if (changes) lines.push(`The setting changed ${changes}× between its packets.`);
  cell.title = lines.join(" ");
  return cell;
}

/** A packet's OK to MQTT flag; amber when it reached us through MQTT without it. */
function packetOkMqttElement(tag, packet) {
  const viaMqtt = packet.source === "mqtt" || packet.via_mqtt;
  switch (packet.ok_to_mqtt) {
    case "yes": {
      const cell = element(tag, "mqtt-ok", "✓");
      cell.title = "The sender allows MQTT uplink of this packet (Data bitfield bit 0 set).";
      return cell;
    }
    case "no": {
      const cell = element(tag, viaMqtt ? "warn-value" : "muted", "✗");
      cell.title = viaMqtt
        ? "Not OK to MQTT, yet it came through MQTT: the gateway uploaded its own packet, uses a private broker, or ignores the flag (a NodeInfo reply may also carry a 2.8 relay's setting)."
        : "The sender does not allow MQTT uplink of this packet (Data bitfield bit 0 clear).";
      return cell;
    }
    case "unset": {
      const cell = element(tag, viaMqtt ? "warn-value" : "muted", "no flag");
      cell.title = "The packet has no bitfield (older firmware or a module that leaves it out); gateways treat it as not OK to MQTT.";
      return cell;
    }
    default: {
      const cell = element(tag, "muted", "?");
      cell.title = "Unknown: the flag travels inside the encrypted payload, and this packet stayed encrypted.";
      return cell;
    }
  }
}

/** Groups of nodes that use the same public key without being one renumbered node. */
function duplicateKeyGroups(nodes) {
  const groups = new Map();
  for (const node of nodes) {
    if (!node.key_shared || !node.public_key) continue;
    if (!groups.has(node.public_key)) groups.set(node.public_key, []);
    groups.get(node.public_key).push(node);
  }
  const heard = (node) => sortNumber(node.last_heard);
  return [...groups.entries()]
    .map(([key, members]) => ({ key, members: members.sort((a, b) => heard(b) - heard(a)) }))
    .sort((a, b) => b.members.length - a.members.length || heard(b.members[0]) - heard(a.members[0]));
}

function renderDuplicateKeys(nodes) {
  const box = $("nodes-dupkeys");
  box.innerHTML = "";
  const groups = duplicateKeyGroups(nodes);
  if (!groups.length) return;
  const total = groups.reduce((sum, group) => sum + group.members.length, 0);
  const details = document.createElement("details");
  details.open = state.dupKeysOpen;
  details.addEventListener("toggle", () => {
    state.dupKeysOpen = details.open;
  });
  const summary = document.createElement("summary");
  summary.appendChild(element("span", "bad-value", `⚠ Duplicate keys: ${fmtNum(groups.length)} key${groups.length === 1 ? "" : "s"} on ${fmtNum(total)} nodes`));
  summary.appendChild(element("span", "muted", " · all nodes, filters do not apply"));
  details.appendChild(summary);
  details.appendChild(element("p", "dupkey-note",
    "These NodeNums announce the same public key and are not one node's old and 2.8+ numbers: a copied key, a cloned config or a firmware image with a key baked in. Each of them can read PKI direct messages meant for the others. Their owners should regenerate the key (Security settings → Regenerate private key)."));
  const week = Date.now() / 1000 - 7 * 86400;
  for (const { key, members } of groups) {
    const card = element("div", "dupkey-card");
    const head = element("div", "dupkey-head");
    const keyLabel = element("span", "mono", `Key ${key.slice(0, 16)}…`);
    keyLabel.title = key;
    head.appendChild(keyLabel);
    const recent = members.filter((node) => Number(node.last_heard) >= week).length;
    head.appendChild(element("b", "", `×${members.length} NodeNums`));
    head.appendChild(element("span", "muted", `${recent} heard in the last 7 days`));
    const hardware = [...new Set(members.map((node) => node.hardware).filter((value) => value && value !== "UNKNOWN"))];
    if (hardware.length === 1 && members.every((node) => node.hardware === hardware[0])) {
      head.appendChild(element("span", "", `all ${hardware[0]}`));
    } else if (hardware.length) {
      head.appendChild(element("span", "muted", hardware.join(", ")));
    }
    const target = members[0].key_num;
    if (target != null) {
      const owner = members.find((node) => node.num === target);
      const clash = element("span", "bad-value",
        owner
          ? `on 2.8 the rest become ${shortId(target)} too, which ${nodeLabel(owner)} already uses`
          : `on 2.8 all of them become ${shortId(target)} and clash`);
      clash.title = "Meshtastic 2.8+ sets the NodeNum to the CRC-32 of the public key, so nodes with one key get one number.";
      head.appendChild(clash);
    }
    card.appendChild(head);
    const wrap = element("div", "table-wrap");
    const table = element("table", "detail-table");
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    for (const label of ["Node", "ID", "Hardware", "Role", "Last heard", "Gateways", "Position", "MQTT ok"]) headRow.appendChild(element("th", "", label));
    thead.appendChild(headRow);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    for (const node of members) {
      const row = document.createElement("tr");
      row.tabIndex = 0;
      row.setAttribute("aria-haspopup", "dialog");
      row.setAttribute("aria-label", `Open details for ${clean(nodeLabel(node))}`);
      row.addEventListener("click", () => openNodeDialog(node.num));
      row.addEventListener("keydown", (event) => {
        if (event.key !== "Enter" && event.key !== " ") return;
        event.preventDefault();
        openNodeDialog(node.num);
      });
      row.appendChild(element("td", "", nodeLabel(node)));
      row.appendChild(element("td", "mono", node.node_id || shortId(node.num)));
      row.appendChild(element("td", "muted", node.hardware || "—"));
      row.appendChild(element("td", "", nodeRoleLabel(node.role)));
      row.appendChild(timeElement("td", "", node.last_heard));
      // A count keeps the rows short; the names are in the tooltip.
      const gatewayCount = (node.gateways || "").split(",").filter(Boolean).length;
      const gateways = element("td", "", gatewayCount
        ? `${gatewayCount} gateway${gatewayCount === 1 ? "" : "s"}`
        : (node.via_mqtt ? "MQTT" : "LoRa"));
      if (gatewayCount) gateways.title = gatewayLabels(node.gateways);
      row.appendChild(gateways);
      const position = element("td", "");
      position.appendChild(positionContent(node));
      row.appendChild(position);
      row.appendChild(nodeOkMqttElement("td", node));
      tbody.appendChild(row);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    card.appendChild(wrap);
    details.appendChild(card);
  }
  box.appendChild(details);
}

/** Counts of NodeID kinds over `nodes`, for the stats line. */
function nodeIdStats(nodes) {
  const stats = { total: nodes.length, modern: 0, legacy: 0, unknown: 0, renumbered: 0, shared: 0, sharedKeys: new Set(), mqttYes: 0, mqttNo: 0 };
  for (const node of nodes) {
    if (node.ok_to_mqtt === true) stats.mqttYes += 1;
    else if (node.ok_to_mqtt === false) stats.mqttNo += 1;
    if (node.id_kind === "2.8") stats.modern += 1;
    else if (node.id_kind === "legacy") stats.legacy += 1;
    else stats.unknown += 1;
    if (node.id_kind === "2.8" && nodeRenumbered(node)) stats.renumbered += 1;
    if (node.key_shared) {
      stats.shared += 1;
      stats.sharedKeys.add(node.public_key);
    }
  }
  return stats;
}

function renderNodeIdStats(nodes) {
  const box = $("nodes-id-stats");
  box.innerHTML = "";
  const week = Date.now() / 1000 - 7 * 86400;
  const sets = [
    ["Listed", nodes],
    ["Heard in the last 7 days", nodes.filter((node) => Number(node.last_heard) >= week)],
  ];
  for (const [label, list] of sets) {
    const stats = nodeIdStats(list);
    const keyed = stats.modern + stats.legacy;
    const share = keyed ? Math.round((100 * stats.modern) / keyed) : 0;
    const line = element("div", "id-stats-line");
    line.appendChild(element("span", "muted", `${label}: `));
    line.appendChild(element("span", "id-28", `2.8+ ${fmtNum(stats.modern)}`));
    line.appendChild(textNode(` · legacy ${fmtNum(stats.legacy)} · no key ${fmtNum(stats.unknown)}`));
    const bar = element("span", "id-bar");
    bar.title = `${share}% of the ${fmtNum(keyed)} nodes with a known key use a 2.8+ NodeID`;
    const fill = element("span", "id-bar-fill");
    fill.style.width = `${share}%`;
    bar.appendChild(fill);
    line.appendChild(bar);
    line.appendChild(element("span", "", `${share}% of keyed nodes`));
    if (stats.renumbered) line.appendChild(element("span", "muted", ` · ${fmtNum(stats.renumbered)} renumbered by 2.8`));
    if (stats.shared) {
      const bad = element("span", "bad-value", ` · ⚠ ${fmtNum(stats.sharedKeys.size)} shared key${stats.sharedKeys.size === 1 ? "" : "s"} on ${fmtNum(stats.shared)} nodes`);
      bad.title = "Public keys used by several NodeNums that are not one node's old and 2.8+ numbers: copied keys or cloned configs. Click to list them.";
      bad.style.cursor = "pointer";
      bad.addEventListener("click", () => {
        const details = $("nodes-dupkeys").querySelector("details");
        if (!details) return;
        details.open = true;
        details.scrollIntoView({ behavior: "smooth", block: "start" });
      });
      line.appendChild(bad);
    }
    const flagged = stats.mqttYes + stats.mqttNo;
    if (flagged) {
      const mqtt = element("span", "", ` · OK to MQTT ${Math.round((100 * stats.mqttYes) / flagged)}% (${fmtNum(stats.mqttYes)} of ${fmtNum(flagged)} known)`);
      mqtt.title = `${fmtNum(stats.mqttYes)} nodes allow MQTT uplink, ${fmtNum(stats.mqttNo)} do not, ${fmtNum(stats.total - flagged)} unknown (no decoded packet with the flag).`;
      line.appendChild(mqtt);
    }
    box.appendChild(line);
  }
}

function renderNodes() {
  const body = $("nodes-body");
  const active = document.activeElement;
  const focusedNum = active && body.contains(active) ? active.closest("tr")?.dataset.num : undefined;
  body.innerHTML = "";
  const search = state.nodeSearch.trim().toLowerCase();
  const nodes = state.nodes.filter((node) => {
    if (search) {
      const haystack = `${nodeLabel(node)} ${node.node_id || ""} ${shortId(node.num)} ${node.hardware || ""}`.toLowerCase();
      if (!haystack.includes(search)) return false;
    }
    if (state.nodeRole !== "" && String(node.role ?? "") !== state.nodeRole) return false;
    if (state.nodeVia === "mqtt" && !node.via_mqtt) return false;
    if (state.nodeVia === "lora" && node.via_mqtt) return false;
    if (state.nodeHardware !== "" && node.hardware !== state.nodeHardware) return false;
    if (state.nodeChannel !== "" && channelKey(node.channel, node.channel_name) !== state.nodeChannel) return false;
    if (!nodeAgeMatches(node.last_heard, state.nodeAge)) return false;
    return true;
  });
  // The stats follow every filter but the NodeID and OK to MQTT ones, so they show what those would pick.
  renderNodeIdStats(nodes);
  renderDuplicateKeys(state.nodes);
  if (state.nodeIdKind !== "" || state.nodeOkMqtt !== "") {
    nodes.splice(0, nodes.length, ...nodes.filter((node) => nodeIdKindMatches(node, state.nodeIdKind) && nodeOkMqttMatches(node, state.nodeOkMqtt)));
  }

  nodes.sort((left, right) => {
    const result = compareSortValues(
      nodeSortValue(left, state.nodeSort),
      nodeSortValue(right, state.nodeSort),
    );
    if (result !== 0) return state.nodeSortDir === "asc" ? result : -result;
    // Ties keep a fixed order by node number, whatever the direction.
    return compareSortValues(sortNumber(left.num), sortNumber(right.num));
  });

  $("nodes-count").textContent = `${nodes.length} / ${state.nodes.length} nodes`;
  updateNodeSortHeaders();
  // New filters start from the first page again.
  const showKey = `mt|${search}|${state.nodeRole}|${state.nodeVia}|${state.nodeHardware}|${state.nodeChannel}|${state.nodeIdKind}|${state.nodeOkMqtt}|${state.nodeAge}`;
  if (state.nodeShowKey !== showKey) {
    state.nodeShowKey = showKey;
    state.nodeShow = LIST_PAGE;
  }
  if (!nodes.length) {
    const row = document.createElement("tr");
    const cell = element("td", "muted", state.nodes.length ? "No matching nodes." : "No nodes heard yet.");
    cell.colSpan = 14;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }

  const rows = document.createDocumentFragment();
  for (const node of nodes.slice(0, state.nodeShow)) {
    const row = document.createElement("tr");
    row.dataset.num = String(node.num);
    row.tabIndex = 0;
    row.setAttribute("aria-haspopup", "dialog");
    row.setAttribute("aria-label", `Open details for ${clean(nodeLabel(node))}`);
    row.addEventListener("click", (event) => {
      if (event.target.closest("a")) return;
      openNodeDialog(node.num);
    });
    row.addEventListener("keydown", (event) => {
      if (event.target !== row || (event.key !== "Enter" && event.key !== " ")) return;
      event.preventDefault();
      openNodeDialog(node.num);
    });
    row.appendChild(element("td", "", nodeLabel(node)));
    row.appendChild(element("td", "mono", node.node_id || shortId(node.num)));
    row.appendChild(nodeIdKindElement("td", node));
    row.appendChild(nodeOkMqttElement("td", node));
    row.appendChild(timeElement("td", "", node.last_heard));
    row.appendChild(element("td", "num", fmtSnr(node.snr)));
    const hops = hopsInfo(node.hop_start, node.hop_limit);
    row.appendChild(hops ? hopsElement("td", "num", hops) : element("td", "num", "—"));
    row.appendChild(nodeSfElement("td", node.sf_tier, node.sf_heard_at));
    row.appendChild(element("td", "num", node.battery_level == null ? "—" : `${node.battery_level}%`));
    row.appendChild(element("td", "", nodeRoleLabel(node.role)));
    row.appendChild(element("td", "muted", node.hardware || "—"));
    row.appendChild(element("td", "", node.channel == null ? "—" : channelLabel(node.channel, node.channel_name)));

    const position = element("td", "");
    position.appendChild(positionContent(node));
    row.appendChild(position);
    row.appendChild(
      element("td", "", gatewayLabels(node.gateways) || (node.via_mqtt ? "MQTT" : "LoRa")),
    );
    rows.appendChild(row);
  }
  if (nodes.length > state.nodeShow) {
    rows.appendChild(listMoreRow(state.nodeShow, nodes.length, 14, "nodes", () => {
      state.nodeShow += LIST_PAGE;
      renderNodes();
    }, () => {
      state.nodeShow = Infinity;
      renderNodes();
    }));
  }
  body.appendChild(rows);
  if (focusedNum !== undefined) body.querySelector(`tr[data-num="${CSS.escape(focusedNum)}"]`)?.focus({ preventScroll: true });
}

const NODE_MT_FILTER_IDS = [
  "node-idkind-filter",
  "node-okmqtt-filter",
  "nodes-id-stats",
  "nodes-dupkeys",
  "node-role-filter",
  "node-via-filter",
  "node-hardware-filter",
  "node-channel-filter",
];

async function loadNodes(run) {
  const family = state.nodeFamily;
  const isMeshtastic = family === "mt";
  for (const id of NODE_MT_FILTER_IDS) $(id).hidden = !isMeshtastic;
  for (const id of NODE_JRAW_FILTER_IDS) $(id).hidden = isMeshtastic;
  for (const id of NODE_MC_FILTER_IDS) $(id).hidden = family !== "mc";
  $("nodes-mt-table").hidden = !isMeshtastic;
  $("nodes-jraw-table").hidden = isMeshtastic;

  if (!isMeshtastic) {
    const kind = family === "mc" ? 1 : 2;
    const nodes = await fetchJson(run, `/api/jraw-nodes?kind=${kind}&limit=2000`);
    renderIfChanged("nodes", nodes, family, () => {
      state.jrawNodes = nodes;
      populateJrawNodeFilters();
      renderJrawNodes();
    });
    return;
  }

  const nodes = await fetchJson(run, "/api/nodes");
  renderIfChanged("nodes", nodes, "mt", () => {
    state.nodes = nodes;
    setNodeNames(nodes);
    populateNodeFilters();
    renderNodes();
  });
}

/** Short signed duration: "+90 s", "−3 d", "+1.2 y" (no break before the unit). */
function fmtOffset(seconds) {
  const value = Number(seconds);
  const sign = value < 0 ? "−" : "+";
  const size = Math.abs(value);
  if (size < 120) return `${sign}${Math.round(size)}\u00a0s`;
  if (size < 7200) return `${sign}${Math.round(size / 60)}\u00a0min`;
  if (size < 2 * 86400) return `${sign}${Math.round(size / 3600)}\u00a0h`;
  if (size < 365 * 86400) return `${sign}${Math.round(size / 86400)}\u00a0d`;
  return `${sign}${(size / (365.25 * 86400)).toFixed(1)}\u00a0y`;
}

/** The Clock cell of a MeshCore node: red past a day, amber past 5 min. */
function advertClockCell(advert) {
  const cell = element("td", "");
  if (!advert || advert.clock_offset == null) {
    cell.appendChild(element("span", "muted", "—"));
    return cell;
  }
  const offset = Number(advert.clock_offset);
  const size = Math.abs(offset);
  const value = element("span", size > 86400 ? "bad-value" : size > 300 ? "warn-value" : "", fmtOffset(offset));
  cell.appendChild(value);
  const lines = [
    `Its newest advert was signed at ${new Date(advert.sent_at * 1000).toLocaleString()} by the node's clock and first heard at ${new Date(advert.heard_at * 1000).toLocaleString()}.`,
    offset < 0 ? "Its clock is behind." : "Its clock is ahead.",
  ];
  if (advert.clock_backsteps > 0) {
    cell.appendChild(element("span", "warn-value", ` ↶${fmtNum(advert.clock_backsteps)}`));
    lines.push(`${fmtNum(advert.clock_backsteps)} new advert${advert.clock_backsteps === 1 ? " was" : "s were"} signed earlier than the one before: its clock went back (a reset or a lost RTC).`);
  }
  cell.title = lines.join(" ");
  return cell;
}

/** The Adverts cell: how many distinct adverts, how often, stale copies. */
function advertCountCell(advert) {
  const cell = element("td", "");
  if (!advert || !advert.count) {
    cell.appendChild(element("span", "muted", "—"));
    return cell;
  }
  const every = advert.interval != null ? ` · every\u00a0~${fmtOffset(advert.interval).slice(1)}` : "";
  cell.appendChild(textNode(`${fmtNum(advert.count)}${every}`));
  const lines = [`${fmtNum(advert.count)} distinct advert${advert.count === 1 ? "" : "s"} with a valid signature (copies of one advert count once).`];
  if (advert.interval != null) lines.push(`On average one every ${fmtDuration(advert.interval)}.`);
  if (advert.stale > 0) {
    cell.appendChild(element("span", "warn-value", ` · ${fmtNum(advert.stale)} stale`));
    lines.push(`${fmtNum(advert.stale)} late cop${advert.stale === 1 ? "y" : "ies"} of an older advert arrived after a newer one (an old advert re-flooded); they changed nothing.`);
  }
  cell.title = lines.join(" ");
  return cell;
}

function hex16(value) {
  return `0x${Number(value).toString(16).toUpperCase().padStart(4, "0")}`;
}

/**
 * What a MeshCore advert's reserved FEAT2 field says. ZephCore ('Z'),
 * OxiMesh ('O') and Nexus ('J') put a firmware tag there; the server decodes
 * it into `firmware` and `feat2_decoded`. Any other value is shown as sent,
 * muted. Returns null when the advert had no FEAT2 at all (stock MeshCore).
 */
function meshCoreFirmwareElement(tag, firmware, feat2, decoded) {
  if (feat2 == null) return null;
  if (firmware) {
    const item = element(tag, "fw-tag", firmware);
    item.title = `The node's adverts carry a firmware tag in FEAT2: ${hex16(feat2)}${decoded ? `, ${decoded}` : ""}. `
      + "The tag has no room for the major version, and its last part stops at 7, so a version ending in + means 7 or later. "
      + "Stock MeshCore leaves this field out.";
    return item;
  }
  const item = element(tag, "muted", `FEAT2 ${hex16(feat2)}`);
  item.title = "The advert's reserved FEAT2 field holds a value that is not ZephCore's tag, so the firmware is unknown.";
  return item;
}

/** A FEAT1/FEAT2 cell: the value as sent, and below it how it decodes. */
function meshCoreFeatureCell(value, decoded, unknown = "not a known firmware tag") {
  const cell = element("td", "");
  if (value == null) {
    cell.appendChild(element("span", "muted", "—"));
    return cell;
  }
  cell.appendChild(element("span", "mono", hex16(value)));
  const note = decoded || unknown;
  cell.appendChild(element("div", decoded ? "feat-decoded" : "feat-decoded muted", note));
  cell.title = `Sent as bytes ${hex16(value & 0xff).slice(4)} ${hex16(value >> 8).slice(4)} (little-endian). ${note}`;
  return cell;
}

function jrawNodeTypeLabel(node) {
  if (node.kind === 1) return meshCoreNodeTypeLabel(node.node_type);
  if (node.app) return node.app;
  return node.node_type == null ? node.kind_name : `${node.kind_name} type ${node.node_type}`;
}

/** Sort key for a MeshCore/Reticulum node; null sorts last in either direction. */
function jrawSortValue(node, key) {
  switch (key) {
    case "name": return node.name ? node.name.toLowerCase() : null;
    case "hash": return node.node_hash;
    case "type": return node.kind === 1 && node.node_type == null ? null : jrawNodeTypeLabel(node).toLowerCase();
    case "feat1": return node.advert_feat1 == null ? null : Number(node.advert_feat1);
    case "feat2": return node.advert_feat2 == null ? null : Number(node.advert_feat2);
    case "firmware": return node.firmware ? node.firmware.toLowerCase() : null;
    case "clock": return node.advert?.clock_offset == null ? null : Math.abs(Number(node.advert.clock_offset));
    case "adverts": return node.advert?.count ? Number(node.advert.count) : null;
    case "hops": return node.advert?.min_hops ?? null;
    case "hashsize": return node.advert?.hash_size ?? null;
    case "region": return node.advert?.region || (node.advert?.region_code != null ? `#${node.advert.region_code}` : null);
    case "sf": return node.sf_tier == null ? null : (Number(node.sf_tier) & 0x0f) * 16 + (Number(node.sf_tier) >> 4);
    case "gateway": return (node.gateway_name || node.gateway_id || "").toLowerCase();
    case "frames": return Number(node.frames);
    case "first_heard": return Number(node.first_heard);
    case "position": return degreesPosition(node.latitude, node.longitude).state === "ok" ? Number(node.latitude) : null;
    case "key": return node.public_key || null;
    default: return Number(node.last_heard);
  }
}

function updateJrawSortHeaders() {
  for (const th of document.querySelectorAll("th[data-jsort]")) {
    const sorted = th.dataset.jsort === state.jrawSort;
    th.classList.toggle("sorted", sorted);
    th.classList.toggle("asc", sorted && state.jrawSortDir === "asc");
    th.setAttribute("aria-sort", !sorted ? "none" : state.jrawSortDir === "asc" ? "ascending" : "descending");
  }
}

/** Whether a node last heard at `lastHeard` (unix seconds) passes the Last heard filter. */
function nodeAgeMatches(lastHeard, wanted) {
  if (wanted === "") return true;
  const limit = Number(wanted);
  // A node never heard counts as silent forever.
  const age = lastHeard == null ? Infinity : Date.now() / 1000 - Number(lastHeard);
  return limit > 0 ? age <= limit : age >= -limit;
}

const NODE_JRAW_FILTER_IDS = ["node-jtype-filter", "node-jgateway-filter", "node-jflag-filter"];
const NODE_MC_FILTER_IDS = ["node-mcfw-filter", "node-mcregion-filter", "node-mchash-filter"];

/** MeshCore node types are 1–4; anything else is flagged red in the table. */
function jrawTypeKey(node) {
  if (node.kind === 1) {
    if (node.node_type == null) return "hash";
    return Number(node.node_type) >= 1 && Number(node.node_type) <= 4 ? String(node.node_type) : "bad";
  }
  return jrawNodeTypeLabel(node);
}

function jrawTypeKeyLabel(key) {
  if (key === "hash") return "Hash only (no advert)";
  if (key === "bad") return "Unknown type (not 1–4)";
  return /^[1-4]$/.test(key) ? meshCoreNodeTypeLabel(Number(key)) : key;
}

/** The firmware family from the FEAT2 tag ("ZephCore 1.2" → "ZephCore"), or why there is none. */
function mcFirmwareKey(node) {
  if (node.advert_feat2 == null) return "none";
  if (!node.firmware) return "unknown";
  return String(node.firmware).split(/\s+/)[0];
}

/** Named regions stand alone; scope codes no configured region matches are one group (each code is one node's). */
function mcRegionKey(node) {
  const advert = node.advert;
  if (advert?.region) return advert.region;
  if (advert?.region_code != null) return "unmatched";
  return "none";
}

/** The Details filter: each option is a test on one node. */
const JRAW_FLAG_FILTERS = {
  position: { label: "Has a position", test: (node) => degreesPosition(node.latitude, node.longitude).state === "ok" },
  noposition: { label: "No position", test: (node) => ["none", "nofix"].includes(degreesPosition(node.latitude, node.longitude).state) },
  badposition: { label: "Invalid position", test: (node) => degreesPosition(node.latitude, node.longitude).state === "invalid" },
  invalid: { label: "Invalid signatures", test: (node) => node.bad_announces > 0 },
  direct: { label: "Heard directly (0 hops)", mc: true, test: (node) => node.advert?.min_hops === 0 },
  clock: { label: "Clock off by more than a day", mc: true, test: (node) => node.advert?.clock_offset != null && Math.abs(Number(node.advert.clock_offset)) > 86400 },
  backsteps: { label: "Clock went back", mc: true, test: (node) => node.advert?.clock_backsteps > 0 },
  moved: { label: "Moved", mc: true, test: (node) => node.advert?.position_changes > 0 },
  stale: { label: "Stale advert copies", mc: true, test: (node) => node.advert?.stale > 0 },
  namecut: { label: "Name cut to 32 bytes", mc: true, test: (node) => Boolean(node.advert?.name_cut && node.name) },
};

function jrawNodeMatches(node, search) {
  if (search) {
    const haystack = `${node.name || ""} ${node.node_hash} ${node.public_key || ""} ${node.gateway_name || ""} ${node.gateway_id || ""} ${node.firmware || ""} ${node.app || ""} ${node.aspect || ""}`.toLowerCase();
    if (!haystack.includes(search)) return false;
  }
  if (!nodeAgeMatches(node.last_heard, state.nodeAge)) return false;
  if (state.nodeJType !== "" && jrawTypeKey(node) !== state.nodeJType) return false;
  if (state.nodeJGateway !== "" && (node.gateway_id || "") !== state.nodeJGateway) return false;
  if (node.kind === 1) {
    if (state.nodeMcFirmware !== "" && mcFirmwareKey(node) !== state.nodeMcFirmware) return false;
    if (state.nodeMcRegion !== "" && mcRegionKey(node) !== state.nodeMcRegion) return false;
    if (state.nodeMcHash !== "" && String(node.advert?.hash_size ?? "none") !== state.nodeMcHash) return false;
  }
  const flag = JRAW_FLAG_FILTERS[state.nodeJFlag];
  return !flag || flag.test(node);
}

/** Fill the MeshCore/Reticulum selects from the nodes in the list, with counts. */
function populateJrawNodeFilters() {
  const nodes = state.jrawNodes;
  const meshCore = state.nodeFamily === "mc";
  const counted = (keyOf, labelOf, order = (a, b) => labelOf(a).localeCompare(labelOf(b), undefined, { numeric: true })) => {
    const counts = new Map();
    for (const node of nodes) {
      const key = keyOf(node);
      counts.set(key, (counts.get(key) || 0) + 1);
    }
    return [...counts.keys()].sort(order).map((key) => ({ value: key, label: `${labelOf(key)} (${fmtNum(counts.get(key))})` }));
  };
  const typeRank = (key) => (key === "hash" ? 8 : key === "bad" ? 9 : 0);
  syncSelect($("node-jtype-filter"), "All types", counted(jrawTypeKey, jrawTypeKeyLabel,
    (a, b) => typeRank(a) - typeRank(b) || jrawTypeKeyLabel(a).localeCompare(jrawTypeKeyLabel(b))), state.nodeJType);
  const gatewayNames = new Map(nodes.map((node) => [node.gateway_id || "", node.gateway_name || node.gateway_id || "—"]));
  syncSelect($("node-jgateway-filter"), "All gateways", counted((node) => node.gateway_id || "", (key) => gatewayNames.get(key)), state.nodeJGateway);
  const fwLabel = (key) => (key === "none" ? "No firmware tag" : key === "unknown" ? "Unknown FEAT2" : key);
  const lastRank = (key) => (key === "none" ? 2 : key === "unknown" || key === "unmatched" ? 1 : 0);
  const byRank = (labelOf) => (a, b) => lastRank(a) - lastRank(b) || labelOf(a).localeCompare(labelOf(b), undefined, { numeric: true });
  syncSelect($("node-mcfw-filter"), "All firmware", meshCore ? counted(mcFirmwareKey, fwLabel, byRank(fwLabel)) : [], state.nodeMcFirmware);
  const regionLabel = (key) => (key === "none" ? "No region scope" : key === "unmatched" ? "Scoped, region not configured" : key);
  syncSelect($("node-mcregion-filter"), "All regions", meshCore ? counted(mcRegionKey, regionLabel, byRank(regionLabel)) : [], state.nodeMcRegion);
  const hashLabel = (key) => (key === "none" ? "Hash size unknown" : `${key}-byte path hash`);
  syncSelect($("node-mchash-filter"), "Any hash size", meshCore ? counted((node) => String(node.advert?.hash_size ?? "none"), hashLabel, byRank(hashLabel)) : [], state.nodeMcHash);
  const flags = Object.entries(JRAW_FLAG_FILTERS)
    .filter(([, flag]) => meshCore || !flag.mc)
    .map(([value, flag]) => ({ value, label: `${flag.label} (${fmtNum(nodes.filter(flag.test).length)})` }));
  syncSelect($("node-jflag-filter"), "Any details", flags, state.nodeJFlag);
}

function renderActiveNodes() {
  if (state.nodeFamily === "mt") renderNodes();
  else renderJrawNodes();
}

function renderJrawNodes() {
  const direction = state.jrawSortDir === "asc" ? 1 : -1;
  const search = state.nodeSearch.trim().toLowerCase();
  const nodes = state.jrawNodes.filter((node) => jrawNodeMatches(node, search)).sort((left, right) => {
    const a = jrawSortValue(left, state.jrawSort);
    const b = jrawSortValue(right, state.jrawSort);
    if (a == null || b == null) return a == null && b == null ? 0 : a == null ? 1 : -1;
    return compareSortValues(a, b) * direction || Number(right.last_heard) - Number(left.last_heard);
  });
  updateJrawSortHeaders();
  const body = $("nodes-jraw-body");
  body.innerHTML = "";
  // FEAT1, FEAT2 and Firmware only exist for MeshCore adverts.
  const meshCore = state.nodeFamily === "mc";
  $("nodes-jraw-table").classList.toggle("no-mc", !meshCore);
  const columns = meshCore ? 18 : 10;
  $("nodes-count").textContent = `${nodes.length} / ${state.jrawNodes.length} nodes`;
  const showKey = `jraw|${state.nodeFamily}|${search}|${state.nodeAge}|${state.nodeJType}|${state.nodeJGateway}|${state.nodeMcFirmware}|${state.nodeMcRegion}|${state.nodeMcHash}|${state.nodeJFlag}`;
  if (state.nodeShowKey !== showKey) {
    state.nodeShowKey = showKey;
    state.nodeShow = LIST_PAGE;
  }
  if (!nodes.length) {
    const row = document.createElement("tr");
    const cell = element("td", "muted", state.jrawNodes.length ? "No matching nodes." : "No nodes heard yet.");
    cell.colSpan = columns;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }

  const rows = document.createDocumentFragment();
  for (const node of nodes.slice(0, state.nodeShow)) {
    const row = document.createElement("tr");
    // Advertised MeshCore nodes are keyed by their full public key.
    const shortHash = node.node_hash.length > 16 ? `${node.node_hash.slice(0, 8)}…` : node.node_hash;
    const nameCell = element("td", "", node.name || shortHash);
    const advert = node.advert;
    if (advert?.name_cut && node.name) {
      const cut = element("span", "muted", " ✂");
      cut.title = "Its newest advert used all 32 bytes MeshCore allows, so the sender cut a longer name to fit.";
      nameCell.appendChild(cut);
    }
    if (node.bad_announces > 0) {
      const word = node.kind === 1 ? "advert" : "announce";
      const bad = element("span", "bad-value", ` ⚠ ${fmtNum(node.bad_announces)} invalid ${word}${node.bad_announces === 1 ? "" : "s"}`);
      bad.title = node.kind === 1
        ? "Adverts under this key whose signature does not check out: forged, or damaged on the way. MeshCore drops them, so they did not change anything shown here."
        : "Announces for this destination whose signature or destination hash does not check out. RNS rejects them, so they did not change the name or key shown here.";
      nameCell.appendChild(bad);
    }
    row.appendChild(nameCell);
    const hash = element("td", "mono", shortHash);
    hash.title = node.node_hash;
    row.appendChild(hash);
    const typeCell = element("td", "", jrawNodeTypeLabel(node));
    if (node.aspect) typeCell.title = node.aspect;
    if (node.kind === 1 && node.node_type != null && !(node.node_type >= 1 && node.node_type <= 4)) {
      typeCell.className = "bad-value";
      typeCell.title = `Node type ${node.node_type} is not one MeshCore defines (1 companion, 2 repeater, 3 room server, 4 sensor).`;
    }
    row.appendChild(typeCell);
    if (meshCore) {
      row.appendChild(meshCoreFeatureCell(node.advert_feat1, null, "no known firmware uses FEAT1"));
      row.appendChild(meshCoreFeatureCell(node.advert_feat2, node.feat2_decoded));
      const firmwareCell = element("td", "");
      const firmware = meshCoreFirmwareElement("span", node.firmware, node.advert_feat2, node.feat2_decoded);
      firmwareCell.appendChild(firmware || element("span", "muted", "—"));
      row.appendChild(firmwareCell);
      row.appendChild(advertClockCell(advert));
      row.appendChild(advertCountCell(advert));
      const hops = element("td", "num", advert?.min_hops == null ? "—" : String(advert.min_hops));
      if (advert?.min_hops === 0) hops.title = "A gateway hears this node directly.";
      row.appendChild(hops);
      row.appendChild(element("td", advert?.hash_size == null ? "muted" : "", advert?.hash_size == null ? "—" : `${advert.hash_size} B`));
      const region = advert?.region || (advert?.region_code != null ? `0x${Number(advert.region_code).toString(16).padStart(4, "0")}` : null);
      const regionCell = element("td", region ? (advert.region ? "" : "mono") : "muted", region || "—");
      if (region && !advert.region) regionCell.title = "Region-scoped, but none of the configured regions matches this scope code (or the advert has expired).";
      row.appendChild(regionCell);
    }
    row.appendChild(node.kind === 1 ? nodeSfElement("td", node.sf_tier) : element("td", "muted", "—"));
    row.appendChild(element("td", "", node.gateway_name || node.gateway_id));
    row.appendChild(element("td", "num", fmtNum(node.frames)));
    row.appendChild(timeElement("td", "", node.first_heard));
    row.appendChild(timeElement("td", "", node.last_heard));
    const position = element("td", "");
    position.appendChild(degreesPositionContent(node.latitude, node.longitude));
    if (advert?.position_changes > 0) {
      const moved = element("span", "muted", ` · moved ${fmtNum(advert.position_changes)}×`);
      moved.title = `${fmtNum(advert.position_changes)} of its adverts gave a different position from the one before: a mobile node, or one whose position was changed.`;
      position.appendChild(moved);
    }
    row.appendChild(position);
    row.appendChild(element("td", "mono", node.public_key ? `${node.public_key.slice(0, 16)}…` : "—"));
    rows.appendChild(row);
  }
  if (nodes.length > state.nodeShow) {
    rows.appendChild(listMoreRow(state.nodeShow, nodes.length, columns, "nodes", () => {
      state.nodeShow += LIST_PAGE;
      renderJrawNodes();
    }, () => {
      state.nodeShow = Infinity;
      renderJrawNodes();
    }));
  }
  body.appendChild(rows);
}

async function loadUiConfig(run) {
  if (!state.uiConfig) state.uiConfig = await fetchJson(run, "/api/config");
  return state.uiConfig;
}

let leafletLoading = null;

/** Load the vendored Leaflet only when the map is first opened. */
function loadLeaflet() {
  if (window.L) return Promise.resolve();
  if (!leafletLoading) {
    leafletLoading = new Promise((resolve, reject) => {
      const style = document.createElement("link");
      style.rel = "stylesheet";
      style.href = "/static/leaflet.css";
      document.head.appendChild(style);
      const script = document.createElement("script");
      script.src = "/static/leaflet.js";
      script.onload = () => resolve();
      script.onerror = () => {
        leafletLoading = null;
        reject(new Error("could not load the map library"));
      };
      document.head.appendChild(script);
    });
  }
  return leafletLoading;
}

/**
 * Map colors. Meshtastic nodes are colored by role group, MeshCore nodes by
 * advertised type; the two palettes do not share a color.
 */
const MT_ROLE_GROUPS = [
  { key: "client", label: "Client", roles: [0, 8, 12], color: "var(--green)" },
  { key: "mute", label: "Client mute", roles: [1], color: "var(--teal)" },
  { key: "router", label: "Router", roles: [2, 3], color: "var(--red)" },
  { key: "late", label: "Router late", roles: [11], color: "var(--yellow)" },
  { key: "repeater", label: "Repeater", roles: [4], color: "var(--pink)" },
  { key: "tracker", label: "Tracker / sensor / TAK", roles: [5, 6, 7, 9, 10], color: "var(--sky)" },
  { key: "other", label: "Role unknown", roles: [], color: "var(--overlay2)" },
];
const MC_TYPE_GROUPS = [
  { key: "repeater", label: "Repeater", color: "var(--blue)" },
  { key: "room", label: "Room", color: "var(--mauve)" },
  { key: "other", label: "Companion / other", color: "var(--peach)" },
  { key: "sensor", label: "Sensor", color: "var(--yellow)" },
];
/** Meshtastic roles that forward packets: Router, Router client, Repeater, Router late. */
const MT_FORWARDING_ROLES = [2, 3, 4, 11];
const mapView = { map: null, markers: null, aircraft: null, entries: new Map(), fitted: false };

function mtRoleGroup(role) {
  if (role == null) return MT_ROLE_GROUPS[MT_ROLE_GROUPS.length - 1];
  return MT_ROLE_GROUPS.find((group) => group.roles.includes(Number(role))) || MT_ROLE_GROUPS[MT_ROLE_GROUPS.length - 1];
}

function mcTypeGroup(type) {
  if (type === 2) return MC_TYPE_GROUPS[0];
  if (type === 3) return MC_TYPE_GROUPS[1];
  if (type === 4) return MC_TYPE_GROUPS[3];
  return MC_TYPE_GROUPS[2];
}

function mapEntryGroup(entry) {
  return entry.network === "meshtastic" ? mtRoleGroup(entry.role) : mcTypeGroup(entry.type);
}

/**
 * A theme colour as a hex value. Palette constants hold `var(--name)` so
 * SVG and CSS follow the theme by themselves; a canvas (the map) needs
 * the colour itself.
 */
function themeColor(color) {
  const match = /^var\((--[a-z0-9-]+)\)$/.exec(color);
  if (!match) return color;
  return getComputedStyle(document.documentElement).getPropertyValue(match[1]).trim() || color;
}

function mapEntryColor(entry) {
  return themeColor(mapEntryGroup(entry).color);
}

function mapEntryForwards(entry) {
  return entry.network === "meshtastic"
    ? entry.role != null && MT_FORWARDING_ROLES.includes(Number(entry.role))
    : entry.type === 2 || entry.type === 3;
}

/** SF filter value of an entry: the SF nibble, or "none". */
function mapSfKey(raw) {
  return raw == null ? "none" : String(Number(raw) & 0x0f);
}

/** Role tick-box key: a Meshtastic role or a MeshCore type ("none" when unknown). */
function mapRoleKey(entry) {
  return entry.network === "meshtastic" ? `mt:${entry.role ?? "none"}` : `mc:${entry.type ?? "none"}`;
}

function mapRoleLabel(key) {
  const [network, value] = key.split(":");
  if (network === "mt") return value === "none" ? "Role unknown" : nodeRoleLabel(Number(value));
  return value === "none" ? "Type unknown" : meshCoreNodeTypeLabel(Number(value));
}

/** Tick boxes follow the legend's color groups, then the role number. */
function mapRoleOrder(key) {
  const [network, value] = key.split(":");
  const number = value === "none" ? 99 : Number(value);
  const entry = network === "mt" ? { network: "meshtastic", role: value === "none" ? null : number } : { network: "meshcore", type: value === "none" ? null : number };
  const groups = network === "mt" ? MT_ROLE_GROUPS : MC_TYPE_GROUPS;
  return groups.indexOf(mapEntryGroup(entry)) * 100 + number;
}

/**
 * JenCore converted contacts appear as Meshtastic nodes with "(JC)" in their
 * name; they are MeshCore nodes, so the Meshtastic map leaves them out.
 */
function isJenCoreContact(node) {
  return `${node.long_name || ""} ${node.short_name || ""}`.includes("(JC)");
}

/** Whether an entry passes the channel, SF and via filters (roles are tick boxes). */
function mapEntryMatches(entry) {
  if (state.mapChannel) {
    if (entry.network !== "meshtastic" || entry.channelKey !== state.mapChannel) return false;
  }
  if (state.mapSf && mapSfKey(entry.sf) !== state.mapSf) return false;
  if (state.mapVia && entry.network === "meshtastic") {
    if (state.mapVia === "mqtt" && !entry.viaMqtt) return false;
    if (state.mapVia === "lora" && entry.viaMqtt) return false;
  }
  return true;
}

/** Fill the channel and SF filters from every node fetched. */
function populateMapFilters(all) {
  const channels = new Map();
  const sfs = new Map();
  for (const entry of all) {
    if (entry.network === "meshtastic" && entry.channelKey) channels.set(entry.channelKey, entry.channelLabel);
    const key = mapSfKey(entry.sf);
    if (!sfs.has(key)) {
      const info = sfTierInfo(entry.sf);
      sfs.set(key, info ? `SF${key}${info.bad && (Number(key) < 5 || Number(key) > 12) ? " (invalid)" : ""}` : "SF not known");
    }
  }
  syncSelect(
    $("map-channel"),
    "All channels",
    [...channels.entries()]
      .map(([value, label]) => ({ value, label: `Meshtastic · ${label}` }))
      .sort((left, right) => left.label.localeCompare(right.label, undefined, { numeric: true })),
    state.mapChannel,
  );
  syncSelect(
    $("map-sf"),
    "Any SF",
    [...sfs.entries()]
      .map(([value, label]) => ({ value, label }))
      .sort((left, right) => (left.value === "none") - (right.value === "none") || Number(left.value) - Number(right.value)),
    state.mapSf,
  );
}

/**
 * One tick box per Meshtastic role and MeshCore type present, colored like
 * its markers. The count is how many would be on the map with that box
 * ticked, so an unticked role still shows what it hides.
 */
function renderMapRoleBoxes(roleKeys, counts) {
  const legend = $("map-legend");
  const keys = [...roleKeys].sort((left, right) => mapRoleOrder(left) - mapRoleOrder(right));
  const signature = JSON.stringify([keys, keys.map((key) => counts.get(key) || 0), [...state.mapHiddenRoles].sort(), state.mapMeshtastic, state.mapMeshCore]);
  if (legend.dataset.signature === signature) return;
  legend.dataset.signature = signature;
  const focused = document.activeElement && legend.contains(document.activeElement) ? document.activeElement.dataset.key : null;
  legend.replaceChildren();

  const setHidden = (list, hidden) => {
    for (const key of list) {
      if (hidden) state.mapHiddenRoles.add(key);
      else state.mapHiddenRoles.delete(key);
    }
    refreshActive(true);
  };
  const shortcut = (label, title, action) => {
    const button = element("button", "link-button", label);
    button.type = "button";
    button.title = title;
    button.addEventListener("click", action);
    return button;
  };
  const add = (title, prefix, groups) => {
    const own = keys.filter((key) => key.startsWith(prefix));
    if (!own.length) return;
    const block = element("div", "map-legend-group");
    block.appendChild(element("b", "", `${title}:`));
    for (const key of own) {
      const [network, value] = key.split(":");
      const group = network === "mt"
        ? mtRoleGroup(value === "none" ? null : Number(value))
        : mcTypeGroup(value === "none" ? null : Number(value));
      const label = element("label", `toggle map-role${counts.get(key) ? "" : " muted"}`);
      const box = element("input");
      box.type = "checkbox";
      box.checked = !state.mapHiddenRoles.has(key);
      box.dataset.key = key;
      box.addEventListener("change", () => setHidden([key], !box.checked));
      label.appendChild(box);
      const dot = element("span", "map-dot");
      dot.style.background = group.color;
      label.appendChild(dot);
      label.appendChild(textNode(` ${mapRoleLabel(key)} ${counts.get(key) || 0}`));
      block.appendChild(label);
      if (focused === key) setTimeout(() => box.focus({ preventScroll: true }));
    }
    const actions = element("span", "map-legend-actions");
    actions.appendChild(shortcut("all", `Show every ${title} role`, () => setHidden(own, false)));
    actions.appendChild(shortcut("none", `Hide every ${title} role`, () => setHidden(own, true)));
    if (prefix === "mt:") {
      actions.appendChild(shortcut("routers & repeaters", "Only Router, Router client, Repeater and Router late", () => {
        for (const key of own) {
          const value = key.split(":")[1];
          if (value !== "none" && MT_FORWARDING_ROLES.includes(Number(value))) state.mapHiddenRoles.delete(key);
          else state.mapHiddenRoles.add(key);
        }
        refreshActive(true);
      }));
    }
    block.appendChild(actions);
    legend.appendChild(block);
  };
  if (state.mapMeshtastic) add("Meshtastic", "mt:", MT_ROLE_GROUPS);
  if (state.mapMeshCore) add("MeshCore", "mc:", MC_TYPE_GROUPS);
}

/**
 * Everything with a position that passes the filters, plus what could not be
 * placed and why. The filter options come from every node, filtered or not.
 */
function mapEntries(nodes, meshCoreNodes) {
  const all = [];
  let jenCore = 0;
  if (state.mapMeshtastic) {
    for (const node of nodes) {
      if (isJenCoreContact(node)) {
        jenCore += 1;
        continue;
      }
      all.push({
        entry: {
          key: `mt:${node.num}`, network: "meshtastic", name: nodeLabel(node), id: shortId(node.num), num: node.num,
          lastHeard: node.last_heard, snr: node.snr, hops: node.hops_away, viaMqtt: node.via_mqtt, role: node.role,
          channelKey: node.channel == null ? "" : channelKey(node.channel, node.channel_name),
          channelLabel: node.channel == null ? "" : channelLabel(node.channel, node.channel_name),
          sf: node.sf_tier, sfHeardAt: node.sf_heard_at,
        },
        position: nodePosition(node),
      });
    }
  }
  if (state.mapMeshCore) {
    for (const node of meshCoreNodes) {
      // Rows without a public key are bare one-byte hashes, not known nodes.
      if (!node.public_key) continue;
      all.push({
        entry: {
          key: `mc:${node.node_hash}`, network: "meshcore", name: node.name || `${node.node_hash.slice(0, 8)}…`,
          id: `${node.public_key.slice(0, 8)}…`, type: node.node_type, lastHeard: node.last_heard, sf: node.sf_tier,
          firmware: node.firmware, feat2: node.advert_feat2, feat2Decoded: node.feat2_decoded,
          advert: node.advert,
        },
        position: degreesPosition(node.latitude, node.longitude),
      });
    }
  }
  populateMapFilters(all.map((item) => item.entry));

  const placed = [];
  const invalid = [];
  let without = 0;
  let unticked = 0;
  const roleKeys = new Set(all.map((item) => mapRoleKey(item.entry)));
  const roleCounts = new Map();
  const cutoff = state.mapMaxAge ? Date.now() / 1000 - Number(state.mapMaxAge) : 0;
  for (const { entry, position } of all) {
    if (cutoff && Number(entry.lastHeard) < cutoff) continue;
    if (!mapEntryMatches(entry)) continue;
    const roleKey = mapRoleKey(entry);
    if (position.state === "ok") roleCounts.set(roleKey, (roleCounts.get(roleKey) || 0) + 1);
    if (state.mapHiddenRoles.has(roleKey)) {
      unticked += 1;
      continue;
    }
    if (position.state === "ok") placed.push({ ...entry, lat: Number(position.latitude), lon: Number(position.longitude), text: position.text });
    else if (position.state === "invalid") invalid.push(`${entry.name} (${position.text})`);
    else without += 1;
  }
  renderMapRoleBoxes(roleKeys, roleCounts);
  return { placed, invalid, without, jenCore };
}

function mapPopup(entry) {
  const box = element("div", "map-popup");
  box.appendChild(element("strong", "", entry.name));
  const line = (label, value) => {
    const row = element("div", "");
    row.appendChild(element("span", "muted", `${label} `));
    row.appendChild(value instanceof Node ? value : textNode(value));
    box.appendChild(row);
  };
  line("network", entry.network === "meshtastic" ? `Meshtastic · ${nodeRoleLabel(entry.role)}` : `MeshCore · ${meshCoreNodeTypeLabel(entry.type)}`);
  line("id", element("span", "mono", entry.id));
  if (entry.channelLabel) line("channel", entry.channelLabel);
  if (entry.sf != null) line("SF", nodeSfElement("span", entry.sf, entry.sfHeardAt));
  const firmware = meshCoreFirmwareElement("span", entry.firmware, entry.feat2, entry.feat2Decoded);
  if (firmware) line("firmware", firmware);
  if (entry.advert?.clock_offset != null) line("clock", advertClockCell(entry.advert).firstChild);
  if (entry.advert?.min_hops != null) line("closest", `${entry.advert.min_hops} hop${entry.advert.min_hops === 1 ? "" : "s"}`);
  if (entry.advert?.position_changes > 0) line("moved", `${fmtNum(entry.advert.position_changes)}×`);
  line("position", entry.text);
  line("last heard", timeElement("span", "", entry.lastHeard));
  if (entry.network === "meshtastic") {
    if (entry.snr != null) line("SNR", fmtSnr(entry.snr));
    if (entry.hops != null) line("hops away", String(entry.hops));
    if (entry.viaMqtt) line("via", "MQTT");
    const details = element("button", "button", "Node details");
    details.type = "button";
    details.addEventListener("click", () => openNodeDialog(entry.num));
    box.appendChild(details);
  }
  return box;
}

/**
 * Zoom to where the nodes are. A few far-away positions (MQTT strays, typos)
 * would otherwise zoom the view out to a continent, so with enough nodes the
 * outermost 5% on each side are left outside the initial view; they stay on
 * the map.
 */
function fitMap() {
  const entries = [...mapView.entries.values()];
  if (!mapView.map || !entries.length) return;
  const range = (values) => {
    const sorted = values.slice().sort((a, b) => a - b);
    return entries.length < 20
      ? [sorted[0], sorted[sorted.length - 1]]
      : [percentile(sorted, 0.05), percentile(sorted, 0.95)];
  };
  const [south, north] = range(entries.map((entry) => entry.lat));
  const [west, east] = range(entries.map((entry) => entry.lon));
  mapView.map.fitBounds([[south, west], [north, east]], { padding: [30, 30], maxZoom: 13 });
  mapView.fitted = true;
}

function renderMap(entries) {
  const L = window.L;
  if (!mapView.map) {
    const config = state.uiConfig || {};
    mapView.map = L.map("map", { preferCanvas: true, worldCopyJump: true }).setView([20, 0], 2);
    if (config.map_tile_url) {
      L.tileLayer(config.map_tile_url, { attribution: clean(config.map_attribution || ""), maxZoom: 19 }).addTo(mapView.map);
    } else {
      $("map-note").textContent = "No tile source configured (web.map_tile_url): markers only.";
    }
    mapView.markers = L.layerGroup().addTo(mapView.map);
    mapView.aircraft = L.layerGroup().addTo(mapView.map);
  }
  mapView.markers.clearLayers();
  mapView.entries = new Map(entries.map((entry) => [entry.key, entry]));
  for (const entry of entries) {
    const forwards = mapEntryForwards(entry);
    const marker = L.circleMarker([entry.lat, entry.lon], {
      radius: forwards ? 7 : 6,
      color: "#11111b",
      weight: 1,
      fillColor: mapEntryColor(entry),
      fillOpacity: 0.9,
    });
    marker.bindTooltip(clean(entry.name));
    // Built when opened, so it always shows the latest data for this node.
    marker.bindPopup(() => mapPopup(mapView.entries.get(entry.key) || entry));
    marker.addTo(mapView.markers);
  }
  if (!mapView.fitted) fitMap();
}

/** Aircraft heard in this window are drawn on the map. */
const MAP_AIRCRAFT_AGE = 900;

/** Fixed colours: they sit on light map tiles in both themes. */
function aircraftColor(plane) {
  if (plane.position_quality === "implausible") return "#d20f39";
  if (plane.on_ground) return "#6c6f85";
  return "#fe640b";
}

const PLANE_PATH = "M12 1.5 13.6 8.6 21.5 13v2.1l-7.9-2.4-.5 6.1 2.6 2v1.6L12 21.3l-3.8 1.1v-1.6l2.6-2-.5-6.1-7.9 2.4V13l7.9-4.4Z";

function renderMapAircraft(aircraft) {
  const L = window.L;
  if (!mapView.map) return;
  mapView.aircraft.clearLayers();
  for (const plane of aircraft) {
    if (plane.latitude == null || plane.longitude == null) continue;
    const bad = plane.position_quality === "implausible";
    const points = plane.trail.filter((point) => point[4] !== "implausible").map((point) => [point[0], point[1]]);
    if (points.length > 1) {
      L.polyline(points, { color: aircraftColor(plane), weight: 3, opacity: 0.75, interactive: false }).addTo(mapView.aircraft);
    }
    const angle = plane.track_deg ?? plane.heading_deg;
    const label = clean(plane.callsign || plane.icao).replace(/[&<>"]/g, "");
    const shape = angle == null
      ? `<circle cx="12" cy="12" r="6" fill="${aircraftColor(plane)}" stroke="#11111b" stroke-width="1.5"/>`
      : `<path d="${PLANE_PATH}" fill="${aircraftColor(plane)}" stroke="#11111b" stroke-width="1.2" stroke-linejoin="round"/>`;
    const icon = L.divIcon({
      className: "aircraft-icon",
      html: `<svg viewBox="0 0 24 24" width="26" height="26" style="transform:rotate(${angle ?? 0}deg)">${shape}</svg>` +
        `<span class="aircraft-label${bad ? " bad" : ""}">${label}</span>`,
      iconSize: [26, 26],
      iconAnchor: [13, 13],
    });
    const marker = L.marker([plane.latitude, plane.longitude], { icon, keyboard: false });
    const name = plane.callsign || plane.icao;
    const altitude = plane.on_ground ? "on the ground" : fmtFeet(plane.altitude_ft);
    marker.bindTooltip(clean(`${name} · ${altitude}${bad ? " · implausible position" : ""}`));
    marker.bindPopup(() => {
      const box = element("div", "map-popup");
      box.appendChild(element("b", "", name));
      for (const [label, value] of [
        ["ICAO", plane.icao],
        ["Squawk", plane.squawk || "—"],
        ["Altitude", altitude],
        ["Speed", fmtKnots(plane.ground_speed_kt ?? plane.airspeed_kt)],
        ["Track", fmtDegrees(plane.track_deg ?? plane.heading_deg)],
        ["Position", `${plane.position_quality || "?"}, ${fmtAgo(plane.position_at)}`],
        ["Receiver", gatewayLabel(plane.last_gateway)],
      ]) {
        const emergency = label === "Squawk" && (EMERGENCY_SQUAWKS.has(plane.squawk) || (plane.emergency ?? 0) > 0);
        const red = (label === "Position" && bad) || emergency;
        const line = element("div", red ? "bad-value" : "", `${label}: ${value}`);
        box.appendChild(line);
      }
      return box;
    });
    marker.addTo(mapView.aircraft);
  }
}

async function loadMap(run) {
  await loadUiConfig(run);
  await loadLeaflet();
  const [nodes, meshCoreNodes, aircraft] = await Promise.all([
    state.mapMeshtastic ? fetchJson(run, "/api/nodes") : [],
    state.mapMeshCore ? fetchJson(run, "/api/jraw-nodes?kind=1&limit=2000") : [],
    state.mapAircraft ? fetchJson(run, `/api/adsb/aircraft?max_age=${MAP_AIRCRAFT_AGE}`) : [],
  ]);
  if (nodes.length) setNodeNames(nodes);
  const { placed, invalid, without, jenCore } = mapEntries(nodes, meshCoreNodes);
  // Markers are only rebuilt when a node appears, disappears, moves or is
  // renamed, so an open popup survives ordinary polls.
  const shape = placed.map((entry) => [entry.key, entry.lat, entry.lon, entry.name, entry.type ?? null, entry.role ?? null]);
  const rebuilt = renderIfChanged("map", shape, "", () => renderMap(placed));
  if (!rebuilt) mapView.entries = new Map(placed.map((entry) => [entry.key, entry]));
  renderIfChanged("map-aircraft", aircraft, "", () => renderMapAircraft(aircraft));
  mapView.map.invalidateSize();

  const planes = aircraft.filter((plane) => plane.latitude != null).length;
  $("map-count").textContent = `${placed.length} on the map · ${without} without a position` +
    (jenCore ? ` · ${jenCore} JenCore (JC) contacts left out` : "") +
    (state.mapAircraft ? ` · ${planes} aircraft (last ${MAP_AIRCRAFT_AGE / 60} min)` : "");
  const bad = $("map-invalid");
  bad.hidden = !invalid.length;
  bad.textContent = `${invalid.length} with an invalid position`;
  bad.title = invalid.join("\n");
}

function fact(label, value) {
  const item = element("div", "fact");
  item.appendChild(document.createTextNode(label));
  item.appendChild(element("b", "", value));
  return item;
}

function renderNodeDetail(body, data) {
  const node = data.node;
  const facts = element("div", "node-facts");
  facts.appendChild(fact("Node ID", shortId(node.num)));
  facts.appendChild(fact("Long name", node.long_name || "—"));
  facts.appendChild(fact("Short name", node.short_name || "—"));
  facts.appendChild(fact("Hardware", node.hardware || "—"));
  facts.appendChild(fact("Role", nodeRoleLabel(node.role)));
  const heardFact = fact("Last heard", `${fmtAgo(node.last_heard)} · ${fmtTime(node.last_heard)}`);
  const heardProblem = node.last_heard ? timeProblem(node.last_heard) : null;
  if (heardProblem) {
    heardFact.lastChild.classList.add("bad-value");
    heardFact.title = `timestamp ${heardProblem}`;
  }
  facts.appendChild(heardFact);
  facts.appendChild(fact("SNR", fmtSnr(node.snr)));
  const detailHops = hopsInfo(node.hop_start, node.hop_limit);
  const hopsFact = fact("Hops", detailHops ? detailHops.text : "—");
  if (detailHops && detailHops.bad) {
    hopsFact.lastChild.classList.add("bad-value");
    hopsFact.title = detailHops.title;
  }
  facts.appendChild(hopsFact);
  facts.appendChild(fact("Channel", node.channel == null ? "—" : channelLabel(node.channel, node.channel_name)));
  facts.appendChild(fact("Gateways", gatewayLabels(node.gateways) || "—"));
  facts.appendChild(fact("Battery", node.battery_level == null ? "—" : `${node.battery_level}%`));
  facts.appendChild(fact("Voltage", node.voltage == null ? "—" : `${Number(node.voltage).toFixed(2)} V`));
  facts.appendChild(fact("Channel util", node.channel_utilization == null ? "—" : `${Number(node.channel_utilization).toFixed(1)}%`));
  facts.appendChild(fact("Air util TX", node.air_util_tx == null ? "—" : `${Number(node.air_util_tx).toFixed(1)}%`));
  facts.appendChild(fact("Via", node.via_mqtt ? "MQTT" : "LoRa"));
  facts.appendChild(fact("Source", node.source || "—"));
  facts.appendChild(fact("Public key", node.public_key ? `${node.public_key.slice(0, 16)}…` : "—"));
  const idFact = element("div", "fact");
  idFact.appendChild(document.createTextNode("NodeID kind"));
  const idValue = nodeIdKindElement("b", node);
  idFact.title = idValue.title;
  idFact.appendChild(idValue);
  facts.appendChild(idFact);
  const mqttFact = element("div", "fact");
  mqttFact.appendChild(document.createTextNode("OK to MQTT"));
  const mqttValue = nodeOkMqttElement("b", node);
  mqttFact.title = mqttValue.title;
  mqttFact.appendChild(mqttValue);
  facts.appendChild(mqttFact);
  const positionFact = element("div", "fact");
  positionFact.appendChild(document.createTextNode("Position"));
  const positionValue = element("b");
  positionValue.appendChild(positionContent(node));
  positionFact.appendChild(positionValue);
  facts.appendChild(positionFact);
  body.appendChild(facts);

  const signalHeading = element("h3", "", "Signal by source");
  signalHeading.style.fontSize = "14px";
  body.appendChild(signalHeading);
  const signalBody = element("div", "signal-body");
  body.appendChild(signalBody);
  loadNodeSignalGraph(signalBody, node.num);

  const heading = element("h3", "", `Packets sent (${data.packets.length})`);
  heading.style.fontSize = "14px";
  body.appendChild(heading);
  if (!data.packets.length) {
    body.appendChild(empty("No packets recorded for this node."));
    return;
  }
  const wrap = element("div", "table-wrap");
  const table = element("table", "detail-table");
  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  for (const [label, className] of [
    ["Packet", ""], ["Port", ""], ["Contents", ""], ["Transport", ""], ["Channel", ""],
    ["Bytes", "num"], ["Hops", "num"], ["SNR", "num"], ["RSSI", "num"], ["Relay", ""], ["Via", ""], ["MQTT ok", ""], ["Time", ""],
  ]) {
    headRow.appendChild(element("th", className, label));
  }
  thead.appendChild(headRow);
  table.appendChild(thead);
  const tbody = document.createElement("tbody");
  for (const packet of data.packets) {
    const row = document.createElement("tr");
    row.appendChild(element("td", "mono", `#${packet.packet_id}`));
    const port = element("td", "", packet.portnum_name);
    if (packet.decrypted) port.appendChild(document.createTextNode(" · decrypted"));
    row.appendChild(port);
    const contents = element("td", packet.contents ? "packet-contents readable" : "packet-contents muted", packet.contents || "—");
    if (packet.contents) contents.title = packet.contents;
    row.appendChild(contents);
    row.appendChild(element("td", "", packet.transport_name));
    row.appendChild(element("td", "", channelLabel(packet.channel, packet.channel_name)));
    row.appendChild(element("td", "num", fmtBytes(packet.bytes)));
    // Hops used out of the hop limit the packet started with.
    const packetHops = hopsInfo(packet.hop_start, packet.hop_limit);
    row.appendChild(packetHops ? hopsElement("td", "num", packetHops) : element("td", "num muted", "—"));
    row.appendChild(element("td", "num", fmtSnr(packet.rx_snr)));
    row.appendChild(element("td", "num", fmtRssi(packet.rx_rssi)));
    row.appendChild(element("td", "mono", relayId(packet.relay_node) || "—"));
    row.appendChild(element("td", "", packet.via_mqtt ? "MQTT" : "LoRa"));
    row.appendChild(packetOkMqttElement("td", packet));
    row.appendChild(clockElement("td", "clock-time", packet.received_at));
    tbody.appendChild(row);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
  body.appendChild(wrap);
}

function svgElement(tag, attributes = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  return node;
}

function renderSignalTrack(svg, receptions, metric, label, color, top) {
  const chartLeft = 50;
  const chartRight = 510;
  const height = 38;
  const values = receptions.filter((reception) => reception[metric.key] != null);
  svg.appendChild(
    svgElement("text", { x: 8, y: top + 14, fill: color, "font-size": "10" }),
  ).textContent = label;
  if (!values.length) {
    svg.appendChild(
      svgElement("text", { x: chartLeft, y: top + 18, "font-size": "10" }),
    ).textContent = "no data";
    return;
  }

  const numericValues = values.map((reception) => Number(reception[metric.key]));
  let min;
  let max;
  let clipped = false;
  if (metric.centerZero) {
    const bound = Math.max(1, percentile(numericValues.map((value) => Math.abs(value)), 0.9));
    min = -bound;
    max = bound;
    clipped = numericValues.some((value) => Math.abs(value) > bound);
    metric.scaleBounds = { min, max, clipped };
  } else {
    min = Math.min(...numericValues);
    max = Math.max(...numericValues);
    if (min === max) {
      min -= 1;
      max += 1;
    }
  }
  const first = receptions[0].received_at;
  const last = receptions[receptions.length - 1].received_at;
  const span = Math.max(1, last - first);
  const points = values.map((reception) => {
    const x = chartLeft + ((reception.received_at - first) / span) * (chartRight - chartLeft);
    const value = Math.max(min, Math.min(max, Number(reception[metric.key])));
    const y = top + height - ((value - min) / (max - min)) * height;
    return [x, y, reception];
  });
  const path = points
    .map(([x, y], index) => `${index === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`)
    .join(" ");
  svg.appendChild(
    svgElement("path", { d: path, fill: "none", stroke: color, "stroke-width": "1.8" }),
  );
  for (const [x, y, reception] of points) {
    const circle = svgElement("circle", { cx: x, cy: y, r: 2.4, fill: color });
    const title = svgElement("title");
    title.textContent = `${fmtTime(reception.received_at)} · ${metric.format(reception[metric.key])}`;
    circle.appendChild(title);
    svg.appendChild(circle);
  }
  svg.appendChild(
    svgElement("text", { x: chartLeft, y: top + 10, "font-size": "9" }),
  ).textContent = metric.format(max);
  svg.appendChild(
    svgElement("text", { x: chartLeft, y: top + height + 2, "font-size": "9" }),
  ).textContent = metric.format(min);
}

function renderSignalLegend(samples, metrics) {
  const legend = element("div", "signal-legend");
  for (const metric of metrics) {
    const values = samples
      .map((sample) => sample[metric.key])
      .filter((value) => value != null)
      .map(Number);
    if (!values.length) continue;
    const min = Math.min(...values);
    const max = Math.max(...values);
    const avg = values.reduce((sum, value) => sum + value, 0) / values.length;
    const stddev = Math.sqrt(
      values.reduce((sum, value) => sum + (value - avg) ** 2, 0) / values.length,
    );
    const last = values[values.length - 1];
    const entry = element("div", "legend-entry");
    const swatch = element("span", "legend-swatch");
    swatch.style.background = metric.color;
    entry.appendChild(swatch);
    entry.appendChild(element("span", "", metric.label));
    entry.appendChild(
      element(
        "span",
        "muted",
        `last ${metric.format(last)} · min ${metric.format(min)} · max ${metric.format(max)} · avg ${metric.format(avg)} · σ ${metric.format(stddev)}${metric.scaleBounds?.clipped ? ` · scale ±${metric.format(metric.scaleBounds.max)}` : ""}`,
      ),
    );
    legend.appendChild(entry);
  }
  return legend;
}

function renderNodeSignalGraph(container, receptions) {
  const groups = new Map();
  for (const reception of receptions) {
    const key = reception.receiver || "unknown";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(reception);
  }
  if (!groups.size) {
    container.appendChild(empty("No per-source signal history yet."));
    return;
  }

  for (const [receiver, sourceReceptions] of groups) {
    sourceReceptions.sort((left, right) => left.received_at - right.received_at);
    const block = element("div", "signal-source");
    const title = element("div", "signal-source-title");
    title.appendChild(element("strong", "", gatewayLabel(receiver)));
    title.appendChild(element("span", "muted", `${sourceReceptions.length} receptions`));
    block.appendChild(title);
    const svg = svgElement("svg", { class: "signal-chart", viewBox: "0 0 520 150" });
    const signalMetrics = SIGNAL_METRICS.map((metric) => ({ ...metric }));
    signalMetrics.forEach((metric, index) => {
      renderSignalTrack(svg, sourceReceptions, metric, metric.label, metric.color, 8 + index * 50);
    });
    block.appendChild(svg);
    const legend = renderSignalLegend(sourceReceptions, signalMetrics);
    if (legend.childElementCount) block.appendChild(legend);
    container.appendChild(block);
  }
}

async function loadNodeSignalGraph(container, nodeNum) {
  container.appendChild(empty("loading signal history…"));
  try {
    const receptions = await getJson(`/api/receptions?from_num=${encodeURIComponent(nodeNum)}&limit=1000`);
    container.innerHTML = "";
    renderNodeSignalGraph(container, receptions);
  } catch (error) {
    container.innerHTML = "";
    container.appendChild(empty(`could not load signal history: ${error.message}`));
  }
}

function renderNodeDialog(data) {
  $("node-dialog-title").textContent = nodeLabel(data.node);
  const body = $("node-dialog-body");
  body.innerHTML = "";
  renderNodeDetail(body, data);
}

/** The node-dialog request in flight; a newer click supersedes it. */
let nodeDialogRequest = null;

async function openNodeDialog(num) {
  if (nodeDialogRequest) nodeDialogRequest.abort();
  const controller = new AbortController();
  nodeDialogRequest = controller;
  const dialog = $("node-dialog");
  $("node-dialog-open").href = `/node/${encodeURIComponent(num)}`;
  try {
    const data = await getJson(`/api/nodes/${encodeURIComponent(num)}`, controller.signal);
    if (controller.signal.aborted) return;
    renderNodeDialog(data);
  } catch (error) {
    if (controller.signal.aborted) return;
    console.error(error);
    $("node-dialog-title").textContent = shortId(num);
    const body = $("node-dialog-body");
    body.innerHTML = "";
    const message = empty(`Could not load node ${shortId(num)}: ${error.message}`);
    message.classList.add("bad-value");
    message.setAttribute("role", "alert");
    body.appendChild(message);
  } finally {
    if (nodeDialogRequest === controller) nodeDialogRequest = null;
  }
  if (!dialog.open) dialog.showModal();
}

async function initNodePage(num) {
  document.body.classList.add("node-page");
  $("version").textContent = "node details";
  const main = document.querySelector("main");
  main.innerHTML = "";
  const section = element("section", "node-page-view");
  const head = element("div", "node-page-head");
  const title = element("h1", "", "Node details");
  const back = element("a", "button", "← Back to dashboard");
  back.href = "/";
  head.appendChild(title);
  head.appendChild(back);
  section.appendChild(head);
  const body = element("div");
  section.appendChild(body);
  main.appendChild(section);

  try {
    await loadNodeNames();
    const data = await getJson(`/api/nodes/${encodeURIComponent(num)}`);
    title.textContent = nodeLabel(data.node);
    renderNodeDetail(body, data);
  } catch (error) {
    body.appendChild(empty(`Could not load node: ${error.message}`));
  }
}

function renderRaw(frames) {
  const list = $("raw-list");
  list.innerHTML = "";
  $("raw-count").textContent = `${frames.length} shown`;
  if (!frames.length) {
    list.appendChild(empty("No raw frames yet."));
    return;
  }

  for (const frame of frames) {
    const card = element("div", "raw");
    const head = element("div", "head");
    head.appendChild(element("span", `kind ${frame.kind_name}`, frame.kind_name.toUpperCase()));
    const gateway = element("span", "", gatewayLabel(frame.gateway_id));
    gateway.title = frame.gateway_id;
    head.appendChild(gateway);
    head.appendChild(element("span", "muted", frame.source === "mqtt" ? "source MQTT" : frame.source === "udp" ? "source UDP" : "source PHY"));
    if (frame.decrypted) head.appendChild(decryptedTag());
    if (frame.region_code != null) {
      const region = element("span", "region-tag");
      region.appendChild(textNode("region "));
      region.appendChild(meshCoreRegionElement(frame));
      head.appendChild(region);
    }
    if (frame.source !== "mqtt" && frame.kind_name !== "meshtastic") {
      head.appendChild(element("span", "muted", `seq ${frame.sequence}`));
    }
    head.appendChild(timeElement("span", "time", frame.received_at));
    card.appendChild(head);

    const grid = element("div", "grid");
    const add = (label, value, problem = null) => {
      if (value === null || value === undefined || value === "") return;
      const item = element("div", problem ? "bad-value" : "");
      item.appendChild(element("b", "", `${label}: `));
      item.appendChild(value instanceof Node ? value : textNode(value));
      if (problem) item.title = problem;
      grid.appendChild(item);
    };
    add("length", `${frame.frame_len} B`);
    add("route", frame.route_name);
    add("payload", frame.payload_name);
    const forged = frame.advert_signature === false
      ? "This advert's signature does not check out: forged, or damaged on the way. MeshCore drops it, so the node list ignores it."
      : null;
    add("node", frame.node_name, announceProblem(frame.announce) || forged);
    if (frame.advert_signature != null) add("signature", frame.advert_signature ? "valid" : "INVALID", forged);
    if (!frame.announce && announceProblem(null, frame)) add("announce", "invalid", announceProblem(null, frame));
    addAnnounceDetails(add, frame);
    const tracing = Boolean(frame.trace && frame.trace.length);
    if (tracing || (frame.path && frame.path.length)) {
      add(tracing ? "trace route" : "path", meshCorePathElement(frame));
    } else {
      add("path", frame.path_hex);
    }
    add("path hash size", frame.path_hash_size == null ? null : `${frame.path_hash_size} B`);
    if (frame.kind === 1) add("last hop", lastHopElement(frame.last_hop));
    add("node type", frame.node_type == null ? null : meshCoreNodeTypeLabel(frame.node_type));
    if (frame.advert_feat1 != null) add("FEAT1", hex16(frame.advert_feat1));
    if (frame.advert_feat2 != null) add("FEAT2", `${hex16(frame.advert_feat2)}${frame.feat2_decoded ? ` (${frame.feat2_decoded})` : ""}`);
    add("firmware", meshCoreFirmwareElement("span", frame.firmware, frame.advert_feat2, frame.feat2_decoded));
    add("text", frame.payload_text);
    add("sender", frame.sender ? hashMatchElement(frame.sender) : frame.sender_hash);
    add("destination", frame.destination ? hashMatchElement(frame.destination) : frame.destination_hash);
    add("channel", frame.channel_hash == null ? null : meshCoreChannelElement(frame));
    if (frame.region_code != null) add("region", meshCoreRegionElement(frame));
    if (frame.latitude != null && frame.longitude != null) {
      const position = degreesPosition(frame.latitude, frame.longitude);
      add("position", degreesPositionContent(frame.latitude, frame.longitude), position.state === "invalid" ? "coordinates out of range" : null);
    }
    if (frame.sent_at != null) {
      const sentProblem = rxTimeProblem(frame.sent_at, frame.received_at);
      add("sender clock", fmtTime(frame.sent_at), sentProblem ? `timestamp ${sentProblem}` : null);
    }
    add("RSSI", fmtRssi(frame.rx_rssi));
    add("SNR", fmtSnr(frame.rx_snr));
    add("Δf", frame.frequency_error == null ? null : `${Math.round(Number(frame.frequency_error))} Hz`);
    add("CR", frame.coding_rate == null ? null : Number(frame.coding_rate) + 4);
    const frameSf = sfTierInfo(frame.sf_tier);
    if (frameSf) add("SF", frameSf.text, frameSf.bad ? frameSf.title : null);
    const frameRxProblem = rxTimeProblem(frame.rx_time, null);
    add("rx time", fmtTime(frame.rx_time), frameRxProblem ? `timestamp ${frameRxProblem}` : null);
    if (frame.public_key) add("public key", `${frame.public_key.slice(0, 16)}…`);
    card.appendChild(grid);

    const details = document.createElement("details");
    details.appendChild(element("summary", "", "raw hex"));
    details.appendChild(element("code", "hex", frame.frame_hex));
    card.appendChild(details);
    list.appendChild(card);
  }
}

async function loadRaw(run) {
  await loadNodeNames(run);
  const kind = state.rawKind;
  const query = kind === "" ? "" : `?kind=${encodeURIComponent(kind)}`;
  const frames = await fetchJson(run, `/api/raw${query}`);
  renderIfChanged("raw", frames, `${kind}|${state.nodeNamesVersion}`, () => renderRaw(frames));
}

function renderRecentReceptions(receptions) {
  const list = $("receptions-list");
  list.innerHTML = "";
  $("receptions-count").textContent = `${receptions.length} shown`;
  if (!receptions.length) {
    list.appendChild(empty("No packet receptions yet."));
    return;
  }
  for (const reception of receptions) {
    const card = element("div", "raw");
    const head = element("div", "head");
    head.appendChild(element("span", "kind jencore", `#${reception.packet_id}`));
    head.appendChild(element("span", "mono", shortId(reception.from_num)));
    const receiver = element("span", "muted", gatewayLabel(reception.receiver));
    if (reception.receiver) receiver.title = reception.receiver;
    head.appendChild(receiver);
    head.appendChild(element("span", "muted", reception.source));
    if (reception.decrypted) head.appendChild(decryptedTag());
    head.appendChild(timeElement("span", "time", reception.received_at));
    card.appendChild(head);

    const grid = element("div", "grid");
    const add = (label, value, problem = null) => {
      if (value === null || value === undefined || value === "") return;
      const item = element("div", problem ? "bad-value" : "");
      item.appendChild(element("b", "", `${label}: `));
      item.appendChild(value instanceof Node ? value : textNode(value));
      if (problem) item.title = problem;
      grid.appendChild(item);
    };
    add("channel", channelLabel(reception.channel, reception.channel_name));
    add("relay", reception.relay_node ? relayId(reception.relay_node) : null);
    add("SNR", fmtSnr(reception.rx_snr));
    add("RSSI", fmtRssi(reception.rx_rssi));
    add("Δf", reception.rx_frequency_error == null ? null : `${Math.round(Number(reception.rx_frequency_error))} Hz`);
    add("CR", reception.rx_coding_rate == null ? null : Number(reception.rx_coding_rate) + 4);
    const receptionSf = sfTierInfo(reception.rx_sf_tier);
    if (receptionSf) add("SF", receptionSf.text, receptionSf.bad ? receptionSf.title : null);
    const receptionHops = hopsInfo(reception.hop_start, reception.hop_limit);
    if (receptionHops) add("hops", receptionHops.text, receptionHops.bad ? receptionHops.title : null);
    const receptionRxProblem = rxTimeProblem(reception.rx_time, reception.received_at);
    add("rx time", fmtTime(reception.rx_time), receptionRxProblem ? `timestamp ${receptionRxProblem}` : null);
    card.appendChild(grid);
    list.appendChild(card);
  }
}

/** Who sent a UDP transmission: the node, or the address until it is known. */
function udpSenderLabel(num, ip) {
  return num == null ? ip : gatewayLabel(shortId(num));
}

function renderUdp(overview) {
  const senders = $("udp-senders");
  senders.replaceChildren();
  for (const sender of overview.senders) {
    const card = element("div", "card");
    card.appendChild(element("div", "label", udpSenderLabel(sender.num, sender.ip)));
    card.appendChild(element("div", "value", String(sender.relayed)));
    const note = element("div", "sub", `relayed in 24 h · ${sender.own} own · ${sender.ip}`);
    note.title = sender.num == null
      ? "Not identified yet: its next packet of its own will say which node this is."
      : shortId(sender.num);
    card.appendChild(note);
    senders.appendChild(card);
  }
  const rows = overview.transmissions;
  $("receptions-count").textContent = `${rows.length} shown`;
  const body = $("udp-body");
  body.replaceChildren();
  if (!rows.length) {
    const row = element("tr");
    const cell = element("td", "muted", "Nothing heard over UDP yet. It needs [web.udp] enabled, a node on this LAN with UDP broadcast on, and a firewall that lets the group in.");
    cell.colSpan = 10;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  for (const item of rows) {
    const row = element("tr");
    row.appendChild(clockElement("td", "clock-time", item.received_at, ` · #${item.packet_id}`));
    const sender = element("td", "", udpSenderLabel(item.sender_num, item.sender_ip));
    sender.title = `${item.sender_num == null ? "unknown node" : shortId(item.sender_num)} at ${item.sender_ip}, relay byte ${relayId(item.relay_node) || "0x00"}`;
    row.appendChild(sender);
    row.appendChild(element("td", item.own ? "muted" : "", item.own ? "own" : "↻ relay"));
    const from = element("td", "", gatewayLabel(shortId(item.from_num)));
    from.title = shortId(item.from_num);
    row.appendChild(from);
    const to = element("td", "", Number(item.to_num) === 0xffffffff ? "broadcast" : gatewayLabel(shortId(item.to_num)));
    to.title = shortId(item.to_num);
    row.appendChild(to);
    row.appendChild(element("td", "", item.portnum_name));
    const hops = hopsInfo(item.hop_start, item.hop_limit);
    row.appendChild(hopsElement("td", "num", hops));
    row.appendChild(element("td", `num ${snrQuality(item.rx_snr)}`.trim(), fmtSnr(item.rx_snr)));
    row.appendChild(element("td", "num", fmtRssi(item.rx_rssi)));
    row.appendChild(element("td", "num", fmtBytes(item.bytes)));
    body.appendChild(row);
  }
}

function showReceptionsView() {
  const matrix = state.receptionsView === "matrix";
  $("receptions-list").hidden = state.receptionsView !== "live";
  $("receptions-udp").hidden = state.receptionsView !== "udp";
  $("receptions-matrix").hidden = !matrix;
  for (const id of ["matrix-limit", "matrix-networks", "matrix-mqtt-toggle", "matrix-diag-toggle"]) $(id).hidden = !matrix;
  for (const button of document.querySelectorAll("#receptions-view button")) {
    const active = button.dataset.view === state.receptionsView;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
  }
}

/** LoRa SNR bands for tinting matrix cells. */
function snrQuality(snr) {
  if (snr == null) return "";
  const value = Number(snr);
  if (value >= 0) return "q-good";
  if (value >= -7) return "q-ok";
  return "q-weak";
}

function matrixCellTitle(cell, packet) {
  const lines = [`${gatewayLabel(cell.receiver)} (${cell.receiver}) via ${cell.source}`];
  const after = Number(cell.received_at) - Number(packet.received_at);
  lines.push(`first copy ${fmtTime(cell.received_at)}${after > 0 ? ` (+${fmtDuration(after)} after the first receiver)` : ""}`);
  lines.push(`SNR ${fmtSnr(cell.rx_snr)} · RSSI ${fmtRssi(cell.rx_rssi)}`);
  const hops = hopsInfo(cell.hop_start, cell.hop_limit);
  if (hops) lines.push(`hops used/start ${hops.text}${hops.bad ? ` (${hops.title})` : ""}`);
  else if (cell.hops != null) lines.push(`hops ${cell.hops}`);
  const relay = matrixRelay(cell);
  if (relay) lines.push(relay.title);
  if (cell.rx_frequency_error != null) lines.push(`Δf ${Math.round(Number(cell.rx_frequency_error))} Hz`);
  if (cell.rx_coding_rate != null) lines.push(`CR 4/${Number(cell.rx_coding_rate) + 4}`);
  const sf = sfTierInfo(cell.rx_sf_tier);
  if (sf) lines.push(`${sf.text}${sf.bad ? ` (${sf.title})` : ""}`);
  const rxProblem = rxTimeProblem(cell.rx_time, cell.received_at);
  if (rxProblem) lines.push(`rx time ${fmtTime(cell.rx_time)}: ${rxProblem}`);
  if (cell.copies > 1) lines.push(`${cell.copies} copies from this receiver`);
  return lines.join("\n");
}

/**
 * A receiver's own packet (sender == receiver) was sent, not heard: the radio
 * reports it with hop_start 0, so it is labelled instead of flagged as an
 * inconsistent hop count. The raw fields stay in the tooltip.
 */
function matrixOwnCell(cell, packet) {
  const td = element("td", "matrix-cell matrix-own", "own packet");
  td.title = `${gatewayLabel(cell.receiver)} sent this packet itself (not a reception)\n` +
    `reported ${fmtTime(cell.received_at)} · hop_start ${cell.hop_start ?? "—"}, hop_limit ${cell.hop_limit ?? "—"}` +
    `${cell.copies > 1 ? `\n${cell.copies} copies` : ""}`;
  return td;
}

/**
 * Who handed a copy to the receiver: the last byte of the Meshtastic relay
 * (that is all the packet carries; the tooltip lists known nodes ending in
 * it), or the last MeshCore repeater. Null when the copy does not say.
 */
function matrixRelay(cell) {
  if (cell.last_hop) {
    const node = cell.last_hop.node;
    const name = node.candidates === 1 && node.names.length ? node.names[0] : null;
    if (cell.last_hop.via === "sender") {
      return { text: "direct", title: `heard straight from the sender (${node.hash}), no repeater in between`, unknown: false };
    }
    const guesses = node.candidates > 1 ? ` (${node.candidates} candidates: ${node.names.join(", ")})` : node.candidates === 0 ? " (no known repeater)" : "";
    return { text: name || node.hash, title: `last repeater ${node.hash}${name ? ` · ${name}` : guesses}`, unknown: !name };
  }
  const byte = relayId(cell.relay_node);
  if (!byte) {
    // A copy that hopped was handed over by some relay; the receiver just
    // did not report which (some firmware never fills relay_node).
    const hopped = cell.hop_start != null && cell.hop_limit != null && Number(cell.hop_start) > Number(cell.hop_limit);
    return hopped
      ? { text: "?", title: `relay unknown: the copy had hopped, but the receiver reported no relay node (relay_node 0)`, unknown: true }
      : null;
  }
  const last = Number(cell.relay_node) & 0xff;
  const names = [];
  for (const [num, name] of state.nodeNames) {
    if ((num & 0xff) === last) names.push(name);
  }
  const hint = names.length === 0 ? "no known node ends in it" : names.length <= 4 ? `known nodes ending in it: ${names.join(", ")}` : `${names.length} known nodes end in it`;
  return { text: byte, title: `relayed by ${byte} (last byte of the relay's node id; ${hint})`, unknown: true };
}

function matrixCell(cell, packet) {
  if (packet.network === "meshtastic" && nodeNumFromId(cell.receiver) === Number(packet.from_num)) return matrixOwnCell(cell, packet);
  const td = element("td", `matrix-cell ${snrQuality(cell.rx_snr)}`.trim());
  td.title = matrixCellTitle(cell, packet);
  td.appendChild(element("div", "", `${cell.rx_rssi == null ? "—" : cell.rx_rssi} · ${cell.rx_snr == null ? "—" : fmtOneDecimal(cell.rx_snr)}`));
  const second = element("div", "muted");
  const hops = hopsInfo(cell.hop_start, cell.hop_limit);
  if (hops) second.appendChild(hopsElement("span", "", hops, "hops "));
  else second.appendChild(element("span", "", cell.hops != null ? `hops ${cell.hops}` : "hops ?"));
  if (cell.copies > 1) second.appendChild(element("span", "", ` ×${cell.copies}`));
  td.appendChild(second);
  const relay = matrixRelay(cell);
  if (relay) td.appendChild(element("div", `matrix-relay${relay.unknown ? " muted" : ""}`, `↪ ${relay.text}`));
  if (state.matrixDiag) {
    const diagnostics = rxDiagnosticsElement(cell);
    if (diagnostics) {
      const third = element("div", "matrix-diag");
      third.appendChild(diagnostics);
      td.appendChild(third);
    }
  }
  if (rxTimeProblem(cell.rx_time, cell.received_at) || (hops && hops.bad) || (sfTierInfo(cell.rx_sf_tier) || {}).bad) {
    td.classList.add("matrix-bad");
  }
  return td;
}

const MATRIX_NETWORKS = {
  meshtastic: { name: "Meshtastic", short: "MT" },
  meshcore: { name: "MeshCore", short: "MC" },
  reticulum: { name: "Reticulum", short: "RN" },
};

/** From, type and channel cells of one matrix row, for any network. */
function matrixPacketCells(packet) {
  if (packet.network === "meshtastic") {
    const from = element("td", "matrix-fixed");
    const link = element("a", "", traceNodeLabel(packet.from_num));
    link.href = "#";
    link.title = `${shortId(packet.from_num)} · packet ${packet.packet_id}`;
    link.addEventListener("click", (event) => {
      event.preventDefault();
      openNodeDialog(packet.from_num);
    });
    from.appendChild(link);
    const port = packet.portnum_name ? packet.portnum_name.replace(/_APP$/, "") : "Encrypted";
    return [
      from,
      element("td", `matrix-fixed${packet.portnum_name ? "" : " muted"}`, port),
      element("td", "matrix-fixed", channelLabel(packet.channel, packet.channel_name)),
    ];
  }
  const from = element("td", `matrix-fixed${packet.from_label ? "" : " muted"}`, packet.from_label || "—");
  from.title = `${MATRIX_NETWORKS[packet.network].name} packet${packet.packet_hash ? ` ${packet.packet_hash}` : ""}`;
  const type = element("td", "matrix-fixed", packet.type_label || "unparsed");
  let channel;
  if (packet.network === "reticulum") {
    channel = element("td", "matrix-fixed mono", packet.destination ? `→ ${packet.destination.slice(0, 8)}…` : "—");
    if (packet.destination) channel.title = `destination ${packet.destination}`;
  } else {
    const label = packet.channel_label;
    channel = element("td", `matrix-fixed${!label || /\(no key\)$/.test(label) ? " muted" : ""}`, label || "—");
  }
  return [from, type, channel];
}

function renderReceptionMatrix(matrix) {
  const table = $("matrix-table");
  table.replaceChildren();
  const packets = matrix.packets || [];
  const receivers = (matrix.receivers || []).filter((receiver) => state.matrixMqtt || receiver.source === "physical");
  const networks = new Set(packets.map((packet) => packet.network));
  const mixed = state.matrixNetworks.size > 1;
  const perNetwork = [...networks].map((network) => `${packets.filter((packet) => packet.network === network).length} ${MATRIX_NETWORKS[network].name}`);
  $("receptions-count").textContent = `${packets.length} packets${mixed && packets.length ? ` (${perNetwork.join(", ")})` : ""} · ${receivers.length} receivers`;
  if (!packets.length) {
    $("receptions-matrix").querySelector(".matrix-wrap").hidden = true;
    return;
  }
  $("receptions-matrix").querySelector(".matrix-wrap").hidden = false;

  const head = element("thead");
  const headRow = element("tr");
  const only = state.matrixNetworks.size === 1 ? [...state.matrixNetworks][0] : null;
  const fixed = mixed
    ? ["Heard", "Net", "From", "Type", "Channel"]
    : ["Heard", "From", only === "meshtastic" ? "Port" : "Type", only === "reticulum" ? "Destination" : "Channel"];
  for (const label of fixed) headRow.appendChild(element("th", "matrix-fixed", label));
  for (const receiver of receivers) {
    const th = element("th", `matrix-col ${receiver.source === "physical" ? "lora" : "mqtt"}`);
    th.title = `${receiver.receiver} via ${receiver.source}: heard ${receiver.packets} of these ${packets.length} packets`;
    th.appendChild(element("div", "", gatewayLabel(receiver.receiver)));
    th.appendChild(element("div", "muted", `${packetSourceLabel(receiver.source)} · ${receiver.packets}/${packets.length}`));
    headRow.appendChild(th);
  }
  head.appendChild(headRow);
  table.appendChild(head);

  const body = element("tbody");
  for (const packet of packets) {
    const row = element("tr");
    row.appendChild(clockElement("td", "matrix-fixed", packet.received_at));
    if (mixed) {
      const net = MATRIX_NETWORKS[packet.network];
      const badge = element("td", `matrix-fixed matrix-net ${packet.network}`, net.short);
      badge.title = net.name;
      row.appendChild(badge);
    }
    for (const td of matrixPacketCells(packet)) row.appendChild(td);
    const cells = new Map(packet.cells.map((cell) => [`${cell.source}|${cell.receiver}`, cell]));
    for (const receiver of receivers) {
      const cell = cells.get(`${receiver.source}|${receiver.receiver}`);
      row.appendChild(cell ? matrixCell(cell, packet) : element("td", "matrix-empty", "·"));
    }
    body.appendChild(row);
  }
  table.appendChild(body);
}

async function loadReceptions(run) {
  await loadNodeNames(run);
  showReceptionsView();
  if (state.receptionsView === "matrix") {
    if (!state.matrixNetworks.size) {
      $("matrix-table").replaceChildren();
      $("receptions-count").textContent = "tick at least one network";
      renderSignatures.delete("reception-matrix");
      renderedFrom.delete("reception-matrix");
      return;
    }
    const networks = [...state.matrixNetworks].sort().join(",");
    const matrix = await fetchJson(run, `/api/reception-matrix?limit=${encodeURIComponent(state.matrixLimit)}&networks=${networks}`);
    renderIfChanged(
      "reception-matrix",
      matrix,
      `${state.nodeNamesVersion}|${state.matrixMqtt}|${state.matrixDiag}|${networks}`,
      () => renderReceptionMatrix(matrix),
    );
    return;
  }
  if (state.receptionsView === "udp") {
    const overview = await fetchJson(run, "/api/udp?limit=200");
    renderIfChanged("udp", overview, String(state.nodeNamesVersion), () => renderUdp(overview));
    return;
  }
  const receptions = await fetchJson(run, "/api/receptions?limit=200");
  renderIfChanged("receptions", receptions, String(state.nodeNamesVersion), () =>
    renderRecentReceptions(receptions),
  );
}

/**
 * The refresh in flight, if any: { tab, controller, signal, promise }.
 * Every load for the dashboard goes through one run at a time. A forced
 * refresh (tab switch, filter change, Refresh button) aborts the run in flight
 * and starts its own, so it is never dropped and a superseded run can never
 * render. Requests time out (FETCH_TIMEOUT_MS), so a run always ends.
 */
let currentRun = null;
/** Tab and time of the latest refresh run started (for SLOW_POLL_TABS). */
const lastRefresh = { tab: "", at: 0 };

function refreshActive(force = false) {
  if (currentRun) {
    if (!force) return currentRun.promise;
    currentRun.controller.abort();
  }
  const controller = new AbortController();
  const run = { tab: state.tab, controller, signal: controller.signal, promise: null };
  currentRun = run;
  lastRefresh.tab = run.tab;
  lastRefresh.at = Date.now();
  run.promise = runRefresh(run, force).finally(() => {
    if (currentRun === run) currentRun = null;
  });
  return run.promise;
}

/** An expanded <details> in the tab would be lost by rebuilding its list. */
function tabHasOpenDetails(tab) {
  return Boolean(document.querySelector(`#tab-${tab} details[open]`));
}

function setRefreshPaused(paused) {
  $("refresh-paused").hidden = !paused;
}

async function runRefresh(run, force) {
  const tab = run.tab;
  // Keep expanded details open across the auto-refresh: the tab body is left
  // alone, but the status header still updates and the footer says so.
  const paused = !force && tabHasOpenDetails(tab);
  try {
    if (!paused && ((tab === "stats" && state.statsFamily === "mt") || tab === "channels")) {
      // The status changes every second; the stats are fetched without it
      // so an unchanged result comes back as 304.
      const [status, data] = await Promise.all([
        fetchJson(run, "/api/status"),
        fetchJson(run, "/api/stats?status=false"),
      ]);
      renderStatus(status);
      if (tab === "stats") {
        renderIfChanged("stats", data.stats, "", () => renderStats(data.stats));
        await loadBreakdown(run, "mt");
      } else {
        const channels = data.stats.channels;
        renderIfChanged("channels", channels, "", () => renderChannels(channels));
      }
    } else {
      const status = await fetchJson(run, "/api/status");
      renderStatus(status);
      if (paused) {
        // Body intentionally not refreshed.
      } else if (tab === "stats") {
        await loadJrawStats(run);
        await loadBreakdown(run, state.statsFamily);
      } else if (tab === "chat") {
        await loadChat(run);
      } else if (tab === "nodes") {
        await loadNodes(run);
      } else if (tab === "map") {
        await loadMap(run);
      } else if (tab === "aircraft") {
        await loadAircraft(run);
      } else if (tab === "telemetry") {
        await loadTelemetry(run);
      } else if (tab === "nexus") {
        await loadNexus(run);
      } else if (tab === "packets") {
        await loadPackets(run);
      } else if (tab === "raw") {
        await loadRaw(run);
      } else if (tab === "receptions") {
        await loadReceptions(run);
      } else if (tab === "traces") {
        await loadTraces(run);
      } else if (tab === "sources") {
        const sources = status.sources || [];
        const [gateways, telemetry] = await Promise.all([
          fetchJson(run, "/api/meshcore-gateways"),
          fetchJson(run, "/api/telemetry/latest?max_age=86400").catch(() => []),
        ]);
        state.meshCoreGateways = gateways;
        renderIfChanged("sources", sources, `${gateways.join(",")}|${JSON.stringify(telemetry)}`, () => renderSources(sources, telemetry));
      }
    }
    if (run.signal.aborted) return;
    setRefreshPaused(paused);
    refreshAgoLabels();
    $("last-refresh").textContent = `updated ${new Date().toLocaleTimeString()}`;
  } catch (error) {
    // A superseded run is not an error; its successor reports the outcome.
    if (run.signal.aborted) return;
    console.error(error);
    $("last-refresh").textContent = `error: ${error.message}`;
  }
}

function selectTab(tab) {
  state.tab = tab;
  for (const button of document.querySelectorAll("#tabs button")) {
    button.classList.toggle("active", button.dataset.tab === tab);
    button.setAttribute("aria-selected", button.dataset.tab === tab ? "true" : "false");
  }
  for (const panel of document.querySelectorAll(".panel")) {
    panel.classList.toggle("active", panel.id === `tab-${tab}`);
  }
  refreshActive(true);
}

function bind() {
  for (const button of document.querySelectorAll("#tabs button")) {
    button.addEventListener("click", () => selectTab(button.dataset.tab));
  }
  // Each toolbar belongs to the active tab, so every control forces a refresh
  // of that tab; the forced run supersedes whatever was in flight.
  $("chat-channel").addEventListener("change", (event) => {
    state.channel = event.target.value;
    refreshActive(true);
  });
  $("chat-network").addEventListener("change", (event) => {
    state.chatNetwork = event.target.value;
    refreshActive(true);
  });
  for (const button of document.querySelectorAll("#traces-family button")) {
    button.addEventListener("click", () => {
      state.tracesFamily = button.dataset.family;
      for (const other of document.querySelectorAll("#traces-family button")) {
        const active = other === button;
        other.classList.toggle("active", active);
        other.setAttribute("aria-selected", active ? "true" : "false");
      }
      refreshActive(true);
    });
  }
  $("raw-kind").addEventListener("change", (event) => {
    state.rawKind = event.target.value;
    refreshActive(true);
  });
  for (const id of [
    "chat-refresh",
    "raw-refresh",
    "receptions-refresh",
    "traces-refresh",
    "channels-refresh",
    "sources-refresh",
    "packet-refresh",
  ]) {
    $(id).addEventListener("click", () => refreshActive(true));
  }
  for (const [id, key] of [
    ["jraw-payload", "jrawPayload"],
    ["jraw-route", "jrawRoute"],
    ["jraw-channel", "jrawChannel"],
    ["jraw-decrypted", "jrawDecrypted"],
    ["jraw-region", "jrawRegion"],
    ["jraw-hash-size", "jrawHashSize"],
  ]) {
    $(id).addEventListener("change", (event) => {
      state[key] = event.target.value;
      refreshActive(true);
    });
  }
  let jrawSearchTimer = 0;
  $("jraw-search").addEventListener("input", (event) => {
    state.jrawSearch = event.target.value;
    clearTimeout(jrawSearchTimer);
    jrawSearchTimer = setTimeout(() => refreshActive(true), 2 * SEARCH_DEBOUNCE_MS);
  });
  // Payload and route numbers mean different things per network.
  $("packet-family").addEventListener("change", () => {
    for (const key of ["jrawPayload", "jrawRoute", "jrawChannel", "jrawDecrypted", "jrawRegion", "jrawSearch", "jrawHashSize"]) state[key] = "";
    $("jraw-search").value = "";
    $("jraw-decrypted").value = "";
  });
  for (const [id, key] of [
    ["packet-family", "packetFamily"],
    ["packet-protocol", "packetProtocol"],
    ["packet-channel", "packetChannel"],
    ["packet-gateway", "packetGateway"],
    ["packet-source", "packetSource"],
    ["packet-decrypted", "packetDecrypted"],
    ["packet-okmqtt", "packetOkMqtt"],
  ]) {
    $(id).addEventListener("change", (event) => {
      state[key] = event.target.value;
      refreshActive(true);
    });
  }
  $("aircraft-max-age").addEventListener("change", (event) => {
    state.aircraftMaxAge = event.target.value;
    refreshActive(true);
  });
  $("aircraft-search").addEventListener("input", (event) => {
    state.aircraftSearch = event.target.value;
    refreshActive(true);
  });
  $("telemetry-search").addEventListener("input", (event) => {
    state.telemetrySearch = event.target.value;
    refreshActive(true);
  });
  let nexusSearchTimer = 0;
  $("nexus-search").addEventListener("input", (event) => {
    state.nexusSearch = event.target.value;
    clearTimeout(nexusSearchTimer);
    nexusSearchTimer = setTimeout(() => refreshActive(true), SEARCH_DEBOUNCE_MS);
  });
  for (const [id, key] of [["nexus-firmware", "nexusFirmware"], ["nexus-ex-scope", "nexusExScope"], ["nexus-ex-kind", "nexusExKind"]]) {
    $(id).addEventListener("change", (event) => {
      state[key] = event.target.value;
      state.nexusExShow = 40;
      refreshActive(true);
    });
  }
  for (const button of document.querySelectorAll("#telemetry-scope button")) {
    button.addEventListener("click", () => {
      state.telemetryScope = button.dataset.scope;
      for (const other of document.querySelectorAll("#telemetry-scope button")) {
        other.classList.toggle("active", other === button);
        other.setAttribute("aria-pressed", other === button ? "true" : "false");
      }
      refreshActive(true);
    });
  }
  $("aircraft-frames-all").addEventListener("click", () => {
    state.aircraftIcao = null;
    refreshActive(true);
  });
  for (const [id, key] of [
    ["map-meshtastic", "mapMeshtastic"],
    ["map-meshcore", "mapMeshCore"],
    ["map-aircraft", "mapAircraft"],
  ]) {
    $(id).addEventListener("change", (event) => {
      state[key] = event.target.checked;
      refreshActive(true);
    });
  }
  for (const [id, key] of [
    ["map-max-age", "mapMaxAge"],
    ["map-channel", "mapChannel"],
    ["map-sf", "mapSf"],
    ["map-via", "mapVia"],
    ["matrix-limit", "matrixLimit"],
  ]) {
    $(id).addEventListener("change", (event) => {
      state[key] = event.target.value;
      refreshActive(true);
    });
  }
  for (const [id, key] of [
    ["matrix-mqtt", "matrixMqtt"],
    ["matrix-diag", "matrixDiag"],
  ]) {
    $(id).addEventListener("change", (event) => {
      state[key] = event.target.checked;
      refreshActive(true);
    });
  }
  for (const box of document.querySelectorAll("#matrix-networks input[data-network]")) {
    box.addEventListener("change", () => {
      if (box.checked) state.matrixNetworks.add(box.dataset.network);
      else state.matrixNetworks.delete(box.dataset.network);
      refreshActive(true);
    });
  }
  for (const button of document.querySelectorAll("#receptions-view button")) {
    button.addEventListener("click", () => {
      state.receptionsView = button.dataset.view;
      showReceptionsView();
      refreshActive(true);
    });
  }
  $("map-fit").addEventListener("click", fitMap);
  for (const button of document.querySelectorAll("#stats-family button")) {
    button.addEventListener("click", () => {
      state.statsFamily = button.dataset.family;
      showStatsFamily();
      refreshActive(true);
    });
  }
  for (const header of document.querySelectorAll("th[data-jsort]")) {
    const sortBy = () => {
      const key = header.dataset.jsort;
      if (state.jrawSort === key) {
        state.jrawSortDir = state.jrawSortDir === "asc" ? "desc" : "asc";
      } else {
        state.jrawSort = key;
        state.jrawSortDir = ["last_heard", "first_heard", "frames", "sf"].includes(key) ? "desc" : "asc";
      }
      renderJrawNodes();
    };
    header.tabIndex = 0;
    header.addEventListener("click", sortBy);
    header.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      sortBy();
    });
  }
  updateJrawSortHeaders();
  $("node-family").addEventListener("change", (event) => {
    state.nodeFamily = event.target.value;
    // Types, gateways and details differ between MeshCore and Reticulum; search and Last heard carry over.
    for (const key of ["nodeJType", "nodeJGateway", "nodeMcFirmware", "nodeMcRegion", "nodeMcHash", "nodeJFlag"]) state[key] = "";
    refreshActive(true);
  });
  let searchTimer = 0;
  $("node-search").addEventListener("input", (event) => {
    state.nodeSearch = event.target.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(renderActiveNodes, SEARCH_DEBOUNCE_MS);
  });
  $("node-age-filter").addEventListener("change", (event) => {
    state.nodeAge = event.target.value;
    renderActiveNodes();
  });
  for (const [id, key] of [
    ["node-jtype-filter", "nodeJType"],
    ["node-jgateway-filter", "nodeJGateway"],
    ["node-mcfw-filter", "nodeMcFirmware"],
    ["node-mcregion-filter", "nodeMcRegion"],
    ["node-mchash-filter", "nodeMcHash"],
    ["node-jflag-filter", "nodeJFlag"],
  ]) {
    $(id).addEventListener("change", (event) => {
      state[key] = event.target.value;
      renderJrawNodes();
    });
  }
  $("node-role-filter").addEventListener("change", (event) => {
    state.nodeRole = event.target.value;
    renderNodes();
  });
  $("node-via-filter").addEventListener("change", (event) => {
    state.nodeVia = event.target.value;
    renderNodes();
  });
  $("node-hardware-filter").addEventListener("change", (event) => {
    state.nodeHardware = event.target.value;
    renderNodes();
  });
  $("node-channel-filter").addEventListener("change", (event) => {
    state.nodeChannel = event.target.value;
    renderNodes();
  });
  $("node-idkind-filter").addEventListener("change", (event) => {
    state.nodeIdKind = event.target.value;
    renderNodes();
  });
  $("node-okmqtt-filter").addEventListener("change", (event) => {
    state.nodeOkMqtt = event.target.value;
    renderNodes();
  });
  for (const header of document.querySelectorAll("th[data-sort]")) {
    const sortBy = () => {
      const key = header.dataset.sort;
      if (state.nodeSort === key) {
        state.nodeSortDir = state.nodeSortDir === "asc" ? "desc" : "asc";
      } else {
        state.nodeSort = key;
        state.nodeSortDir = ["last_heard", "snr", "hops", "sf", "battery"].includes(key) ? "desc" : "asc";
      }
      renderNodes();
    };
    header.tabIndex = 0;
    header.addEventListener("click", sortBy);
    header.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      sortBy();
    });
  }
  updateNodeSortHeaders();
  $("node-dialog-close").addEventListener("click", () => $("node-dialog").close());
  bindChartView();
  // No polling while the page is hidden; catch up as soon as it is shown again.
  setInterval(() => {
    if (document.hidden || !$("auto-refresh").checked) return;
    if (SLOW_POLL_TABS.has(state.tab) && lastRefresh.tab === state.tab && Date.now() - lastRefresh.at < SLOW_POLL_MS) {
      // Big lists wait; the status header still updates.
      if (!currentRun) getJson("/api/status").then(renderStatus).catch(() => {});
      return;
    }
    refreshActive();
  }, POLL_INTERVAL_MS);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && $("auto-refresh").checked) refreshActive();
  });
}

/** Header theme picker; themes.js already applied the saved theme. */
function bindThemePicker() {
  const themes = window.muxtasticThemes;
  const select = $("theme-select");
  if (!themes || !select) return;
  const auto = element("option", "", "Auto (system)");
  auto.value = "auto";
  select.appendChild(auto);
  for (const [scheme, label] of [["dark", "Dark"], ["light", "Light"]]) {
    const group = document.createElement("optgroup");
    group.label = label;
    for (const theme of themes.list().filter((item) => item.scheme === scheme)) {
      const option = element("option", "", theme.name);
      option.value = theme.id;
      group.appendChild(option);
    }
    select.appendChild(group);
  }
  select.value = themes.current();
  select.addEventListener("change", () => themes.set(select.value));
  // Colours drawn on a canvas (the map) are fixed when drawn: redraw.
  window.addEventListener("muxtastic-theme", () => {
    select.value = themes.current();
    renderSignatures.clear();
    renderedFrom.clear();
    if (!nodePageMatch) refreshActive(true);
  });
}

const nodePageMatch = location.pathname.match(/^\/node\/(\d+)\/?$/);
bindThemePicker();
if (nodePageMatch) {
  initNodePage(Number(nodePageMatch[1]));
} else {
  bind();
  refreshActive();
}
