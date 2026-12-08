# Web UI and SQLite history

`muxtastic-web` is a separate crate that serves a small tabbed dashboard and
records mesh history in a normal SQLite file. It is wired into the daemon but
does not affect the protocol, routing or MQTT paths if disabled.

## Configuration

```toml
[web]
enabled = true
host = "127.0.0.1"          # loopback by default
port = 8080
database = "data/muxtastic.db"
storage = "sqlite"          # "sqlite" or "memory"
retention_days = 7          # 0 = keep packet history forever
```

Legacy YAML uses the same `web:` section. The database directory is created on
startup. Set `storage = "memory"` for a volatile SQLite database kept entirely
in RAM; history is lost when the daemon stops. `database = ":memory:"` also
works. Set `enabled = false` for a headless daemon.

The UI has no authentication. It binds to loopback by default; if you expose it
to a network, put it behind a reverse proxy with authentication or a firewall.

## MQTT source mode

By default the dashboard is fed by the mux's physical-node connection. An
optional read-only MQTT source can feed the same database too, either as a
standalone viewer (`--web-only`) or alongside the normal physical nodes:

```toml
[web.mqtt]
enabled = true
broker = "mqtt.meshtastic.org"
port = 8883
tls = true
username = ""
password = ""
client_id = "muxtastic-webd"
topics = ["msh/#", "raw/#", "jencore/#", "jenrnode/#", "adsb/#"]
keepalive = 60
```

```bash
muxtastic --web-only --config configs/config.yaml
```

With `--web-only`, Muxtastic does **not** open a physical node, start the mux
TCP server, run the MQTT bridge, provision a node or announce mDNS. It only runs
SQLite, the web server and the MQTT source. The status pills show the node as
offline and MQTT as connected.

Without `--web-only`, the same source runs next to the physical nodes when
`[web.mqtt].enabled = true`. It is read-only, adds MQTT-only nodes to the UI,
and skips packets whose gateway id belongs to one of the local physical nodes,
so the local MQTT bridges do not duplicate history already captured over LoRa.

Ingestion rules:

- `msh/#` and `raw/#`: decoded as `ServiceEnvelope` protobufs; the contained
  `MeshPacket` is recorded as packets/messages/nodes.
- `msh/{region}/2/e/{channel}/...`: the channel name is taken from the
  envelope's `channel_id`, or from the topic (the region may span several
  levels, e.g. `msh/EU_868/DE/2/e/...`), and stored with the packet so the Chat
  filter uses readable names. The packet's own channel field is left untouched.
- A reception that is byte-identical to one already stored (same receiver,
  relay, hop limit, receive time and signal values) is a broker redelivery and
  is not stored again.
- `jencore/#` and `jenrnode/#`: the payload is stored as a reassembled raw frame
  (`raw_frames`), using the `!nodeid` topic suffix as the gateway.
- `adsb/#`: OxiMesh ADS-B batches, decoded into the ADS-B tables (see ADS-B).
- Retained messages are skipped to avoid replaying stale history.
- The source never publishes, so it cannot create MQTT loops.

Limitations:

- Only packets that are decoded on the broker can populate Chat/Nodes;
  encrypted traffic will not produce text.
- Nexus `Δf`/`CR`/`SF` are not carried by the standard MQTT mirror (the mux loses the
  unknown fields when decoding), so MQTT-sourced receptions show them as
  unavailable. Physical receptions keep the firmware values when present.
- Raw-frame RSSI/SNR and sequence metadata are not present on the raw feed
  topics, so MQTT-sourced raw rows show `source MQTT` and omit those fields.
- The packet's own `via_mqtt` flag is preserved as received. The separate
  `source` column records how the row entered this database (`physical`, `mqtt`
  or `client`).

## Extra channel decryption

Opaque packets can be decoded with extra channel keys stored in the web config:

```toml
[[web.extra_channels]]
name = "Madrid"
key = "AQ=="

[[web.extra_channels]]
name = "*"
key = "AQ=="
```

Keys are base64 PSKs. One-byte keys use the Meshtastic default-key shorthand
(`AQ==` is the default key); 16-byte and 32-byte keys are used directly. Named
channels are tried only when the packet's channel hash matches that name + key.
A `*` name is a wildcard: its key is tried against any packet, and a successful
decode is labelled `*-0xNN` from the one-byte PSK (for example `*-0x01`). Extra
channels are tried in config order.

Set `try_all_one_byte_keys = true` under `[web]` to append wildcard entries for
all 255 non-zero one-byte PSKs (`0x01..=0xff`) after the configured channels.
They are tried sequentially and labelled `*-0x01` through `*-0xff`. Classic AES-CTR channel encryption is
attempted; AEAD-only channel packets are left opaque.

Successful decodes are stored as normal decoded packets, so they appear in
Chat, Nodes, Channels, Receptions and the raw Meshtastic feed with the extra
channel name and a `decrypted` marker. The Mesh Stats page has a separate
`Decrypted` count.

## MeshCore channels and regions

MeshCore frames arrive through the Nexus `JRAW` tunnel (type 1). Group messages
(`GRP_TXT`, `GRP_DATA`) are decrypted when their channel key is known:

```toml
[web]
meshcore_regions = ["madrid", "es"]

[[web.meshcore_channels]]
name = "#madrid"            # hashtag channel: the key is derived from the name

[[web.meshcore_channels]]
name = "Family"             # private channel: 16- or 32-byte key, base64 or hex
key = "…"
```

- The well-known **Public** channel is always tried; it needs no entry.
- A `#hashtag` channel needs only its name. Its key is the first 16 bytes of
  SHA-256 over the name, `#` included.
- Any other channel needs its key. Invalid entries are logged and skipped.
- A frame counts as decrypted only when its two-byte MAC matches. When a known
  channel shares the frame's one-byte hash but the MAC fails, the UI shows that
  channel's name with a `?`.

Decrypted group text also appears in **Chat** on a channel named `JC:` plus the
MeshCore channel name (`JC:Public`, `JC:#test`, …), each message once however
many times it was heard. If a node already bridges MeshCore chat into
Meshtastic channels with those names, a decrypted message whose text matches a
bridged one on the same channel within 120 seconds is not listed a second time.

Each such message shows the path its MeshCore frame took, with repeater names.
A flooded message usually arrives several times over different paths: the first
copy heard is shown inline and all copies are in an expandable list. A bridged
Meshtastic copy gets the paths of its MeshCore twin.

Decryption happens when frames are read, not when they are stored: adding a
key later also decrypts frames already in the database, and no decrypted text
is written to disk.

Region-scoped frames (`transport-flood`, `transport-direct`) do not carry a
region name, only a 16-bit code computed from the region key and the payload.
Each name in `meshcore_regions` is tried (a leading `#` is optional); a match
shows the region name, anything else shows the raw code. Private (`$name`)
regions have keys that cannot be derived and stay unnamed. With a 16-bit code a
configured region matches a foreign frame by chance about once in 65,536.

A region-scoped message shows its region in **Chat** and **Raw feeds** too, and
the MeshCore stats break distinct packets down by region (including "not
region-scoped").

Path hashes are resolved against the MeshCore nodes heard so far (repeaters and
room servers only, since those forward). Hashes are one to three bytes long, so
several known nodes can share one: the UI then lists the candidates in amber
instead of picking one, and shows a bare hash when no known node matches. A
flood frame's path is the repeaters it has passed, in order; a direct frame's
path is the route still ahead; a `TRACE` frame shows its requested route with
the SNR each hop has recorded so far.

### One packet, many copies

A flood reaches a gateway several times over different repeaters, and every
copy is stored. Since schema v17 each MeshCore frame also stores a `packet_hash`:
the first 8 bytes of SHA-256 over the payload type and payload, which is what
the firmware uses to recognise a packet it has already seen. Copies of one
packet share it however they were relayed. (The firmware also hashes a TRACE's
path length so each hop's copy is new to it; here all copies of a trace are one
packet.) The migration fills it in for frames already stored.

The **Packets** tab lists each MeshCore packet once, at the time it was first
heard, with how many copies were heard by how many gateways and the best SNR
and RSSI among them. Opening the `N×` cell lists every copy with its time,
gateway, source, SNR, RSSI, Nexus `Δf`, `CR` and `SF`, last hop and path.

Every per-copy MeshCore view shows the Nexus receive diagnostics of that copy
next to SNR and RSSI: the copies under a MeshCore chat message, the `N×` copy
list, trace copies and discovery requests/answers on the Traces tab. They come
from the JRAW chunk that carried the frame and use the same JSON names as
Meshtastic receptions (`rx_frequency_error`, `rx_coding_rate`, `rx_sf_tier`);
`—` means the firmware did not report the value.

The **last hop** is the node a copy was heard from: the last repeater of a
flood path, the sender itself when no repeater relayed it (adverts, frames that
name their sender, discovery answers), or for a TRACE the last hop it reached.
A direct-routed frame drops each hop from its path as it goes, and zero-hop
group text names no sender, so for those the frame cannot tell and the UI says
so.

The path hash size (1, 2 or 3 bytes, chosen by the sender) is stored as
`path_hash_size`. The Packets tab shows and filters it, Raw feeds show it, and
the MeshCore stats break distinct packets down by it.

## Map

The **Map** tab plots every Meshtastic node with a valid position and every
MeshCore node that advertised one. Nodes without a position are counted in the
toolbar; positions outside ±90°/±180° are counted in red with the node names in
the tooltip and are not plotted. With 20 or more nodes the first view
fits the middle 90% of them, so that a few far-away positions do not zoom it
out to a continent.

Meshtastic markers are colored by role group (client, client mute, router,
router late, repeater, tracker/sensor/TAK, unknown) and MeshCore markers by
advertised type (repeater, room, companion/other), in two palettes that share
no color. Forwarding nodes (Meshtastic routers and repeaters, MeshCore
repeaters and rooms) are drawn slightly larger.

Under the toolbar every Meshtastic role and MeshCore type present has a tick
box with its marker color and how many nodes of it would be on the map with
the other filters applied (so an unticked role still shows what it hides).
Each network has "all" and "none" shortcuts; Meshtastic also has "routers &
repeaters" (Router, Router client, Repeater, Router late only).

Meshtastic nodes with `(JC)` in their long or short name are JenCore
converted contacts (MeshCore nodes) and are always left off the map; the
toolbar says how many were left out. The Nodes tab still lists them.

The toolbar also filters by:

- **channel** — the last channel a Meshtastic node was heard on (MeshCore
  nodes have none, so they are hidden while a channel is picked);
- **SF** — the node's own spreading factor (see Nodes), or "SF not known";
- **heard via** — Meshtastic nodes last heard on LoRa or only via MQTT;
- **last heard** — within the last hour, 24 hours or 7 days.

The filter lists offer only values present in the data.

The map library (Leaflet 1.9.4, BSD-2-Clause) is embedded in the binary and
loaded only when the tab is opened. **Map tiles are fetched by the browser
straight from the tile server**, which therefore learns the viewer's IP address
and the area being viewed:

```toml
[web]
map_tile_url = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"   # default
map_attribution = "© OpenStreetMap contributors"
```

Point `map_tile_url` at your own tile server to keep that private, or set it to
`""` to show the markers on a plain background with no outside requests.

## ADS-B (aircraft)

OxiMesh nodes with an LR2021 radio can listen on 1090 MHz (`SETADSB ON`)
and send what they hear as JRAW type 3 batches: up to 14 entries of 17 bytes,
`[ms since first frame u16 LE][RSSI i8][14-byte Mode S frame]`. While ADS-B
is on, that node hears nothing on the mesh.

Muxtastic decodes DF17/DF18 extended squitters (`muxtastic-core/src/adsb.rs`,
after "The 1090 Megahertz Riddle"): callsign and category, barometric or GNSS
altitude (including Gillham codes), airborne and surface positions (CPR from
an even/odd pair, or one frame against the aircraft's last position or the
receiver), ground speed and track, airspeed and heading, vertical rate, and
squawk and emergency state from aircraft-status messages. The radio writes
the parity bytes itself, so other downlink formats lose their address; they
are stored as `not_adsb` and make no aircraft.

Every frame is kept, with a status: `ok`, `duplicate` (the same frame from
another receiver or path within 2 s, stored but not counted twice; one
receiver hearing the same bytes again is a new message), `other` (an ADS-B
type that is not decoded), and as bad data `crc`, `not_adsb` and `bad_batch`
(a batch that is not whole entries). A position more than 600 km from the
receiver (100 km on the ground), or after a jump faster than 1,500 km/h, is
kept as `implausible` and shown in red. The receiver's position comes from its
node record, or from `[adsb] reference_latitude/longitude` when it has none.

- **Aircraft** tab: aircraft heard in the chosen window with callsign, ICAO
  address, squawk (7500/7600/7700 and emergency states in red), altitude,
  speed, track, vertical rate, position and how it was decoded, message
  count, RSSI and receiver. Click a row for its frames; the frame list shows
  time to the millisecond, receiver, RSSI, status, a decoded summary and the
  hex frame.
- **Map**: an *Aircraft* layer with the planes heard in the last 15 minutes,
  pointing along their track, with a callsign label and a 20-minute trail.
  Implausible positions are red; aircraft on the ground are grey.
- **Mesh Stats → ADS-B**: frame and aircraft counts, frames by status and by
  receiver, and charts by message type, status and receiver over the chosen
  time range.

Settings (`[adsb]`): `frame_retention_hours` (default 24) for raw frames and
tracks (aircraft follow `web.retention_days`); `avr_enabled`, `avr_host`,
`avr_port` (default off, `127.0.0.1:30002`) serve every frame once as AVR
text (`*8D…;`), the dump1090 raw format, for tar1090/readsb
(`--net-connector host,30002,raw_in`) and similar tools. The MQTT bridge
publishes batches to `adsb/{region}/!{gateway}` with `adsb_raw_uplink`; the
MQTT source reads `adsb/#`.

## Connected node header

The header shows one card per physical node, to the right of the Muxtastic
brand and left of the status pills, with:

- the short-name badge, coloured with the last 24 bits of the node number as
  RGB (the same scheme Meshtastic uses), with black/white contrast chosen from
  the colour luminance;
- the node long name;
- a `connected`, `waiting for node info` or `offline` state pill.

The node cards stay on one horizontally scrollable row; long names truncate with
the full name in a tooltip. Full details (instance/port, firmware, PlatformIO
environment, hardware model, LoRa settings and region) are available in the
Sources tab. With a multi-node
`[[nodes]]` config there is one card per node in that row; the SQLite history
and aggregate statistics are shared across them. In `--web-only` mode there is
no local node, so the row is hidden.

## Tabs

- **Mesh Stats** — a network switch for Meshtastic, MeshCore and Reticulum.
  MeshCore shows frames, distinct packets with copies per packet, nodes,
  repeaters, distinct group messages, average hops, payload types, routes,
  channels (`JC:` names, or the bare hash when no key fits), top chat senders,
  busiest repeaters, and pies of regions and path hash sizes over distinct
  packets; Reticulum shows
  frames, announced destinations, packet types and contexts. Meshtastic: total packets, messages, nodes, payload bytes, raw frames,
  receptions and multi-heard packets; per-hour packet/byte counts for the last
  hour; a packet chart over the chosen time range; channel-mix and portnum pie charts; portnum,
  transport, channel and top-sender breakdowns with percentages; separate cards for the
  `via_mqtt` flag, broker-sourced packets and reception totals. Decoded, opaque,
  decrypted and PKI packet counts are separate; opaque channel hashes use synthetic
  channel ids above the configured channels. Except for the transport
  breakdown, packets whose transport is `TRANSPORT_INTERNAL` are excluded from
  the aggregate stats.

  Every network also has stacked bar charts (`/api/hourly-breakdown`) that
  split each time bucket by one property per chart. Meshtastic: channel, packet
  type (portnum, or "encrypted"), hops the first copy heard had used, and how
  the packet arrived (LoRa, MQTT broker, client app, LoRa with the
  `via_mqtt` flag). MeshCore: payload type, channel (group frames opened with
  the configured keys; the bare hash with "(no key)" otherwise), route and
  gateway. Reticulum: packet type, context and gateway. MeshCore and Reticulum
  count every copy heard, like their frame chart. Each chart keeps its 8 busiest
  series and folds the rest into a grey "N others"; hops stay in hop order.
  The legend has each series' total and share in the window; click a series to
  show only it (click again for all), Ctrl/⌘/Shift-click to show or hide just
  that one.

  **Time range.** The bar above the charts picks the window: 1h, 6h, 24h
  (default), 3d, 7d or 30d back from now; ◀ ▶ move it by half a window, − doubles
  it, and "now" returns to the present. Dragging across any chart zooms into
  that stretch. The last preset is remembered in the browser. The bucket size
  follows the window (at most 60 buckets per chart on the page: 1 min for 1h,
  30 min for 24h, 3 h for 7d, 12 h for 30d) and buckets start on local hours and
  midnights. The cards, pies and tables are not affected by the range. A
  stretch with no bars at all on every network usually means the daemon was not
  running (e.g. 29 Nov 2026 17:39–22:26 in the live database).

  **Large view.** ⤢ on a chart opens it Grafana-style in a dialog: a wider chart
  with up to 300 buckets, a hover crosshair with every series' count for that
  bucket, bars or lines, drag-to-zoom, the same range controls, and a sortable
  legend table (total, share, max, mean per bucket, last bucket). The range is
  shared with the page; Esc closes it. Polls keep a live window up to date.
- **Chat** — text-message log with sender, channel, timestamps, SNR/RSSI, hops,
  MQTT markers, the relay node and the Nexus-only `Δf` (Hz), `CR` and `SF`
  diagnostics when the firmware reports them. `SF` comes from Nexus 2.8.301's
  `MeshPacket.rx_sf_tier` (tag 68): the spreading factor the packet was heard
  on, plus `tier N` when a TIER side detector (1-3) caught it instead of the
  main one. A value outside SF 5-12 / tier 0-3 is shown raw in red. The relay node is displayed as
  its low byte (`0xNN`), matching the firmware's usual 1-byte relay field. When
  a packet was heard, an expandable reception list shows each repeat, including
  the same gateway more than once, with its own SNR, RSSI, `Δf`, `CR`, `SF`, relay
  node and hop data. The channel dropdown filters the log and omits opaque/PKI
  channels; the network dropdown shows only Meshtastic messages (including
  bridged `JC:` copies) or only messages decrypted from MeshCore frames.
  Region-scoped MeshCore messages show their region. Packets decoded with an
  extra channel key show a `decrypted` marker. Messages keep their line
  breaks; MeshCore text has `\r\n` and `\r` normalised to `\n`, tabs turned
  into spaces and every other control character (escape sequences included)
  dropped.
- **Nodes** — a family switch for Meshtastic, MeshCore and Reticulum; MeshCore
  and Reticulum lists come from stored JRAW adverts and sort by any column.
  MeshCore nodes that sent an
  advert are listed by public key with their advertised position; entries with a
  bare one-byte hash are senders seen only in frames that carry no key.
  Meshtastic nodes show name,
  id, hardware, last-heard channel,
  `used_hops/hop_start`, SF (the node's own: taken only from a packet heard
  directly, 0 hops; MeshCore lists take it from an advert heard with an empty
  path), battery, role, position and hearing gateways. Filter
  by role/source/hardware/channel, sort by any column (default last heard; hops
  sorts by used hops), and click a row for a detail dialog with all node facts
  and its packet table. The dialog has an **Open in new tab** link to the
  standalone `/node/{num}` view. Node details also show per-source RSSI, SNR
  and frequency-error graphs across the recorded receptions.
- **Map** — Meshtastic and MeshCore nodes with a known position; see [Map](#map).
- **Packets** — family switch for Meshtastic packets, MeshCore JRAW and
  Reticulum JRAW. The Meshtastic table is protocol-oriented with time,
  sender/recipient, portnum, text contents, channel, hearing gateways, bytes,
  RF metrics, source and decryption state. The MeshCore table lists each
  packet once with all of its copies (see
  [One packet, many copies](#one-packet-many-copies)) and shows route,
  payload, decrypted group text, the path with repeater names, sender and
  destination, channel hash and name, region, path hash size, and ADVERT node
  type and position
  (see [MeshCore channels and regions](#meshcore-channels-and-regions)).
  It filters by payload type, channel (named channels first, then bare hashes,
  each with its frame count), decrypted or undecrypted group frames, region
  (any region-scoped frame, one configured region, or an unknown code), route,
  path hash size, and free text over contents, node and repeater names
  (including those of every copy's path and last hop), channels and hashes.
  Filters that need the parsed frame (decryption, region, text) look through
  the newest 50,000 frames of the feed. The Reticulum table filters by packet
  type, context and text.
  Filter the Meshtastic table by protocol, canonical channel, gateway, source
  and decrypted/not decrypted. A Meshtastic packet heard by more than one
  gateway has an "N gateways" toggle that opens a table with one line per
  gateway (and source): when it first heard the packet and how long after the
  first gateway, SNR, RSSI, `Δf`, `CR`, SF, hops, the relay and how many
  copies it heard. The line shows that gateway's first copy. A gateway's own packet is labelled
  "own packet".
- **Channels** — per-channel packet count, payload bytes, packets/h, bytes/h and
  percentage of all packets, with an expandable node breakdown ordered by
  packet count. The breakdown is fetched (`/api/channel-nodes`) when a channel
  is opened.
- **Raw feeds** — reassembled Nexus `JRAW` frames plus a Meshtastic packet feed.
  Type 1 (JenCore/MeshCore) shows route, payload type, path hashes,
  sender/destination hashes and ADVERT name/public key when present; type 2
  (JenRNode/Reticulum) shows the raw payload plus parsed packet/context,
  destination hash, public key and announce name when present; type 3
  (Meshtastic) shows the encoded `MeshPacket` and portnum. Each row has expandable hex, shows
  `Δf`/`CR` when present, and marks frames decoded with an extra key. MeshCore
  frames also show their region and last hop; this feed lists every copy.
- **Receptions** — two views:
  - **Live**: recent per-gateway packet observations with receiver,
    packet/from ids, relay node, source, SNR, RSSI, `Δf`, `CR`, SF, hops,
    receive time and a `decrypted` marker.
  - **Matrix**: the last 50–500 packets as rows and one column per
    receiver (own radios first, then MQTT gateways, each with how many of the
    shown packets it heard). Tick boxes pick the networks: Meshtastic (the
    default), MeshCore and Reticulum. With more than one ticked, the rows are
    merged newest first with a network column, and a gateway that hears
    several networks keeps one column. MeshCore rows are packets grouped by
    their packet hash, with the sender, payload type and channel. Reticulum rows are grouped by
    the packet hash RNS itself uses (flags low nibble plus the packet after
    the hops byte, transport id skipped), with the announce name, packet
    type/context and destination. Every receiver heard from since the oldest packet
    shown gets a column, even if it heard none of them. A cell holds the
    *first* copy that receiver heard: RSSI · SNR, hops (Meshtastic
    `used/start`, MeshCore path length, Reticulum hops byte), `×n` when it
    heard more copies, who handed the copy to the receiver (`↪`), and
    optionally `Δf · CR · SF`. For Meshtastic, `↪` is the relay's last node-id byte (all
    the packet carries; the tooltip lists the known nodes ending in it), and
    `↪ ?` means the copy had hopped but the receiver reported no relay. For
    MeshCore, it is the last repeater of the path, named when exactly one known
    repeater matches, or "direct" when heard straight from the sender. Cells are tinted by SNR
    (≥ 0 dB, −7 to 0 dB, below −7 dB) and outlined red when a value is suspect
    (inconsistent hop fields, bad SF, radio clock far off). The tooltip has
    the details, the last relay and how long after the first receiver it
    arrived. A receiver's own packets (its telemetry, for example) are
    labelled "own packet": the radio reports them with `hop_start` 0, which
    is a sent packet, not a reception, and they do not count as heard.
    "MQTT columns" hides the gateways.
- **Traces** — a network switch. Meshtastic: recent traceroutes as dropdowns.
  Each opens horizontal direct
  and back-route graphs with hop node IDs and per-hop SNR when present; a
  `decrypted` marker identifies traces recovered with an extra key.
  MeshCore: TRACE packets and node discovery rounds from the newest 5,000
  frames of those types. A trace shows its requested route with the SNR each
  reached hop measured (unreached hops dashed; the originator is not named in
  the packet) and every copy heard. A discovery round is a zero-hop request
  and the repeaters' answers, matched by tag: each answer shows the node (from
  its public key), the SNR at which it heard the request and the SNR/RSSI at
  which our gateway heard the answer. Most rounds are answers only, since the
  request is zero-hop and its sender is often out of our range.
- **Sources** — all configured physical links and MQTT sources (including the
  read-only MQTT source) rendered like the node header: colour badge, long
  name, firmware/LoRa/hardware details, endpoint, connected/offline state,
  topics and the virtual mux `host:port`. Physical sources keep their node
  identity. Local MQTT bridges sharing a broker endpoint are merged into one
  `MQTT` source card instead of repeating each physical node; its expandable
  gateways list shows every local node uplinking through it plus every gateway
  seen in MQTT-sourced packets, with name, packet count and last-heard time.
  Each physical source has expandable direct-node, connected-client and relay
  stats lists. Clients show peer IP:port, connected/idle time and RX/TX
  bytes/frame counts. Relay stats group receptions by relay byte with packet
  counts, RSSI/SNR/Δf average/min/max/σ rows and per-metric range charts.
  Expanding a relay shows its RSSI/SNR/Δf line timeline. Frequency-error charts
  are zero-centred and use a robust scale so a single extreme offset does not
  flatten the rest.
  Each relay byte is shown with any matching zero-hop neighbour names (last
  byte of the node number), or `unknown` when there is no match.
  Sources that have heard MeshCore frames also get **MeshCore last hops**: the
  same table, charts and timelines over the gateway's newest 20,000 MeshCore
  frames, grouped by [last hop](#one-packet-many-copies). A node heard under
  1-, 2- and 3-byte hashes counts as one when each hash can only be that known
  node; frames that do not tell their last hop are counted in a note.

Gateway ids are resolved to a node name whenever the node is known; the raw
`!hex` id is only shown when the node has never been heard. This applies to the
Nodes table, node details, receptions, traceroutes, raw frames and the MQTT
gateway list.

Channel names are scoped to the receiving node. Each physical/MQTT gateway has
its own `receiver + channel index` map, because nodes may have the same index
assigned to different channel names or a different order. The resolved name is
stored on each packet/message/reception: different names at the same index stay
separate, while the same name at different indexes is one logical channel.
Channels without a known name fall back to `#index`, `Opaque 0xNN` or `PKI`.

The page polls every 3 seconds and refreshes the active tab (`/api/stats` on the
Mesh Stats and Channels tabs, `/api/status` plus that tab's endpoint elsewhere).
The status pills show physical link, MQTT state, connected clients and uptime.

Polling behaviour:

- Polling stops while the browser tab is hidden and resumes when it is shown.
- Nodes, Map and Packets hold thousands of rows or megabytes of data and are
  refreshed every 15 seconds instead (the status header still every 3). Their
  lists draw 200 nodes or fetch 150 packets at a time, with "Show more" /
  "Show all" (nodes) and "Load more" / "Load the newest 500" (packets) under
  the list; new filters start from the first page again. Measured on 2,674
  nodes: drawing them all takes ~1.6 s, almost all of it table layout in the
  browser, and 200 take ~0.1 s.
- Filter lists (`/api/channels`, `/api/packet-filters`, `/api/raw-filters`) are
  reused for 30 seconds instead of being fetched on every poll.
- Every request times out after 15 seconds. Switching tabs, changing a filter or
  pressing Refresh cancels the refresh in flight and starts a new one, so a late
  response never overwrites a newer view.
- A list is only rebuilt when its data changed; relative times ("5m ago") are
  updated in place. The packet lists (Packets tab and the node view) show the
  local clock time instead, `HH:MM:SS` for today and `YYYY-MM-DD HH:MM:SS`
  for other days, with the relative time in the tooltip. `/api/node-names` is fetched at most every 30 seconds.
- While a panel inside the active tab is expanded, that tab's list is not
  rebuilt (the footer says so); the status header keeps updating. Refresh
  forces a rebuild.
- JSON API responses carry an `ETag`. The page sends it back with
  `If-None-Match`; an unchanged response is answered with `304 Not Modified`
  and the page reuses what it already has without parsing or re-rendering it.
- Slow answers (50 ms or more to compute; faster ones, e.g. on a small
  database, are always fresh) are cached on the server and served
  stale-while-revalidate:
  `/api/stats` (scans the whole packet history, ~0.7 s on a week) and
  `/api/jraw-stats` count as current for 10 s, `/api/channels` for 5 s, the
  filter lists and `/api/mqtt-gateways` for 15 s, `/api/hourly-breakdown` for
  10 s per window. An older answer (up to 10 minutes) is still sent at once
  while one background task computes the next, so a poll never waits for the
  recomputation; only the first request, or one after 10 idle minutes, does.

Suspect values are shown in red instead of being hidden: timestamps in the
future or before 2020, a chat message whose radio `rx_time` is more than an
hour from the server receive time, hop fields with `hop_limit > hop_start`, and
out-of-range coordinates. A position of exactly 0, 0 is shown as "no fix".
Relative times use the server receive time. In the Traces tab a reply
(`request_id` set) is drawn requester → target; unknown hops (`0xffffffff`) and
unknown SNR (`-128`) are marked as unknown.

## HTTP API

| Endpoint | Description |
|---|---|
| `GET /` | Dashboard |
| `GET /static/app.js` | Dashboard script |
| `GET /static/leaflet.js`, `/static/leaflet.css` | Embedded map library |
| `GET /api/raw-filters?kind=1\|2` | Filter choices for a raw feed with frame counts |
| `GET /api/raw?kind=…&payload=&route=&channel=&decrypted=&region=&hash_size=&q=` | The raw frame list accepts these optional filters |
| `GET /api/raw?kind=1&group=true&limit=500` | MeshCore packets, each once with every copy in `receptions` |
| `GET /api/meshcore-traces?limit=200` | MeshCore TRACE packets and node discovery rounds |
| `GET /api/meshcore-relays?gateway=!hex&limit=100` | Last-hop counts, RSSI/SNR/Δf stats and samples for one gateway |
| `GET /api/meshcore-gateways` | Gateways that have stored MeshCore frames |
| `GET /api/jraw-stats?kind=1\|2` | MeshCore or Reticulum statistics for the Mesh Stats tab |
| `GET /api/config` | Map tile source and the names (never keys) of the configured MeshCore channels and regions |
| `GET /static/style.css` | Dashboard styles |
| `GET /api/stats?status=false` | The same without the live status, so an unchanged result can be answered with 304 |
| `GET /api/stats` | Live status, node cards, physical/MQTT sources, rates, percentages, per-channel counts (with `key` and `node_count`) and channel list |
| `GET /api/channel-nodes?key=<name\|#index>` | Senders on one channel, busiest first, with packet count, share and bytes |
| `GET /api/status` | Lightweight live status/source/client payload without database stats |
| `GET /api/messages?channel=<name\|#index>&network=meshtastic\|meshcore&limit=200` | Text messages, newest first |
| `GET /api/nodes` | Known nodes with hardware |
| `GET /api/node-names` | Lightweight node id/name list for resolving labels |
| `GET /api/nodes/{num}` | One node plus its recent packet rows |
| `GET /node/{num}` | Standalone full-page node detail view |
| `GET /api/raw?kind=1\|2\|3&limit=200` | Reassembled JRAW or Meshtastic raw frames |
| `GET /api/channels` | Channels seen in packet history |
| `GET /api/receptions?limit=200` | Recent per-gateway receptions |
| `GET /api/reception-matrix?limit=100&networks=meshtastic` | The newest packets (1–500) of the listed networks (`meshtastic`, `meshcore`, `reticulum`, comma-separated; default Meshtastic) with the first copy each receiver heard (`receivers`, `packets[].cells`) |
| `GET /api/hourly-breakdown?kind=0\|1\|2\|4&range=&end=&buckets=&tz=` | Meshtastic packets (0), MeshCore (1), Reticulum (2) or ADS-B (4; 3 is the Meshtastic raw feed in `/api/raw`) frames per time bucket, split by one property per chart. `range` seconds (300–7776000, default 86400) ending at `end` (unix time, default now); the bucket size is the smallest of 1 min … 7 days giving at most `buckets` (6–400, default 24); `tz` minutes east of UTC aligns buckets to local time. Returns `start`, `end`, `step`, `slots`, `totals` and the charts. Cached per window (see Polling behaviour) |
| `GET /api/receptions?from_num=N&limit=500` | Receptions for one node, grouped by source in the UI |
| `GET /api/relay-stats?receiver=!hex&limit=100` | Relay-node packet counts and RSSI/SNR/Δf stats |
| `GET /api/relay-series?receiver=!hex&limit=2000` | Reception samples for relay line timelines |
| `GET /api/traceroutes?limit=200` | Recent direct/back traceroutes |
| `GET /api/direct-nodes?receiver=!hex&limit=200` | Zero-hop nodes heard directly by one physical source |
| `GET /api/packets?portnum=N&channel=<name\|#index>&gateway=!hex&source=physical&decrypted=true&limit=500` | Filtered packet list |
| `GET /api/packet-filters` | Protocol and gateway options/counts for the Packets tab |
| `GET /api/jraw-nodes?kind=1\|2&limit=500` | MeshCore or Reticulum nodes from JRAW adverts |
| `GET /api/mqtt-gateways?limit=500` | Gateways seen in MQTT-sourced packets/raw frames |
| `GET /api/receptions?from_num=N&packet_id=N` | Per-gateway receptions for one packet |
| `GET /api/adsb/aircraft?max_age=3600` | Aircraft heard in the last `max_age` seconds (10 s to 7 days), newest first, each with a `trail` of `[lat, lon, altitude_ft, unix, quality]` |
| `GET /api/adsb/frames?icao=HEX&limit=200` | Newest ADS-B frames (at most 2000), of one aircraft or all, with status and a decoded summary |
| `GET /api/adsb/stats` | Frame and aircraft counts for the last hour and day, frames by status and receiver |

All responses are JSON except `/` and the static assets.

## Database

The file is ordinary SQLite (WAL mode). On start and then every hour the
daemon runs `PRAGMA optimize` (bounded by `analysis_limit`), which keeps the
index statistics in `sqlite_stat1` current so SQLite picks the right indexes.

The `(from_num, packet_id)` unique indexes on `packets`, `messages` and
`packet_receptions` are partial (`WHERE packet_id > 0`). SQLite only uses such
an index when the query itself says `packet_id > 0`, so queries that look up or
join on that pair include the condition. Without it a lookup walks every
packet of the sender, which made `/api/stats` take over 10 seconds on a
database with about 120,000 packets.

While the daemon runs:

```bash
sqlite3 data/muxtastic.db
```

Tables:

| Table | Contents |
|---|---|
| `packets` | One summary row per Meshtastic packet, deduplicated on `(from_num, packet_id)` when the id is non-zero (id, from/to, relay node, local channel index, resolved `channel_name`, `decrypted` flag, portnum, payload `bytes`, transport, via_mqtt, ingestion `source`, reception/gateway counts, best SNR/RSSI, RF/hops, Nexus `rx_frequency_error`/`rx_coding_rate`/`rx_sf_tier`, received_at) |
| `packet_receptions` | One row per reception, including repeats from the same gateway: local channel index, resolved `channel_name`, `decrypted` flag, receiver id, relay node, source, RSSI, SNR, hop data, Nexus `Δf`/`CR`/`rx_sf_tier` when available, rx_time and received_at |
| `messages` | Text messages, deduplicated on `(from_num, packet_id)` when the id is non-zero; local channel index, resolved `channel_name`, ingestion source and Nexus diagnostics |
| `nodes` | Latest known node identity, RF metrics, battery, position, public key and latest ingestion source |
| `node_sf` | Since schema v19: per Meshtastic node, the `rx_sf_tier` and time of the last packet heard *directly* (`hop_start = hop_limit`). A relayed copy carries the relay's SF, not the sender's, so it never counts. Filled from the stored receptions when the database is upgraded |
| `channels` | Global channel index/name fallback |
| `node_channels` | Per-receiver channel index/name map (since schema v9) |
| `jraw_nodes` | MeshCore/Reticulum advert nodes, public keys and frame counts (schema v12). Since schema v16 advertised MeshCore nodes are keyed by full public key and keep their advertised `latitude`/`longitude`. Since schema v19 `sf_tier` is the SF of the last advert heard straight from the node (empty path) |
| `raw_frames` | Reassembled JRAW frames plus Meshtastic packet protobufs, kind/source, gateway, sequence, frame blob, MeshCore header fields, Nexus diagnostics and RF metrics. Since schema v17 MeshCore frames also store `packet_hash` (shared by every copy of a packet) and `path_hash_size`. Since schema v18 every row has `sf_tier` (the Nexus `rx_sf_tier` of the JRAW chunk that carried it), as do `packets`, `packet_receptions` and `messages` (`rx_sf_tier`) |
| `traceroutes` | Traceroute responses with direct `route`/`snr_towards` and back `route_back`/`snr_back` JSON arrays |

The `bytes` column is the decoded payload length (or encrypted payload length
for encrypted packets). `relay_node` is stored raw; the UI shows its low byte
(`0xNN`) because Meshtastic normally uses a 1-byte relay value. Hourly packet/byte
counts use the last 3600 seconds, while the table and pie percentages are
all-time totals.

Configured channels keep ids `0..=255`. Opaque channel hashes are stored at
`256 + hash` and PKI packets use channel `512`, so they never merge with
configured channels in stats or filters. Crystal-clear (decoded) packets have a
portnum; opaque packets have `portnum = NULL`.

`web.retention_days` (default `7`, `0` disables) prunes `packets`, `messages`,
`packet_receptions`, `raw_frames` and `traceroutes` older than the window.
Nodes and channels are kept.

Example:

```sql
SELECT channel, COUNT(*) FROM packets GROUP BY channel ORDER BY 2 DESC;
SELECT from_num, text, datetime(rx_time, 'unixepoch') FROM messages ORDER BY id DESC LIMIT 20;
SELECT num, long_name, last_heard, battery_level FROM nodes ORDER BY last_heard DESC;
SELECT kind, route_name, payload_name, length(frame) FROM raw_frames ORDER BY id DESC LIMIT 20;
```

Packet-derived history is pruned automatically after `web.retention_days`
(default `7`; set `0` to keep everything). The cleanup removes old packets,
messages, receptions, raw frames and traceroutes while leaving nodes and
channels.

## Ingestion

The physical read loop feeds every parsed `FromRadio` frame into the database
through a bounded queue and a single writer task. Nexus JRAW chunks are skipped
in the packet table; the shared assembler in `AppState` reassembles them once
and the completed frame is stored in `raw_frames`. Client messages echoed for
web/UI visibility are recorded too, with `source='client'`; duplicate packets
are ignored by the unique `(from_num, packet_id)` index when the id is non-zero,
and duplicate text messages are suppressed the same way.

Each real reception is also written to `packet_receptions`, keyed by
`(from_num, packet_id, receiver)`. The local node is the receiver for the
physical path; MQTT receptions use the envelope's `gateway_id` (falling back to
the topic suffix). With multiple physical nodes the shared tables aggregate
their traffic; the receiver id distinguishes which physical node heard a
packet. The packet summary is updated with reception/gateway counts
and best SNR/RSSI. A client echo has no reception row, so it cannot inflate the
gateway count; if the physical reception arrives afterwards, the summary and
message row are updated with the real RF values.

## Code map

- `crates/muxtastic-web/src/db.rs` — schema, queue writer, queries and types.
- `crates/muxtastic-web/src/mqtt_source.rs` — read-only broker ingestion for
  `--web-only` or alongside the physical nodes.
- `crates/muxtastic-web/src/server.rs` — Axum router, JSON API and assets.
- `crates/muxtastic-web/src/static/` — embedded HTML, CSS and JavaScript.
- `crates/muxtastic/src/app.rs` — database handle, raw-tunnel assembler, uptime.
- `crates/muxtastic/src/main.rs` — opens the database, starts the writer and web
  server, and builds the live status callback.
- `crates/muxtastic/src/physical.rs` — records frames and completed raw frames.
