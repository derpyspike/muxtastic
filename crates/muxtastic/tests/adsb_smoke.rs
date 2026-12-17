//! ADS-B end to end: a fake OxiMesh node sends JRAW type 3 batches; the
//! daemon stores them, decodes aircraft, serves them over the API and the
//! AVR feed, and keeps them out of the Meshtastic packet history.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use meshtastic::protobufs::{self as pb, from_radio, to_radio};
use meshtastic::Message;
use muxtastic_core::protocol::{encode_frame, FrameDecoder};
use serde_json::Value;

const NODE_NUM: u32 = 0x1234_abcd;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind an ephemeral port");
    listener
        .local_addr()
        .expect("read the local address")
        .port()
}

fn http_get(port: u16, path: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default())
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap())
        .collect()
}

/// A JRAW type 3 packet as OxiMesh sends it: one chunk, 17-byte entries.
fn adsb_packet(sequence: u8, entries: &[(u16, i8, &str)]) -> pb::FromRadio {
    let mut payload = b"JRAW".to_vec();
    payload.extend_from_slice(&[1, 3, sequence, 0, 1]);
    for (offset, rssi, frame) in entries {
        payload.extend_from_slice(&offset.to_le_bytes());
        payload.push(*rssi as u8);
        payload.extend_from_slice(&hex(frame));
    }
    pb::FromRadio {
        id: u32::from(sequence),
        payload_variant: Some(from_radio::PayloadVariant::Packet(pb::MeshPacket {
            from: NODE_NUM,
            to: u32::MAX,
            id: 1000 + u32::from(sequence),
            payload_variant: Some(pb::mesh_packet::PayloadVariant::Encrypted(payload)),
            ..Default::default()
        })),
    }
}

fn send(socket: &mut TcpStream, frame: &pb::FromRadio) {
    let encoded = encode_frame(&frame.encode_to_vec()).expect("frame the message");
    socket.write_all(&encoded).expect("fake node write");
}

/// Answer the daemon's config request, then send ADS-B batches.
fn fake_node(mut socket: TcpStream) {
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut decoder = FrameDecoder::new();
    let mut buffer = [0u8; 4096];
    let mut sequence = 0u8;
    let started = Instant::now();
    let mut synced = false;
    while started.elapsed() < Duration::from_secs(30) {
        if let Ok(n) = socket.read(&mut buffer) {
            if n == 0 {
                return;
            }
            decoder.push(&buffer[..n]);
        }
        while let Some(payload) = decoder.next_frame() {
            let Ok(to_radio) = pb::ToRadio::decode(payload.as_slice()) else {
                continue;
            };
            if let Some(to_radio::PayloadVariant::WantConfigId(id)) = to_radio.payload_variant {
                send(
                    &mut socket,
                    &pb::FromRadio {
                        id: 1,
                        payload_variant: Some(from_radio::PayloadVariant::MyInfo(pb::MyNodeInfo {
                            my_node_num: NODE_NUM,
                            ..Default::default()
                        })),
                    },
                );
                send(
                    &mut socket,
                    &pb::FromRadio {
                        id: 2,
                        payload_variant: Some(from_radio::PayloadVariant::ConfigCompleteId(id)),
                    },
                );
                synced = true;
            }
        }
        if synced {
            sequence = sequence.wrapping_add(1).max(1);
            // The 1090 Riddle's frames: KLM1023's identification, a CPR pair
            // at 38,000 ft and a velocity message, plus one bad frame.
            send(
                &mut socket,
                &adsb_packet(
                    sequence,
                    &[
                        (0, -70, "8D4840D6202CC371C32CE0576098"),
                        (120, -72, "8D40621D58C386435CC412692AD6"),
                        (480, -71, "8D40621D58C382D690C8AC2863A7"),
                        (700, -80, "8D485020994409940838175B284F"),
                        (900, -90, "8D4840D6202CC371C32CE0576099"),
                    ],
                ),
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

#[test]
fn adsb_batches_reach_the_api_and_the_avr_feed() {
    let physical = TcpListener::bind(("127.0.0.1", 0)).expect("bind the fake node");
    let physical_port = physical.local_addr().unwrap().port();
    let (server_port, web_port, avr_port) = (free_port(), free_port(), free_port());
    let suffix = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let directory = std::env::temp_dir();
    let database = directory.join(format!("muxtastic-adsb-{suffix}.db"));
    let config = directory.join(format!("muxtastic-adsb-{suffix}.toml"));
    std::fs::write(
        &config,
        format!(
            r#"
[node]
type = "tcp"
tcp_host = "127.0.0.1"
tcp_port = {physical_port}

[server]
host = "127.0.0.1"
port = {server_port}

[discovery]
enabled = false

[web]
enabled = true
host = "127.0.0.1"
port = {web_port}
database = "{}"

[adsb]
avr_enabled = true
avr_host = "127.0.0.1"
avr_port = {avr_port}
reference_latitude = 52.3
reference_longitude = 4.0

[logging]
level = "error"
console = false
file = ""
"#,
            database.display()
        ),
    )
    .expect("write the test config");

    let child = Command::new(env!("CARGO_BIN_EXE_muxtastic"))
        .arg("--config")
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the daemon");
    let _guard = ChildGuard(child);

    physical.set_nonblocking(false).unwrap();
    let (socket, _) = physical
        .accept()
        .expect("the daemon connects to the fake node");
    std::thread::spawn(move || fake_node(socket));

    // AVR: connect as a client and wait for KLM1023's identification.
    let deadline = Instant::now() + Duration::from_secs(15);
    let avr = loop {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", avr_port)) {
            break stream;
        }
        assert!(Instant::now() < deadline, "the AVR feed did not listen");
        std::thread::sleep(Duration::from_millis(100));
    };
    avr.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut lines = BufReader::new(avr).lines();
    let mut seen = Vec::new();
    while seen.len() < 5 {
        let line = lines
            .next()
            .expect("an AVR line")
            .expect("read an AVR line");
        seen.push(line);
    }
    assert!(
        seen.contains(&"*8D4840D6202CC371C32CE0576098;".to_string()),
        "{seen:?}"
    );
    assert!(seen
        .iter()
        .all(|line| line.starts_with('*') && line.ends_with(';') && line.len() == 30));

    // API: the aircraft, decoded.
    let deadline = Instant::now() + Duration::from_secs(15);
    let aircraft = loop {
        let body = http_get(web_port, "/api/adsb/aircraft?max_age=600").unwrap_or_default();
        if let Ok(Value::Array(list)) = serde_json::from_str::<Value>(&body) {
            if list.len() >= 3 && list.iter().any(|a| a["position_quality"] == "global") {
                break list;
            }
        }
        assert!(Instant::now() < deadline, "aircraft did not appear: {body}");
        std::thread::sleep(Duration::from_millis(200));
    };
    let find = |icao: &str| {
        aircraft
            .iter()
            .find(|a| a["icao"] == icao)
            .cloned()
            .unwrap()
    };
    assert_eq!(find("4840D6")["callsign"], "KLM1023");
    let positioned = find("40621D");
    assert_eq!(positioned["altitude_ft"], 38_000);
    assert!((positioned["latitude"].as_f64().unwrap() - 52.2572).abs() < 0.001);
    assert!((positioned["longitude"].as_f64().unwrap() - 3.9194).abs() < 0.001);
    assert_eq!(find("485020")["vertical_rate_fpm"], -832);
    assert_eq!(find("4840D6")["last_gateway"], "!1234abcd");

    // The bad frame is stored and flagged, not dropped.
    let frames: Value =
        serde_json::from_str(&http_get(web_port, "/api/adsb/frames?limit=50").unwrap()).unwrap();
    assert!(frames
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["status"] == "crc"));
    assert_eq!(
        http_get(web_port, "/api/adsb/frames?icao=XYZ").unwrap(),
        "icao must be a 24-bit hex address"
    );

    // Not counted as Meshtastic packets any more.
    let stats: Value = serde_json::from_str(&http_get(web_port, "/api/stats").unwrap()).unwrap();
    assert_eq!(
        stats["stats"]["totals"]["packets"], 0,
        "{}",
        stats["stats"]["totals"]
    );

    // The Mesh Stats chart for ADS-B.
    let chart: Value = serde_json::from_str(
        &http_get(
            web_port,
            "/api/hourly-breakdown?kind=4&range=3600&buckets=12",
        )
        .unwrap(),
    )
    .unwrap();
    let total: i64 = chart["totals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_i64().unwrap())
        .sum();
    assert!(total >= 5, "{chart}");

    let _ = std::fs::remove_file(&config);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", database.display()));
    }
}
