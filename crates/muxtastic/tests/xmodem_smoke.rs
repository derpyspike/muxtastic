//! XModem file transfers through the daemon, against a fake physical node
//! that serves files the way the firmware's XModem adapter does.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meshtastic::protobufs::{self as pb, from_radio, to_radio, x_modem::Control};
use meshtastic::Message;
use muxtastic_core::protocol::{encode_frame, FrameDecoder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as TokioListener, TcpStream};

const NODE_NUM: u32 = 0x1122_3344;
const CHUNK: usize = 128;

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

fn config_path(physical_port: u16, server_port: u16) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "muxtastic-xmodem-{}-{unique}.toml",
        std::process::id()
    ));
    let mut file = std::fs::File::create(&path).expect("create the test config");
    write!(
        file,
        r#"
[node]
type = "tcp"
tcp_host = "127.0.0.1"
tcp_port = {physical_port}
tcp_idle_timeout_secs = 300

[server]
host = "127.0.0.1"
port = {server_port}

[discovery]
enabled = false

[web]
enabled = false

[logging]
level = "error"
console = false
file = ""

[mqtt_bridge]
enabled = false
"#
    )
    .expect("write the test config");
    path
}

fn xmodem(control: Control, seq: u32, buffer: &[u8]) -> pb::XModem {
    pb::XModem {
        control: control as i32,
        seq,
        crc16: 0,
        buffer: buffer.to_vec(),
    }
}

async fn send_from_radio(socket: &mut TcpStream, variant: from_radio::PayloadVariant) {
    let frame = pb::FromRadio {
        id: 0,
        payload_variant: Some(variant),
    };
    let encoded = encode_frame(&frame.encode_to_vec()).expect("frame the message");
    socket.write_all(&encoded).await.expect("fake node write");
}

type Files = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

/// A fake node with a tiny flash. Like the firmware it runs one transfer at a
/// time: `STX` 0 sends a file in 128-byte `SOH` blocks then `EOT`, `SOH` 0
/// receives one, `CAN` aborts.
async fn fake_node(mut socket: TcpStream, files: Files) {
    let mut decoder = FrameDecoder::new();
    let mut buffer = [0u8; 4096];
    let mut sending: Option<(Vec<u8>, usize)> = None;
    let mut receiving: Option<(String, Vec<u8>)> = None;

    loop {
        let n = match socket.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        decoder.push(&buffer[..n]);
        while let Some(payload) = decoder.next_frame() {
            let Ok(to_radio) = pb::ToRadio::decode(payload.as_slice()) else {
                continue;
            };
            match to_radio.payload_variant {
                Some(to_radio::PayloadVariant::WantConfigId(id)) => {
                    send_from_radio(
                        &mut socket,
                        from_radio::PayloadVariant::MyInfo(pb::MyNodeInfo {
                            my_node_num: NODE_NUM,
                            ..Default::default()
                        }),
                    )
                    .await;
                    let list: Vec<_> = files
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|(name, data)| pb::FileInfo {
                            file_name: name.clone(),
                            size_bytes: data.len() as u32,
                        })
                        .collect();
                    for file in list {
                        send_from_radio(&mut socket, from_radio::PayloadVariant::FileInfo(file))
                            .await;
                    }
                    send_from_radio(
                        &mut socket,
                        from_radio::PayloadVariant::ConfigCompleteId(id),
                    )
                    .await;
                }
                Some(to_radio::PayloadVariant::XmodemPacket(frame)) => {
                    let control = Control::try_from(frame.control).unwrap_or(Control::Nul);
                    let reply = match control {
                        Control::Soh | Control::Stx
                            if frame.seq == 0 && (sending.is_some() || receiving.is_some()) =>
                        {
                            xmodem(Control::Nak, 0, &[])
                        }
                        Control::Stx if frame.seq == 0 => {
                            let name = String::from_utf8_lossy(&frame.buffer).into_owned();
                            match files.lock().unwrap().get(&name).cloned() {
                                Some(data) => {
                                    sending = Some((data, 0));
                                    next_block(&mut sending)
                                }
                                None => xmodem(Control::Nak, 0, &[]),
                            }
                        }
                        Control::Ack if sending.is_some() => next_block(&mut sending),
                        Control::Soh if frame.seq == 0 => {
                            let name = String::from_utf8_lossy(&frame.buffer).into_owned();
                            receiving = Some((name, Vec::new()));
                            xmodem(Control::Ack, 0, &[])
                        }
                        Control::Soh | Control::Stx if receiving.is_some() => {
                            receiving
                                .as_mut()
                                .unwrap()
                                .1
                                .extend_from_slice(&frame.buffer);
                            xmodem(Control::Ack, frame.seq, &[])
                        }
                        Control::Eot if receiving.is_some() => {
                            let (name, data) = receiving.take().unwrap();
                            files.lock().unwrap().insert(name, data);
                            xmodem(Control::Ack, 0, &[])
                        }
                        Control::Can => {
                            sending = None;
                            receiving = None;
                            xmodem(Control::Ack, 0, &[])
                        }
                        _ => xmodem(Control::Nak, frame.seq, &[]),
                    };
                    send_from_radio(&mut socket, from_radio::PayloadVariant::XmodemPacket(reply))
                        .await;
                }
                _ => {}
            }
        }
    }
}

/// The next block of the file being sent, or `EOT` after the last one.
fn next_block(sending: &mut Option<(Vec<u8>, usize)>) -> pb::XModem {
    let (data, sent) = sending.as_mut().unwrap();
    if *sent >= data.len() {
        *sending = None;
        return xmodem(Control::Eot, 0, &[]);
    }
    let end = (*sent + CHUNK).min(data.len());
    let seq = (*sent / CHUNK + 1) as u32;
    let block = xmodem(Control::Soh, seq, &data[*sent..end]);
    *sent = end;
    block
}

struct App {
    stream: TcpStream,
    decoder: FrameDecoder,
}

impl App {
    /// Connect and take the config replay; returns its file list.
    async fn connect(port: u16) -> (Self, Vec<pb::FileInfo>) {
        let stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        let mut app = Self {
            stream,
            decoder: FrameDecoder::new(),
        };
        app.send(to_radio::PayloadVariant::WantConfigId(777)).await;
        let mut files = Vec::new();
        loop {
            let frame = app
                .next(Duration::from_secs(15))
                .await
                .expect("config replay");
            match frame.payload_variant {
                Some(from_radio::PayloadVariant::FileInfo(file)) => files.push(file),
                Some(from_radio::PayloadVariant::ConfigCompleteId(777)) => break,
                _ => {}
            }
        }
        (app, files)
    }

    async fn send(&mut self, variant: to_radio::PayloadVariant) {
        let frame = pb::ToRadio {
            payload_variant: Some(variant),
        };
        let encoded = encode_frame(&frame.encode_to_vec()).expect("frame the message");
        self.stream.write_all(&encoded).await.expect("app write");
    }

    async fn send_xmodem(&mut self, control: Control, seq: u32, buffer: &[u8]) {
        self.send(to_radio::PayloadVariant::XmodemPacket(xmodem(
            control, seq, buffer,
        )))
        .await;
    }

    async fn next(&mut self, wait: Duration) -> Option<pb::FromRadio> {
        let deadline = tokio::time::Instant::now() + wait;
        let mut buffer = [0u8; 4096];
        loop {
            if let Some(payload) = self.decoder.next_frame() {
                return pb::FromRadio::decode(payload.as_slice()).ok();
            }
            let read = tokio::time::timeout_at(deadline, self.stream.read(&mut buffer)).await;
            match read {
                Ok(Ok(n)) if n > 0 => self.decoder.push(&buffer[..n]),
                _ => return None,
            }
        }
    }

    /// The next XModem frame, skipping everything else.
    async fn next_xmodem(&mut self, wait: Duration) -> Option<pb::XModem> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let frame = self.next(left).await?;
            if let Some(from_radio::PayloadVariant::XmodemPacket(xmodem)) = frame.payload_variant {
                return Some(xmodem);
            }
        }
    }

    async fn expect_xmodem(&mut self) -> pb::XModem {
        self.next_xmodem(Duration::from_secs(5))
            .await
            .expect("an XModem frame")
    }

    /// Read a whole file: open with `STX` 0, ACK every block until `EOT`.
    async fn read_file(&mut self, name: &str) -> Vec<u8> {
        self.send_xmodem(Control::Stx, 0, name.as_bytes()).await;
        let mut data = Vec::new();
        loop {
            let frame = self.expect_xmodem().await;
            match Control::try_from(frame.control).unwrap() {
                Control::Soh => {
                    data.extend_from_slice(&frame.buffer);
                    self.send_xmodem(Control::Ack, frame.seq, &[]).await;
                }
                Control::Eot => return data,
                other => panic!("unexpected {other:?} while reading {name}"),
            }
        }
    }
}

fn control(frame: &pb::XModem) -> Control {
    Control::try_from(frame.control).unwrap()
}

#[tokio::test]
async fn one_app_at_a_time_reads_and_writes_files_on_the_node() {
    let physical = TokioListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind the fake node");
    let physical_port = physical.local_addr().expect("local addr").port();
    let server_port = free_port();
    let path = config_path(physical_port, server_port);

    let config: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
    let files: Files = Arc::new(Mutex::new(BTreeMap::from([
        ("/prefs/config.proto".to_string(), config.clone()),
        ("/static/hello.txt".to_string(), b"hello".to_vec()),
    ])));

    let child = Command::new(env!("CARGO_BIN_EXE_muxtastic"))
        .arg("--config")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the daemon");
    let _guard = ChildGuard(child);

    let (socket, _) = tokio::time::timeout(Duration::from_secs(10), physical.accept())
        .await
        .expect("the daemon did not connect to the fake node")
        .expect("accept the daemon connection");
    tokio::spawn(fake_node(socket, Arc::clone(&files)));

    // Give the daemon time to open its client port.
    let mut tries = 0;
    while std::net::TcpStream::connect(("127.0.0.1", server_port)).is_err() {
        tries += 1;
        assert!(tries < 100, "the daemon did not listen");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // The replay lists the node's files.
    let (mut alice, listed) = App::connect(server_port).await;
    let (mut bob, _) = App::connect(server_port).await;
    let mut names: Vec<_> = listed
        .iter()
        .map(|f| (f.file_name.as_str(), f.size_bytes))
        .collect();
    names.sort();
    assert_eq!(
        names,
        [("/prefs/config.proto", 300), ("/static/hello.txt", 5)]
    );

    // Alice opens a read; Bob is refused while it runs and sees none of it.
    alice
        .send_xmodem(Control::Stx, 0, b"/prefs/config.proto")
        .await;
    let first = alice.expect_xmodem().await;
    assert_eq!((control(&first), first.seq), (Control::Soh, 1));
    bob.send_xmodem(Control::Stx, 0, b"/static/hello.txt").await;
    assert_eq!(control(&bob.expect_xmodem().await), Control::Can);

    let mut data = first.buffer.clone();
    alice.send_xmodem(Control::Ack, 1, &[]).await;
    loop {
        let frame = alice.expect_xmodem().await;
        match control(&frame) {
            Control::Soh => {
                data.extend_from_slice(&frame.buffer);
                alice.send_xmodem(Control::Ack, frame.seq, &[]).await;
            }
            Control::Eot => break,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(data, config, "the file arrived intact");
    assert!(
        bob.next_xmodem(Duration::from_millis(500)).await.is_none(),
        "Bob received frames of Alice's transfer"
    );

    // The read is over, so Bob may write now.
    bob.send_xmodem(Control::Soh, 0, b"/static/new.txt").await;
    assert_eq!(control(&bob.expect_xmodem().await), Control::Ack);
    bob.send_xmodem(Control::Soh, 1, b"written ").await;
    assert_eq!(control(&bob.expect_xmodem().await), Control::Ack);
    bob.send_xmodem(Control::Soh, 2, b"by bob").await;
    assert_eq!(control(&bob.expect_xmodem().await), Control::Ack);
    bob.send_xmodem(Control::Eot, 0, &[]).await;
    assert_eq!(control(&bob.expect_xmodem().await), Control::Ack);
    assert_eq!(
        files
            .lock()
            .unwrap()
            .get("/static/new.txt")
            .map(Vec::as_slice),
        Some(&b"written by bob"[..])
    );

    // A missing file is refused and does not hold the transfer.
    alice.send_xmodem(Control::Stx, 0, b"/nope").await;
    assert_eq!(control(&alice.expect_xmodem().await), Control::Nak);
    assert_eq!(bob.read_file("/static/hello.txt").await, b"hello");

    // An app that leaves in the middle of a transfer frees it.
    alice
        .send_xmodem(Control::Stx, 0, b"/prefs/config.proto")
        .await;
    assert_eq!(control(&alice.expect_xmodem().await), Control::Soh);
    bob.send_xmodem(Control::Stx, 0, b"/static/hello.txt").await;
    assert_eq!(control(&bob.expect_xmodem().await), Control::Can);
    drop(alice);
    tokio::time::sleep(Duration::from_millis(300)).await;
    // The daemon cancelled Alice's read on the node, so Bob reads at once.
    assert_eq!(bob.read_file("/static/hello.txt").await, b"hello");

    let _ = std::fs::remove_file(path);
}
