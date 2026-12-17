//! Nexus and OxiMesh command replies, read from overheard text messages.
//!
//! The firmware answers `/nexus-device !xxxxxxxx rt` and friends with a
//! broadcast text message on the channel the command came in on, with
//! `reply_id` set to the command's packet id. A long answer is cut into pages
//! (`P1: …`, `P2: …`) at byte boundaries. Muxtastic hears both sides whenever
//! it has the channel key, so it can lay the answers out like the Jentastic
//! app does, and chart the numbers in them.
//!
//! What a reply looks like, by firmware:
//!
//! ```text
//! Nexus 2.8   🟢 JT RT:\nH:0/3 relay:none\nR:-24 S:14.2 F:0.0\n…
//! OxiMesh     🔒 OM TELEMETRY:\nChU:12.5% TxU:0.0%\nDB:3.92V(69%)
//! Nexus 2.7   Nexus TELEMETRY:\nChU:23.7% TxU:0.2%\nDB:-0.00V(101%)\n…
//! ```
//!
//! The leading mark says how the *command* was signed (🔒 trusted key, 🟢
//! valid, 🟠 failed, 🔴 unsigned); 2.7 has no marks at all. Ping bots answer
//! with the same body as `RSSI` under a title of their own (`PUEBLO\n📡
//! Hops:3/5 …`); those are read as pongs.
//!
//! The formats are text for people and change between versions, so every
//! reader takes `KEY:value` tokens it knows and leaves the rest alone. Nothing
//! that does not parse is guessed at.

use serde::Serialize;
use std::collections::BTreeMap;

/// Which firmware wrote a reply, told apart by its tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NexusFirmware {
    /// `JT`: Nexus 2.8.
    Nexus,
    /// `OM`: OxiMesh.
    Oximesh,
    /// `Nexus`: Nexus 2.7, which writes its name and no status mark.
    Nexus27,
}

/// How the command a reply answers was signed, as the replying node saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusMark {
    /// 🔒 signed by a key the node trusts.
    Trusted,
    /// 🟢 a valid signature from a key it does not know.
    Valid,
    /// 🟠 a signature that does not verify.
    Failed,
    /// 🔴 not signed.
    Unsigned,
}

impl StatusMark {
    fn from_symbol(symbol: &str) -> Option<Self> {
        match symbol {
            "🔒" => Some(Self::Trusted),
            "🟢" => Some(Self::Valid),
            "🟠" => Some(Self::Failed),
            "🔴" => Some(Self::Unsigned),
            _ => None,
        }
    }
}

/// A `/nexus…` command as typed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NexusCommand {
    /// The part after the dash: `device`, `node`, `mac`, `group`, `local`, or
    /// empty for a command every Nexus node on the channel answers.
    pub scope: String,
    /// Who it is aimed at (`!xxxxxxxx`, a name, a MAC or a group), when the
    /// scope takes one.
    pub selector: Option<String>,
    /// The node a `-device` command names.
    pub target: Option<u32>,
    /// The command itself, as typed (`RT`, `telemetry`, `TELEDIA SEND 2`).
    pub command: String,
    /// Its first word in capitals, for grouping (`RT`, `TELEMETRY`).
    pub word: String,
}

/// A tagged reply, or a pong.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NexusReply {
    /// None for a pong.
    pub firmware: Option<NexusFirmware>,
    pub mark: Option<StatusMark>,
    /// The title as written (`RT`, `RSSI SF7`, `Firewall Stats`); empty for
    /// `JT: …` notices. A pong's title is its first line.
    pub title: String,
    /// The title's first word in capitals, or `PONG`.
    pub kind: String,
    /// Everything after the title's colon.
    pub body: String,
}

/// What an overheard text message is, as far as Nexus goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum NexusText {
    Command(NexusCommand),
    Reply(NexusReply),
    /// One page of a long answer. Pages carry no tag or mark.
    Page {
        page: u16,
        body: String,
    },
    Pong(NexusReply),
}

/// Read a text message; None when it has nothing to do with Nexus.
pub fn classify(text: &str) -> Option<NexusText> {
    let first = text.split('\n').next().unwrap_or_default();
    if let Some(command) = parse_command(first) {
        return Some(NexusText::Command(command));
    }
    if let Some((page, body)) = parse_page(text) {
        return Some(NexusText::Page { page, body });
    }
    if let Some(reply) = parse_reply(text) {
        return Some(NexusText::Reply(reply));
    }
    parse_pong(text).map(NexusText::Pong)
}

const COMMAND_ROOTS: [&str; 4] = ["nexus", "jentastic", "jent", "jt"];

fn parse_command(line: &str) -> Option<NexusCommand> {
    let rest = line.trim().strip_prefix('/')?;
    let (head, tail) = rest.split_once(char::is_whitespace)?;
    let head = head.to_ascii_lowercase();
    let (root, scope) = head.split_once('-').unwrap_or((head.as_str(), ""));
    if !COMMAND_ROOTS.contains(&root) || !scope.chars().all(|c| c.is_ascii_lowercase()) {
        return None;
    }
    let tail = tail.trim();
    let takes_selector = matches!(scope, "device" | "node" | "mac" | "group");
    let (selector, command) = if takes_selector {
        let (selector, command) = tail.split_once(char::is_whitespace)?;
        (Some(selector.to_owned()), command.trim())
    } else {
        (None, tail)
    };
    if command.is_empty() {
        return None;
    }
    let target = (scope == "device")
        .then(|| selector.as_deref().and_then(parse_node_id))
        .flatten();
    Some(NexusCommand {
        scope: scope.to_owned(),
        selector,
        target,
        command: command.to_owned(),
        word: command
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase(),
    })
}

/// `!1a2b3c4d` (or without the `!`) as a node number.
pub fn parse_node_id(text: &str) -> Option<u32> {
    let hex = text.strip_prefix('!').unwrap_or(text);
    (hex.len() == 8)
        .then(|| u32::from_str_radix(hex, 16).ok())
        .flatten()
}

fn parse_page(text: &str) -> Option<(u16, String)> {
    let rest = text.strip_prefix('P')?;
    let digits = rest.chars().take_while(char::is_ascii_digit).count();
    if !(1..=3).contains(&digits) {
        return None;
    }
    let body = rest[digits..].strip_prefix(": ")?;
    Some((rest[..digits].parse().ok()?, body.to_owned()))
}

/// The leading word made only of symbols, if there is one, and the rest.
fn split_mark(text: &str) -> (Option<&str>, &str) {
    let trimmed = text.trim_start();
    if let Some((word, rest)) = trimmed.split_once(' ') {
        if !word.is_empty() && !word.chars().any(char::is_alphanumeric) {
            return (Some(word), rest.trim_start());
        }
    }
    (None, trimmed)
}

fn parse_reply(text: &str) -> Option<NexusReply> {
    let (mark_word, rest) = split_mark(text);
    let mark = mark_word.and_then(StatusMark::from_symbol);
    // A mark that is not one of the four means this is not a reply (chat
    // that starts with an emoji).
    if mark_word.is_some() && mark.is_none() {
        return None;
    }
    let (firmware, after) = [
        ("JT", NexusFirmware::Nexus),
        ("OM", NexusFirmware::Oximesh),
        ("Nexus", NexusFirmware::Nexus27),
    ]
    .into_iter()
    .find_map(|(tag, firmware)| {
        let after = rest.strip_prefix(tag)?;
        (after.is_empty() || after.starts_with([' ', ':'])).then_some((firmware, after))
    })?;
    let first_line = after.split('\n').next().unwrap_or_default();
    let colon = first_line.find(':')?;
    let title = first_line[..colon].trim();
    // Titles are short words: `RT`, `RSSI SF7`, `Firewall Stats`, `OM Ignores`.
    let title_ok = title.len() <= 32
        && title
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.'));
    // 2.7 writes "Nexus", which is also a word people chat with: only an
    // all-capitals title (or none) counts there.
    let nexus27_ok = firmware != NexusFirmware::Nexus27 || !title.chars().any(|c| c.is_lowercase());
    if !title_ok || !nexus27_ok {
        return None;
    }
    Some(NexusReply {
        firmware: Some(firmware),
        mark,
        title: title.to_owned(),
        kind: title
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_uppercase(),
        body: after[colon + 1..].trim_start_matches(' ').to_owned(),
    })
}

/// A ping bot's answer: a title line of its own over an `RSSI` body.
fn parse_pong(text: &str) -> Option<NexusReply> {
    if !text.contains("📡 Hops:") || !text.contains("📶 RSSI:") {
        return None;
    }
    let (title, body) = text.split_once('\n')?;
    if title.contains("Hops:") {
        return None;
    }
    let (_, title) = split_mark(title);
    Some(NexusReply {
        firmware: None,
        mark: None,
        title: title.trim().to_owned(),
        kind: "PONG".to_owned(),
        body: body.to_owned(),
    })
}

/// Numbers and words read from a reply's body.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ReplyValues {
    /// About the node itself: battery, channel use, temperatures, sensors,
    /// uptime. Names follow the Telemetry tab's where they mean the same.
    pub device: BTreeMap<String, f64>,
    /// How the node heard the command (RT, RSSI, pongs): RSSI, SNR,
    /// frequency error, hops.
    pub heard: BTreeMap<String, f64>,
    /// Words: version, role, relay, the signature verdict of RSSI.
    pub text: BTreeMap<String, String>,
    /// Fields a sensor prints as exactly 0 when it does not measure them
    /// (a BMP280 has no humidity): left out of `device`, listed here.
    pub not_measured: Vec<String>,
}

/// A number at the start of `text` (`-0.00V(101%)` → -0.0), and the rest.
fn leading_number(text: &str) -> Option<(f64, &str)> {
    let end = text
        .char_indices()
        .find(|&(index, c)| {
            !(c.is_ascii_digit() || c == '.' || ((c == '-' || c == '+') && index == 0))
        })
        .map_or(text.len(), |(index, _)| index);
    let number: f64 = text[..end].parse().ok()?;
    number.is_finite().then_some((number, &text[end..]))
}

/// `KEY:value` tokens of one line. A key may be followed by a space
/// (`Δf: 167Hz`); `Relay:` takes the rest of the line (`Relay:Qan5 (*04)`).
fn tokens(line: &str) -> Vec<(String, String)> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let mut out = Vec::new();
    let mut index = 0;
    while index < words.len() {
        let word = words[index];
        index += 1;
        let Some((key, value)) = word.split_once(':') else {
            continue;
        };
        if key.is_empty() || key.chars().any(char::is_whitespace) {
            continue;
        }
        if key == "Relay" && !value.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            let mut rest = vec![value];
            rest.extend(&words[index..]);
            out.push((key.to_owned(), rest.join(" ").trim().to_owned()));
            break;
        }
        if value.is_empty() && index < words.len() {
            out.push((key.to_owned(), words[index].to_owned()));
            index += 1;
        } else {
            out.push((key.to_owned(), value.to_owned()));
        }
    }
    out
}

/// `0d 0h 1m 2s` in seconds.
fn parse_dhms(text: &str) -> Option<f64> {
    let mut total = 0.0;
    let mut seen = false;
    for word in text.split_whitespace() {
        let (number, unit) = leading_number(word)?;
        total += number
            * match unit {
                "d" => 86_400.0,
                "h" => 3_600.0,
                "m" => 60.0,
                "s" => 1.0,
                _ => return None,
            };
        seen = true;
    }
    seen.then_some(total)
}

fn put(values: &mut ReplyValues, map: &str, name: &str, value: f64) {
    let target = if map == "heard" {
        &mut values.heard
    } else {
        &mut values.device
    };
    target.insert(name.to_owned(), value);
}

/// Read the values out of a reply of `kind` (`RT`, `TELEMETRY`, `RSSI`,
/// `PONG`, `STATS`, `UPTIME`, `VERSION`, `INFO`); other kinds give nothing.
pub fn reply_values(kind: &str, body: &str) -> ReplyValues {
    let mut values = ReplyValues::default();
    match kind {
        "VERSION" => {
            let version = body.trim();
            if !version.is_empty() && !version.contains('\n') {
                values.text.insert("version".into(), version.to_owned());
            }
            return values;
        }
        "UPTIME" => {
            if let Some(seconds) = parse_dhms(body.trim()) {
                values.device.insert("uptime_seconds".into(), seconds);
            }
            return values;
        }
        "INFO" => {
            for line in body.lines() {
                if let Some((key, value)) = line.split_once(": ") {
                    match key.trim() {
                        "Ver" => values.text.insert("version".into(), value.trim().into()),
                        "Role" => values.text.insert("role".into(), value.trim().into()),
                        _ => None,
                    };
                }
            }
            return values;
        }
        "RT" | "TELEMETRY" | "RSSI" | "PONG" | "STATS" => {}
        _ => return values,
    }
    let stats = kind == "STATS";
    let mut zeros: Vec<&'static str> = Vec::new();
    let mut env: Vec<(&'static str, f64)> = Vec::new();
    for line in body.lines() {
        for (key, value) in tokens(line) {
            let number = leading_number(&value);
            let num = number.map(|(n, _)| n);
            match (key.as_str(), num) {
                ("ChU" | "CU", Some(n)) => put(&mut values, "device", "channel_utilization", n),
                ("TxU" | "AT", Some(n)) => put(&mut values, "device", "air_util_tx", n),
                ("DB", Some(n)) => {
                    // `DB:4.11V(94%)`; 101 % is "on external power".
                    let percent = number
                        .and_then(|(_, rest)| rest.strip_prefix("V("))
                        .and_then(leading_number)
                        .map(|(p, _)| p);
                    if let Some(percent) = percent {
                        put(&mut values, "device", "battery_level", percent);
                    }
                    put(&mut values, "device", "voltage", n);
                }
                ("B%", Some(n)) => put(&mut values, "device", "battery_level", n),
                ("BV", Some(n)) => put(&mut values, "device", "voltage", n),
                ("V1" | "V2" | "V3", Some(n)) => {
                    let name = format!("ina_voltage{}", &key[1..]);
                    put(&mut values, "device", &name, n);
                }
                ("I1" | "I2" | "I3", Some(n)) => {
                    let name = format!("ina_current{}", &key[1..]);
                    put(&mut values, "device", &name, n);
                }
                ("T", Some(n)) => env.push(("temperature", n)),
                // `H:0/3` is hops in RT; `H:95%` is humidity.
                ("H", Some(n)) if value.contains('/') => {
                    put(&mut values, "heard", "hops_used", n);
                    if let Some((start, _)) = value
                        .split_once('/')
                        .map(|(_, s)| s)
                        .and_then(leading_number)
                    {
                        put(&mut values, "heard", "hop_start", start);
                    }
                }
                ("H", Some(n)) => env.push(("relative_humidity", n)),
                ("P", Some(n)) => env.push(("barometric_pressure", n)),
                ("Lux", Some(n)) => put(&mut values, "device", "lux", n),
                ("UV", Some(n)) => put(&mut values, "device", "uv_lux", n),
                ("CPUT", Some(n)) => put(&mut values, "device", "cpu_temperature", n),
                // RT prints uptime in days with two decimals.
                ("Up", Some(n)) => put(
                    &mut values,
                    "device",
                    "uptime_seconds",
                    (n * 86_400.0).round(),
                ),
                ("R" | "RSSI", Some(n)) => put(&mut values, "heard", "rssi", n),
                ("S" | "SNR", Some(n)) => put(&mut values, "heard", "snr", n),
                ("F" | "Δf", Some(n)) => put(&mut values, "heard", "frequency_error", n),
                ("CR", Some(n)) if n > 0.0 => put(&mut values, "heard", "coding_rate", n),
                ("Hops", Some(n)) => {
                    put(&mut values, "heard", "hops_used", n);
                    if let Some((start, _)) = value
                        .split_once('/')
                        .map(|(_, s)| s)
                        .and_then(leading_number)
                    {
                        put(&mut values, "heard", "hop_start", start);
                    }
                }
                ("OM", Some(n)) => put(&mut values, "heard", "ok_to_mqtt", n),
                ("MQTT", Some(n)) => put(&mut values, "heard", "via_mqtt", n),
                ("UDP", Some(n)) => put(&mut values, "heard", "via_udp", n),
                ("PKI", Some(n)) => put(&mut values, "heard", "pki", n),
                ("S", None) => {
                    if let Some(mark) = StatusMark::from_symbol(value.trim()) {
                        values
                            .text
                            .insert("signature".into(), format!("{mark:?}").to_lowercase());
                    }
                }
                ("relay" | "Relay", _) if !stats => {
                    values.text.insert("relay".into(), value.trim().to_owned());
                }
                // STATS: counters since boot.
                ("TX", Some(n)) if stats => put(&mut values, "device", "num_packets_tx", n),
                ("RX", Some(n)) if stats => put(&mut values, "device", "num_packets_rx", n),
                ("Bad", Some(n)) if stats => put(&mut values, "device", "num_packets_rx_bad", n),
                ("Dp", Some(n)) if stats => put(&mut values, "device", "num_rx_dupe", n),
                ("Relay", Some(n)) if stats => put(&mut values, "device", "num_tx_relay", n),
                ("Can", Some(n)) if stats => put(&mut values, "device", "num_tx_relay_canceled", n),
                ("Drop", Some(n)) if stats => put(&mut values, "device", "num_tx_dropped", n),
                ("Noise", Some(n)) if stats => put(&mut values, "device", "noise_floor", n),
                _ => {}
            }
        }
    }
    // A sensor prints what it does not measure as exactly 0; with all three
    // at 0 there is no environment sensor at all.
    for (name, value) in env {
        let unmeasured = value == 0.0 && (name != "temperature" || zeros_all(body));
        if unmeasured {
            zeros.push(name);
        } else {
            values.device.insert(name.to_owned(), value);
        }
    }
    values.not_measured = zeros.into_iter().map(str::to_owned).collect();
    // On external power (101 %) without a battery the firmware prints
    // `0.00V` or `-0.00V`: no reading. A real voltage there is kept.
    if values.device.get("battery_level") == Some(&101.0)
        && values
            .device
            .get("voltage")
            .is_some_and(|volts| volts.abs() < 0.05)
    {
        values.device.remove("voltage");
    }
    values
}

/// `T:0.0C H:0% P:0` (or `P:0.00`) all zero: no environment sensor.
fn zeros_all(body: &str) -> bool {
    body.lines().any(|line| {
        let tokens = tokens(line);
        let zero = |key: &str| {
            tokens
                .iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| leading_number(v))
                .is_some_and(|(n, _)| n == 0.0)
        };
        zero("T") && zero("H") && zero("P")
    })
}

/// Why a reply value cannot be right, if it cannot. Values are kept as sent
/// and shown in red with this reason.
pub fn implausible(name: &str, value: f64) -> Option<&'static str> {
    let out = |low: f64, high: f64| value < low || value > high;
    match name {
        "channel_utilization" | "air_util_tx" if out(0.0, 100.0) => Some("outside 0–100 %"),
        "battery_level" if out(0.0, 101.0) => Some("battery above 101 % or below 0"),
        "voltage" if out(0.0, 6.0) => Some("battery voltage outside 0–6 V"),
        "temperature" if out(-40.0, 85.0) => Some("temperature outside −40–85 °C"),
        "cpu_temperature" if out(-40.0, 125.0) => Some("chip temperature outside −40–125 °C"),
        "relative_humidity" if out(0.0, 100.0) => Some("humidity outside 0–100 %"),
        "barometric_pressure" if out(300.0, 1100.0) => Some("pressure outside 300–1100 hPa"),
        "rssi" if out(-200.0, 10.0) => Some("RSSI outside −200–10 dBm"),
        "snr" if out(-40.0, 40.0) => Some("SNR outside −40–40 dB"),
        "uptime_seconds" if value < 0.0 => Some("negative uptime"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(text: &str) -> NexusReply {
        match classify(text) {
            Some(NexusText::Reply(reply) | NexusText::Pong(reply)) => reply,
            other => panic!("not a reply: {other:?}"),
        }
    }

    // Real lines heard on 2026-12-16/17.
    const RT_OM: &str = "🟢 OM RT:\nH:0/3 relay:none\nR:-24 S:15.5 F:854.0\nCU:11.4% AT:0.0%\nB%:100% BV:4.24V\nT:14.7C P:943.98\nCPUT:20.7C Up:3.16";
    const RT_JT: &str = "🟢 JT RT:\nH:0/3 relay:none\nR:-24 S:14.2 F:0.0\nCU:6.1% AT:0.0%\nB%:57% BV:3.81V\nT:21.5C\nCPUT:21.5C Up:23.96";
    const TELEMETRY_27: &str = "Nexus TELEMETRY:\nChU:23.7% TxU:0.2%\nDB:-0.00V(101%)\nV1:6.62V I1:0mA\nT:3.6C H:95% P:887\n";
    const TELEMETRY_INA3: &str = "🔴 JT TELEMETRY:\nChU:24.3% TxU:0.0%\nDB:0.00V(101%)\nV1:13.00V I1:44mA\nV2:21.27V I2:46mA\nV3:13.00V I3:2mA\nT:0.0C H:0% P:0.00\n";
    const RSSI_27: &str = "Nexus RSSI:\n📡 Hops:4/6 Relay:Qan5 (*04)\n📶 RSSI:-59 SNR:10.8\n🔬 Δf: 167Hz\n🌐 OM:1 MQTT:0 UDP:0 PKI:0";
    const RSSI_SF7: &str = "🟢 JT RSSI SF7:\n📡 Hops:1/1 Relay:TG80,RPS (*ac)\n📶 RSSI:-108 SNR:5.0\n🔬 Δf: 0Hz CR:0\n🌐 OM:0⚠️ MQTT:0 UDP:0 PKI:0 S:🟢";
    const PONG: &str = "PUEBLO\n📡 Hops:3/5 Relay:CR1 (*c9)\n📶 RSSI:-69 SNR:8.8\n🔬 Δf: -120Hz CR:5\n🌐 OM:1 MQTT:0 UDP:0 S:🔴";

    #[test]
    fn commands_of_every_form() {
        let Some(NexusText::Command(command)) = classify("/nexus-device !1a2b3c4d rt") else {
            panic!()
        };
        assert_eq!(command.scope, "device");
        assert_eq!(command.target, Some(0x1a2b_3c4d));
        assert_eq!(command.word, "RT");
        let Some(NexusText::Command(command)) = classify("/nexus-node  Node2 RT") else {
            panic!()
        };
        assert_eq!(
            (command.selector.as_deref(), command.target),
            (Some("Node2"), None)
        );
        assert_eq!(command.command, "RT");
        let Some(NexusText::Command(command)) = classify("/jt teledia send 2") else {
            panic!()
        };
        assert_eq!(
            (command.scope.as_str(), command.word.as_str()),
            ("", "TELEDIA")
        );
        assert_eq!(command.command, "teledia send 2");
        assert!(classify("/nexusx rt").is_none());
        assert!(
            classify("/nexus-device !1a2b3c4d").is_none(),
            "no command after the target"
        );
        assert!(classify("/help me").is_none());
    }

    #[test]
    fn replies_of_the_three_firmwares_and_pongs() {
        let r = reply(RT_OM);
        assert_eq!(
            (r.firmware, r.mark, r.kind.as_str()),
            (Some(NexusFirmware::Oximesh), Some(StatusMark::Valid), "RT")
        );
        let r = reply(TELEMETRY_27);
        assert_eq!(
            (r.firmware, r.mark, r.kind.as_str()),
            (Some(NexusFirmware::Nexus27), None, "TELEMETRY")
        );
        let r = reply("🔒 JT WIFI:\nSSID:x");
        assert_eq!(
            (r.firmware, r.mark),
            (Some(NexusFirmware::Nexus), Some(StatusMark::Trusted))
        );
        let r = reply("Nexus: Unknown command 'drop'");
        assert_eq!(
            (r.title.as_str(), r.kind.as_str(), r.body.as_str()),
            ("", "", "Unknown command 'drop'")
        );
        let r = reply("🔴 JT UPTIME: 0d 0h 1m 2s");
        assert_eq!(
            (r.kind.as_str(), r.body.as_str()),
            ("UPTIME", "0d 0h 1m 2s")
        );
        let r = reply(RSSI_SF7);
        assert_eq!((r.title.as_str(), r.kind.as_str()), ("RSSI SF7", "RSSI"));
        let r = reply(PONG);
        assert_eq!(
            (r.firmware, r.title.as_str(), r.kind.as_str()),
            (None, "PUEBLO", "PONG")
        );
        let r = reply("🏓 Pong desde Villa\n📡 Hops:0/3 (Direct)\n📶 RSSI:-40 SNR:12.0");
        assert_eq!(r.title, "Pong desde Villa");

        // Chat that only looks a bit like it.
        assert!(
            classify("Nexus is great: yes").is_none(),
            "2.7 titles are capitals"
        );
        assert!(classify("😀 JT RT: hi").is_none(), "not a status mark");
        assert!(classify("JTX: hi").is_none());
        assert!(classify("hola, ¿qué tal?").is_none());
        assert_eq!(
            classify("P2: op: 12 (3.0%)\n"),
            Some(NexusText::Page {
                page: 2,
                body: "op: 12 (3.0%)\n".into()
            })
        );
    }

    #[test]
    fn rt_values() {
        let r = reply(RT_OM);
        let v = reply_values(&r.kind, &r.body);
        assert_eq!(v.device["battery_level"], 100.0);
        assert_eq!(v.device["voltage"], 4.24);
        assert_eq!(v.device["channel_utilization"], 11.4);
        assert_eq!(v.device["air_util_tx"], 0.0);
        assert_eq!(v.device["temperature"], 14.7);
        assert_eq!(v.device["barometric_pressure"], 943.98);
        assert_eq!(v.device["cpu_temperature"], 20.7);
        assert_eq!(v.device["uptime_seconds"], (3.16_f64 * 86_400.0).round());
        assert_eq!((v.heard["hops_used"], v.heard["hop_start"]), (0.0, 3.0));
        assert_eq!(
            (v.heard["rssi"], v.heard["snr"], v.heard["frequency_error"]),
            (-24.0, 15.5, 854.0)
        );
        assert_eq!(v.text["relay"], "none");
        assert!(
            !v.device.contains_key("relative_humidity"),
            "RT's H: is hops"
        );
        let r = reply(RT_JT);
        let v = reply_values(&r.kind, &r.body);
        assert_eq!(v.device["temperature"], 21.5);
        assert_eq!(v.device["uptime_seconds"], (23.96_f64 * 86_400.0).round());
        // Nexus 2.8 on external power.
        let v = reply_values(
            "RT",
            "H:3/7 relay:4a\nR:-97 S:0.0 F:0.0\nCU:32.2% AT:2.6%\nB%:101% BV:0.00V",
        );
        assert_eq!(v.device["battery_level"], 101.0);
        assert!(!v.device.contains_key("voltage"));
        let v = reply_values("RT", "B%:101% BV:4.98V");
        assert_eq!(v.device["voltage"], 4.98, "a real voltage on USB is kept");
    }

    #[test]
    fn telemetry_values_external_power_and_absent_sensors() {
        let r = reply(TELEMETRY_27);
        let v = reply_values(&r.kind, &r.body);
        assert_eq!(v.device["battery_level"], 101.0);
        assert!(
            !v.device.contains_key("voltage"),
            "-0.00 V on external power is no reading"
        );
        assert_eq!(
            (v.device["ina_voltage1"], v.device["ina_current1"]),
            (6.62, 0.0)
        );
        assert_eq!(v.device["relative_humidity"], 95.0);
        assert_eq!(v.device["barometric_pressure"], 887.0);
        assert!(v.not_measured.is_empty());

        // No environment sensor: T, H and P all print 0.
        let r = reply(TELEMETRY_INA3);
        let v = reply_values(&r.kind, &r.body);
        assert_eq!(v.device["ina_voltage2"], 21.27);
        assert_eq!(v.device["ina_current3"], 2.0);
        assert_eq!(
            v.not_measured,
            ["temperature", "relative_humidity", "barometric_pressure"]
        );
        assert!(!v.device.contains_key("temperature"));

        // A sensor without humidity or pressure: only those are left out.
        let v = reply_values(
            "TELEMETRY",
            "ChU:26.6% TxU:2.5%\nDB:4.11V(94%)\nT:3.8C H:71% P:0\n",
        );
        assert_eq!(
            (v.device["voltage"], v.device["battery_level"]),
            (4.11, 94.0)
        );
        assert_eq!(v.device["temperature"], 3.8);
        assert_eq!(v.not_measured, ["barometric_pressure"]);
        let v = reply_values("TELEMETRY", "T:0.0C H:50% P:900\n");
        assert_eq!(
            v.device["temperature"], 0.0,
            "0 °C is a real temperature when the rest reads"
        );

        // OxiMesh can stop after the battery line.
        let v = reply_values("TELEMETRY", "ChU:12.5% TxU:0.0%\nDB:3.92V(69%)");
        assert_eq!(v.device.len(), 4);
    }

    #[test]
    fn rssi_and_pong_values() {
        let r = reply(RSSI_27);
        let v = reply_values(&r.kind, &r.body);
        assert_eq!((v.heard["hops_used"], v.heard["hop_start"]), (4.0, 6.0));
        assert_eq!(
            (v.heard["rssi"], v.heard["snr"], v.heard["frequency_error"]),
            (-59.0, 10.8, 167.0)
        );
        assert_eq!(v.text["relay"], "Qan5 (*04)");
        assert_eq!(v.heard["ok_to_mqtt"], 1.0);
        assert!(!v.heard.contains_key("coding_rate"));
        let r = reply(RSSI_SF7);
        let v = reply_values(&r.kind, &r.body);
        assert_eq!(v.text["relay"], "TG80,RPS (*ac)");
        assert_eq!(v.heard["ok_to_mqtt"], 0.0, "OM:0⚠️");
        assert!(!v.heard.contains_key("coding_rate"), "CR:0 is unknown");
        assert_eq!(v.text["signature"], "valid");
        let r = reply(PONG);
        let v = reply_values(&r.kind, &r.body);
        assert_eq!(
            (
                v.heard["rssi"],
                v.heard["coding_rate"],
                v.heard["frequency_error"]
            ),
            (-69.0, 5.0, -120.0)
        );
        assert_eq!(v.text["signature"], "unsigned");
        assert!(v.device.is_empty());
    }

    #[test]
    fn stats_uptime_version_info() {
        let v = reply_values(
            "STATS",
            "\nTX:120 RX:3400\nBad:12(0%) Dp:800(23%)\nRelay:40 Can:5\nDrop:1 Noise:-112",
        );
        assert_eq!(v.device["num_packets_rx"], 3400.0);
        assert_eq!(v.device["num_packets_rx_bad"], 12.0);
        assert_eq!(v.device["num_tx_relay"], 40.0);
        assert_eq!(v.device["noise_floor"], -112.0);
        assert!(!v.text.contains_key("relay"));
        let v = reply_values("UPTIME", "2d 1h 22m 20s");
        assert_eq!(
            v.device["uptime_seconds"],
            2.0 * 86_400.0 + 3_600.0 + 22.0 * 60.0 + 20.0
        );
        assert!(reply_values("UPTIME", "soon").device.is_empty());
        assert_eq!(
            reply_values("VERSION", "2.7.242.d40b0ff").text["version"],
            "2.7.242.d40b0ff"
        );
        let v = reply_values(
            "INFO",
            "\n!1a2b3c4d [Test]\nVer: 2.8.2-Oxi_10bb434\nRole: MUTE\nMAC: aa:bb",
        );
        assert_eq!(
            (v.text["version"].as_str(), v.text["role"].as_str()),
            ("2.8.2-Oxi_10bb434", "MUTE")
        );
        assert!(!v.text.contains_key("mac"));
        assert_eq!(
            reply_values("WIFI", "SSID:x\nRSSI:-76"),
            ReplyValues::default()
        );
    }

    #[test]
    fn implausible_values() {
        assert!(implausible("barometric_pressure", 0.0).is_some());
        assert!(implausible("barometric_pressure", 943.98).is_none());
        assert!(implausible("battery_level", 101.0).is_none());
        assert!(implausible("battery_level", 102.0).is_some());
        assert!(implausible("voltage", -0.5).is_some());
        assert!(implausible("relative_humidity", 101.0).is_some());
    }
}
