//! Nexus and OxiMesh commands and replies, read from the stored text messages.
//!
//! Nothing is stored twice: messages are parsed when asked for (a week of
//! them is a few thousand rows), so a better parser applies to everything
//! already heard. The only extra column is `messages.reply_id` (schema v26),
//! which ties a reply to the command it answers.
//!
//! A reply belongs to the command whose packet id its `reply_id` names. Without
//! one it goes to the newest command on the same channel in the last
//! [`REPLY_WINDOW_SECS`] that it could answer, as the Jentastic app does; a
//! page without one goes where its sender's last answer went. What is left is
//! listed on its own: notices nobody asked for, pongs, answers to commands
//! sent before the history starts.

use std::collections::{BTreeMap, HashMap};

use anyhow::Result;
use muxtastic_core::nexus_reply::{
    classify, implausible, reply_values, NexusCommand, NexusFirmware, NexusReply, NexusText,
    ReplyValues, StatusMark,
};
use rusqlite::{params, Connection};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::db::BreakdownWindow;
use crate::telemetry_db::{bucket_series, TelemetryFlag, TelemetrySeries};

/// How long after a command a reply without `reply_id` may still answer it.
pub const REPLY_WINDOW_SECS: i64 = 90;
/// Exchanges returned at most, newest first.
pub const MAX_EXCHANGES: usize = 300;
/// Implausible values kept per node in the overview.
const MAX_NODE_FLAGS: usize = 20;

/// One stored text message, as far as Nexus needs it.
#[derive(Debug, Clone)]
struct Row {
    id: i64,
    packet_id: u32,
    reply_id: u32,
    from: u32,
    channel_name: String,
    text: String,
    at: i64,
}

fn load(connection: &Connection, since: i64, until: i64, from: Option<u32>) -> Result<Vec<Row>> {
    let mut statement = connection.prepare_cached(
        "SELECT id, packet_id, COALESCE(reply_id, 0), from_num, COALESCE(channel_name, ''),
                text, received_at
         FROM messages
         WHERE received_at >= ?1 AND received_at < ?2 AND (?3 IS NULL OR from_num = ?3)
         ORDER BY received_at, id",
    )?;
    let rows = statement
        .query_map(params![since, until, from.map(i64::from)], |row| {
            Ok(Row {
                id: row.get(0)?,
                packet_id: row.get::<_, i64>(1)? as u32,
                reply_id: row.get::<_, i64>(2)? as u32,
                from: row.get::<_, i64>(3)? as u32,
                channel_name: row.get(4)?,
                text: row.get(5)?,
                at: row.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// A node's name as the nodes table has it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct NodeName {
    pub node_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub long_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short_name: Option<String>,
}

fn names(
    connection: &Connection,
    nums: impl IntoIterator<Item = u32>,
) -> Result<HashMap<u32, NodeName>> {
    let mut statement =
        connection.prepare_cached("SELECT long_name, short_name FROM nodes WHERE num = ?1")?;
    let mut out = HashMap::new();
    for num in nums {
        if out.contains_key(&num) {
            continue;
        }
        let (long_name, short_name) = statement
            .query_row(params![i64::from(num)], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap_or((None, None));
        out.insert(
            num,
            NodeName {
                node_id: format!("!{num:08x}"),
                long_name,
                short_name,
            },
        );
    }
    Ok(out)
}

/// The command an exchange starts with.
#[derive(Debug, Clone, Serialize)]
pub struct ExchangeCommand {
    pub message_id: i64,
    pub at: i64,
    pub from: NodeName,
    pub channel_name: String,
    pub text: String,
    pub command: NexusCommand,
}

/// One node's answer within an exchange: unpaged replies and pages put back
/// together.
#[derive(Debug, Clone, Serialize)]
pub struct ExchangeAnswer {
    pub from: NodeName,
    pub first_at: i64,
    pub last_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware: Option<NexusFirmware>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mark: Option<StatusMark>,
    /// `RT`, `TELEMETRY`, `PONG`, … or empty.
    pub kind: String,
    pub title: String,
    /// Everything that arrived, in order: unpaged replies, then the pages
    /// joined (pages are cut mid-line, so they are joined without a break).
    pub text: String,
    /// Page numbers that arrived, and the ones before the last that did not.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pages: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_pages: Vec<u16>,
    pub values: ReplyValues,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<TelemetryFlag>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Exchange {
    /// None when no command was heard for these answers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<ExchangeCommand>,
    pub answers: Vec<ExchangeAnswer>,
    /// Newest activity, for ordering.
    pub at: i64,
}

/// A value and when it was reported.
#[derive(Debug, Clone, Serialize)]
pub struct Stamped<T> {
    pub value: T,
    pub at: i64,
    /// The reply kind it came from (`RT`, `TELEMETRY`, …).
    pub kind: String,
}

/// Everything a node's replies say, newest value of each.
#[derive(Debug, Clone, Serialize)]
pub struct NexusNode {
    #[serde(flatten)]
    pub name: NodeName,
    pub node_num: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware: Option<NexusFirmware>,
    /// Newest status mark it replied with (2.7 never sends one).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mark: Option<StatusMark>,
    /// Title of its pongs, for ping bots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pong_title: Option<String>,
    pub last_at: i64,
    /// Replies (pages not counted) per kind.
    pub kinds: BTreeMap<String, usize>,
    pub device: BTreeMap<String, Stamped<f64>>,
    pub heard: BTreeMap<String, Stamped<f64>>,
    pub text: BTreeMap<String, Stamped<String>>,
    /// What its newest TELEMETRY or RT did not measure.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_measured: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<TelemetryFlag>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NexusOverview {
    pub since: i64,
    pub nodes: Vec<NexusNode>,
    pub exchanges: Vec<Exchange>,
    /// All exchanges in the window, before the [`MAX_EXCHANGES`] cut.
    pub exchange_count: usize,
    pub commands: usize,
    pub replies: usize,
    pub pages: usize,
    pub pongs: usize,
}

/// The implausible values of one reply.
fn reply_flags(at: i64, kind: &str, values: &ReplyValues) -> Vec<TelemetryFlag> {
    values
        .device
        .iter()
        .chain(&values.heard)
        .filter_map(|(field, value)| {
            implausible(field, *value).map(|why| TelemetryFlag {
                at,
                kind: kind.to_ascii_lowercase(),
                field: field.clone(),
                value: Value::from(*value),
                why,
            })
        })
        .collect()
}

/// A reply's or a whole answer's text as the reply parser reads it.
fn read_reply(text: &str) -> Option<NexusReply> {
    match classify(text) {
        Some(NexusText::Reply(reply) | NexusText::Pong(reply)) => Some(reply),
        _ => None,
    }
}

#[derive(Default)]
struct AnswerParts {
    from: u32,
    first_at: i64,
    last_at: i64,
    direct: Vec<String>,
    pages: BTreeMap<u16, String>,
}

impl AnswerParts {
    fn finish(self, names: &HashMap<u32, NodeName>) -> ExchangeAnswer {
        let paged: String = self.pages.values().cloned().collect();
        let mut text = self.direct.join("\n");
        if !paged.is_empty() {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(&paged);
        }
        let last_page = self.pages.keys().max().copied().unwrap_or(0);
        let missing_pages = (1..last_page)
            .filter(|page| !self.pages.contains_key(page))
            .collect();
        // The first unpaged reply says what this is; a paged answer says it
        // in its first page (`JT Firewall Stats:\n…`).
        let head = self
            .direct
            .iter()
            .find_map(|text| read_reply(text))
            .or_else(|| self.pages.get(&1).and_then(|body| read_reply(body)));
        let (firmware, mark, kind, title, values) = match head {
            Some(reply) => {
                let values = reply_values(&reply.kind, &reply.body);
                (reply.firmware, reply.mark, reply.kind, reply.title, values)
            }
            None => (
                None,
                None,
                String::new(),
                String::new(),
                ReplyValues::default(),
            ),
        };
        let flags = reply_flags(self.last_at, &kind, &values);
        ExchangeAnswer {
            from: names.get(&self.from).cloned().unwrap_or_default(),
            first_at: self.first_at,
            last_at: self.last_at,
            firmware,
            mark,
            kind,
            title,
            text,
            pages: self.pages.keys().copied().collect(),
            missing_pages,
            values,
            flags,
        }
    }
}

struct Building {
    command: Option<(Row, NexusCommand)>,
    answers: Vec<AnswerParts>,
    at: i64,
}

impl Building {
    fn part(&mut self, row: &Row) -> &mut AnswerParts {
        self.at = self.at.max(row.at);
        if let Some(index) = self
            .answers
            .iter()
            .position(|answer| answer.from == row.from)
        {
            let answer = &mut self.answers[index];
            answer.last_at = answer.last_at.max(row.at);
            return answer;
        }
        self.answers.push(AnswerParts {
            from: row.from,
            first_at: row.at,
            last_at: row.at,
            ..Default::default()
        });
        self.answers.last_mut().expect("just pushed")
    }
}

/// Whether a reply from `from` can answer `command`. Only a
/// `-device` command names its node. Everything else may be answered by the
/// sending node itself too (the node an app sends `/jent RT` through runs it
/// as well), and a name, MAC or group is not checked.
fn could_answer(command: &NexusCommand, from: u32) -> bool {
    match command.scope.as_str() {
        "device" => command.target == Some(from),
        _ => true,
    }
}

/// Every Nexus command, reply, page and pong from `since` on, matched up.
pub(crate) fn overview(connection: &Connection, since: i64, now: i64) -> Result<NexusOverview> {
    let rows = load(connection, since, now + 1, None)?;
    let mut exchanges: Vec<Building> = Vec::new();
    let mut by_packet: HashMap<u32, usize> = HashMap::new();
    // Index into `exchanges` of each command, oldest first.
    let mut commands: Vec<usize> = Vec::new();
    let mut last_answer: HashMap<u32, (usize, i64)> = HashMap::new();
    let (mut n_commands, mut n_replies, mut n_pages, mut n_pongs) = (0, 0, 0, 0);
    let mut node_rows: Vec<(Row, NexusReply)> = Vec::new();

    for row in rows {
        let Some(parsed) = classify(&row.text) else {
            continue;
        };
        let reply = match parsed {
            NexusText::Command(command) => {
                n_commands += 1;
                exchanges.push(Building {
                    command: Some((row.clone(), command)),
                    answers: Vec::new(),
                    at: row.at,
                });
                let index = exchanges.len() - 1;
                if row.packet_id != 0 {
                    by_packet.insert(row.packet_id, index);
                }
                commands.push(index);
                continue;
            }
            NexusText::Page { page, body } => {
                n_pages += 1;
                let owner = (row.reply_id != 0)
                    .then(|| by_packet.get(&row.reply_id).copied())
                    .flatten()
                    .or_else(|| {
                        last_answer
                            .get(&row.from)
                            .filter(|(_, at)| row.at - at <= REPLY_WINDOW_SECS)
                            .map(|(index, _)| *index)
                    });
                let index = owner.unwrap_or_else(|| {
                    exchanges.push(Building {
                        command: None,
                        answers: Vec::new(),
                        at: row.at,
                    });
                    exchanges.len() - 1
                });
                exchanges[index]
                    .part(&row)
                    .pages
                    .entry(page)
                    .or_insert(body);
                last_answer.insert(row.from, (index, row.at));
                continue;
            }
            NexusText::Reply(reply) => {
                n_replies += 1;
                reply
            }
            NexusText::Pong(reply) => {
                n_pongs += 1;
                reply
            }
        };
        let pong = reply.firmware.is_none();
        let owner = (row.reply_id != 0)
            .then(|| by_packet.get(&row.reply_id).copied())
            .flatten()
            .filter(|index| {
                exchanges[*index]
                    .command
                    .as_ref()
                    .is_some_and(|(_, command)| could_answer(command, row.from))
            })
            .or_else(|| {
                if pong {
                    return None;
                }
                commands.iter().rev().copied().find(|index| {
                    let Some((sent, command)) = &exchanges[*index].command else {
                        return false;
                    };
                    row.at - sent.at <= REPLY_WINDOW_SECS
                        && sent.at <= row.at
                        && sent.channel_name == row.channel_name
                        && could_answer(command, row.from)
                })
            });
        let index = owner.unwrap_or_else(|| {
            exchanges.push(Building {
                command: None,
                answers: Vec::new(),
                at: row.at,
            });
            exchanges.len() - 1
        });
        exchanges[index].part(&row).direct.push(row.text.clone());
        last_answer.insert(row.from, (index, row.at));
        node_rows.push((row, reply));
    }

    // Names of everyone involved.
    let mut nums: Vec<u32> = node_rows.iter().map(|(row, _)| row.from).collect();
    for exchange in &exchanges {
        if let Some((row, _)) = &exchange.command {
            nums.push(row.from);
        }
        nums.extend(exchange.answers.iter().map(|answer| answer.from));
    }
    let names = names(connection, nums)?;

    let mut nodes: BTreeMap<u32, NexusNode> = BTreeMap::new();
    for (row, reply) in &node_rows {
        let node = nodes.entry(row.from).or_insert_with(|| NexusNode {
            name: names.get(&row.from).cloned().unwrap_or_default(),
            node_num: row.from,
            firmware: None,
            mark: None,
            pong_title: None,
            last_at: 0,
            kinds: BTreeMap::new(),
            device: BTreeMap::new(),
            heard: BTreeMap::new(),
            text: BTreeMap::new(),
            not_measured: Vec::new(),
            flags: Vec::new(),
        });
        node.last_at = node.last_at.max(row.at);
        *node.kinds.entry(reply.kind.clone()).or_default() += 1;
        if reply.firmware.is_some() {
            node.firmware = reply.firmware;
            node.mark = reply.mark;
        } else {
            node.pong_title = Some(reply.title.clone());
        }
        let values = reply_values(&reply.kind, &reply.body);
        let stamp = |value| Stamped {
            value,
            at: row.at,
            kind: reply.kind.clone(),
        };
        for (name, value) in &values.device {
            node.device.insert(name.clone(), stamp(*value));
        }
        for (name, value) in &values.heard {
            node.heard.insert(name.clone(), stamp(*value));
        }
        for (name, value) in &values.text {
            node.text.insert(
                name.clone(),
                Stamped {
                    value: value.clone(),
                    at: row.at,
                    kind: reply.kind.clone(),
                },
            );
        }
        if matches!(reply.kind.as_str(), "TELEMETRY" | "RT") {
            node.not_measured = values.not_measured.clone();
        }
        node.flags.extend(reply_flags(row.at, &reply.kind, &values));
        if node.flags.len() > MAX_NODE_FLAGS {
            node.flags.drain(..node.flags.len() - MAX_NODE_FLAGS);
        }
    }
    let mut nodes: Vec<NexusNode> = nodes.into_values().collect();
    nodes.sort_by(|a, b| b.last_at.cmp(&a.last_at).then(a.node_num.cmp(&b.node_num)));

    let exchange_count = exchanges.len();
    exchanges.sort_by_key(|exchange| std::cmp::Reverse(exchange.at));
    exchanges.truncate(MAX_EXCHANGES);
    let exchanges = exchanges
        .into_iter()
        .map(|building| Exchange {
            at: building.at,
            command: building.command.map(|(row, command)| ExchangeCommand {
                message_id: row.id,
                at: row.at,
                from: names.get(&row.from).cloned().unwrap_or_default(),
                channel_name: row.channel_name,
                text: row.text,
                command,
            }),
            answers: building
                .answers
                .into_iter()
                .map(|answer| answer.finish(&names))
                .collect(),
        })
        .collect();

    Ok(NexusOverview {
        since,
        nodes,
        exchanges,
        exchange_count,
        commands: n_commands,
        replies: n_replies,
        pages: n_pages,
        pongs: n_pongs,
    })
}

/// One node's reply values over `window`, as the Telemetry charts take them.
///
/// Keys are `rt.voltage`, `telemetry.battery_level`, `pong_heard.rssi`, …:
/// the reply kind keeps RT's uptime (days with two decimals) apart from
/// UPTIME's exact seconds, so rounding never looks like a reboot.
pub(crate) fn series(
    connection: &Connection,
    node_num: u32,
    window: BreakdownWindow,
) -> Result<TelemetrySeries> {
    let rows = load(connection, window.start, window.end(), Some(node_num))?;
    let mut samples: Vec<(i64, String, Map<String, Value>)> = Vec::new();
    for row in rows {
        let Some(reply) = read_reply(&row.text) else {
            continue;
        };
        let values = reply_values(&reply.kind, &reply.body);
        let kind = reply.kind.to_ascii_lowercase();
        if !values.device.is_empty() {
            let map = values
                .device
                .iter()
                .map(|(name, value)| (name.clone(), Value::from(*value)))
                .collect();
            samples.push((row.at, kind.clone(), map));
        }
        if !values.heard.is_empty() {
            let map = values
                .heard
                .iter()
                .map(|(name, value)| (name.clone(), Value::from(*value)))
                .collect();
            samples.push((row.at, format!("{kind}_heard"), map));
        }
    }
    Ok(bucket_series(
        node_num,
        window,
        &samples,
        false,
        |at, kind, map| {
            map.iter()
                .filter_map(|(field, value)| {
                    let number = value.as_f64()?;
                    implausible(field, number).map(|why| TelemetryFlag {
                        at,
                        kind: kind.to_owned(),
                        field: field.clone(),
                        value: value.clone(),
                        why,
                    })
                })
                .collect()
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection() -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE messages (id INTEGER PRIMARY KEY, packet_id INTEGER, from_num INTEGER,
                     channel_name TEXT, text TEXT, received_at INTEGER, reply_id INTEGER);
                 CREATE TABLE nodes (num INTEGER, long_name TEXT, short_name TEXT);
                 INSERT INTO nodes VALUES (2, 'Alpha', 'Alfa'), (3, 'Bravo', 'Brav');",
            )
            .unwrap();
        connection
    }

    fn say(
        connection: &Connection,
        at: i64,
        from: u32,
        packet: u32,
        reply_to: Option<u32>,
        channel: &str,
        text: &str,
    ) {
        connection
            .execute(
                "INSERT INTO messages (packet_id, from_num, channel_name, text, received_at, reply_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![packet, from, channel, text, at, reply_to],
            )
            .unwrap();
    }

    #[test]
    fn replies_find_their_commands() {
        let c = connection();
        let (app, alpha, bravo, bot) = (1, 2, 3, 4);
        // A -device command answered with reply_id, and an echo from another
        // node that only overheard it (it must not join).
        say(
            &c,
            100,
            app,
            10,
            None,
            "Admin",
            "/nexus-device !00000002 rt",
        );
        say(&c, 104, alpha, 11, Some(10), "Admin", "🟢 OM RT:\nH:0/3 relay:none\nR:-24 S:14.2 F:0.0\nCU:6.1% AT:0.0%\nB%:57% BV:3.81V\nCPUT:21.5C Up:23.96");
        say(
            &c,
            105,
            bravo,
            12,
            Some(10),
            "Admin",
            "Nexus RSSI:\n📡 Hops:1/3 Relay:*04\n📶 RSSI:-59 SNR:10.8",
        );
        // 2.7 has no reply_id here: the window and the channel decide.
        say(&c, 200, app, 20, None, "Nexus", "/nexus-node V1 telemetry");
        say(
            &c,
            210,
            bravo,
            21,
            None,
            "Other",
            "Nexus TELEMETRY:\nChU:1.0% TxU:0.0%\n",
        );
        say(&c, 230, bravo, 22, None, "Nexus", "Nexus TELEMETRY:\nChU:23.7% TxU:0.2%\nDB:-0.00V(101%)\nV1:6.62V I1:0mA\nT:3.6C H:95% P:0\n");
        // An unscoped command, answered by the sending node itself.
        say(&c, 300, alpha, 30, None, "Admin", "/jent RT");
        say(
            &c,
            302,
            alpha,
            31,
            Some(30),
            "Admin",
            "🔴 OM RT:\nCU:1.0% AT:0.0%",
        );
        // A paged answer with page 2 lost, the first page by reply_id, the
        // third by the sender's last answer.
        say(
            &c,
            400,
            app,
            40,
            None,
            "Admin",
            "/nexus-device !00000002 sensors",
        );
        say(
            &c,
            402,
            alpha,
            41,
            Some(40),
            "Admin",
            "🟢 OM: Paging sensors...",
        );
        say(
            &c,
            404,
            alpha,
            42,
            Some(40),
            "Admin",
            "P1: OM Sensors:\n  I2C (1 detected):\n  - BMP",
        );
        say(
            &c,
            410,
            alpha,
            43,
            None,
            "Admin",
            "P3: 280\n  GPS: (none)\n",
        );
        // A page long after its sender's last answer belongs to nothing heard.
        say(&c, 600, alpha, 60, None, "Admin", "P1: OM Late:\nx\n");
        // A pong and a notice nobody asked for; chat is ignored.
        say(
            &c,
            500,
            bot,
            50,
            Some(99),
            "Test",
            "PUEBLO\n📡 Hops:3/5 Relay:CR1 (*c9)\n📶 RSSI:-69 SNR:8.8\n🔬 Δf: -120Hz CR:5",
        );
        say(
            &c,
            510,
            bravo,
            51,
            None,
            "Nexus",
            "Nexus: Fake NodeInfo !12345678 injected",
        );
        say(&c, 520, app, 52, None, "Nexus", "hola");
        // Too late for the window.
        say(&c, 700, app, 70, None, "Nexus", "/nexus telemetry");
        say(
            &c,
            800,
            bravo,
            71,
            None,
            "Nexus",
            "Nexus TELEMETRY:\nChU:2.0% TxU:0.0%\n",
        );

        let view = overview(&c, 0, 1_000).unwrap();
        assert_eq!(
            (view.commands, view.replies, view.pages, view.pongs),
            (5, 8, 3, 1)
        );
        let find = |text: &str| {
            view.exchanges
                .iter()
                .find(|e| e.command.as_ref().is_some_and(|c| c.text == text))
                .unwrap_or_else(|| panic!("no exchange for {text}"))
        };
        let rt = find("/nexus-device !00000002 rt");
        assert_eq!(rt.answers.len(), 1, "Bravo was not asked");
        assert_eq!(rt.answers[0].from.short_name.as_deref(), Some("Alfa"));
        assert_eq!(rt.answers[0].first_at, 104);
        assert_eq!(rt.answers[0].values.device["voltage"], 3.81);
        assert_eq!(rt.answers[0].mark, Some(StatusMark::Valid));

        let telemetry = find("/nexus-node V1 telemetry");
        assert_eq!(
            telemetry.answers.len(),
            1,
            "the reply on another channel does not count"
        );
        assert_eq!(telemetry.answers[0].first_at, 230);
        assert_eq!(telemetry.answers[0].firmware, Some(NexusFirmware::Nexus27));
        assert_eq!(
            telemetry.answers[0].values.not_measured,
            ["barometric_pressure"]
        );

        let own = find("/jent RT");
        assert_eq!(own.answers[0].from.short_name.as_deref(), Some("Alfa"));

        let sensors = find("/nexus-device !00000002 sensors");
        assert_eq!(sensors.answers.len(), 1);
        let answer = &sensors.answers[0];
        assert_eq!(answer.pages, [1, 3]);
        assert_eq!(answer.missing_pages, [2]);
        assert_eq!(answer.kind, "", "the paging notice comes first");
        assert!(answer.text.contains("OM Sensors:") && answer.text.ends_with("GPS: (none)\n"));

        assert!(
            find("/nexus telemetry").answers.is_empty(),
            "100 s is past the window"
        );
        let loose: Vec<&str> = view
            .exchanges
            .iter()
            .filter(|e| e.command.is_none())
            .map(|e| e.answers[0].kind.as_str())
            .collect();
        assert_eq!(
            loose,
            ["TELEMETRY", "LATE", "", "PONG", "TELEMETRY", "RSSI"]
        );

        let bravo_node = view.nodes.iter().find(|n| n.node_num == bravo).unwrap();
        assert_eq!(bravo_node.firmware, Some(NexusFirmware::Nexus27));
        assert_eq!(
            bravo_node.device["channel_utilization"].value, 2.0,
            "newest wins"
        );
        assert_eq!(bravo_node.kinds["TELEMETRY"], 3);
        assert_eq!(bravo_node.heard["rssi"].value, -59.0);
        let bot_node = view.nodes.iter().find(|n| n.node_num == bot).unwrap();
        assert_eq!(bot_node.pong_title.as_deref(), Some("PUEBLO"));
        assert_eq!(bot_node.firmware, None);
    }

    #[test]
    fn series_keeps_reply_kinds_apart() {
        let c = connection();
        say(
            &c,
            1_000,
            2,
            1,
            None,
            "Admin",
            "🟢 OM RT:\nH:0/3 relay:none\nR:-24 S:14.2 F:0.0\nB%:57% BV:3.81V\nCPUT:21.5C Up:3.16",
        );
        say(&c, 1_100, 2, 2, None, "Admin", "🔴 OM UPTIME: 3d 4h 0m 0s");
        say(
            &c,
            1_200,
            2,
            3,
            None,
            "Admin",
            "🔴 OM TELEMETRY:\nChU:12.5% TxU:0.0%\nDB:3.92V(69%)\nT:99.0C H:50% P:900",
        );
        let window = BreakdownWindow::new(3_600, 3_600, 12, 0);
        let series = series(&c, 2, window).unwrap();
        assert_eq!(series.samples, 4, "RT gives device and heard rows");
        let mut keys: Vec<&str> = series.series.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert!(keys.contains(&"rt.voltage") && keys.contains(&"telemetry.voltage"));
        assert!(keys.contains(&"rt_heard.rssi") && keys.contains(&"uptime.uptime_seconds"));
        assert!(
            series.reboots.is_empty(),
            "RT's rounded days never meet UPTIME's seconds"
        );
        assert_eq!(series.flags.len(), 1);
        assert_eq!(
            (
                series.flags[0].kind.as_str(),
                series.flags[0].field.as_str()
            ),
            ("telemetry", "temperature")
        );
    }
}
