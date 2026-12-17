//! XModem file transfers between one app and the physical node.
//!
//! Meshtastic apps read and write files on the radio's flash with
//! `ToRadio.xmodemPacket` / `FromRadio.xmodemPacket`. The firmware runs a
//! single transfer at a time and has no idea that several apps share its API
//! session, so the multiplexer gives the transfer to one client at a time:
//!
//! * The first client to send an XModem frame owns the transfer. Any other
//!   client is answered with `CAN` while it is running.
//! * The node's XModem frames go to the owner only, never to every client.
//! * The transfer is over when the client sends `EOT` or `CAN`, the node sends
//!   `EOT` (end of a file it was sending), the node refuses to open the file
//!   (`NAK` to the opening frame), the owner disconnects, or nothing moved for
//!   [`IDLE`]. Frames from the node still reach the last owner for [`IDLE`]
//!   after the end, so the final `ACK` is not lost.
//! * A transfer that ends without its `EOT`/`CAN` (the owner disconnected or
//!   went quiet) leaves the firmware in it, so the multiplexer sends the node
//!   a `CAN` itself before anyone else may start one.
//!
//! Who may use XModem at all (admin addresses only) is decided by the router.

use std::time::{Duration, Instant};

use meshtastic::protobufs::{self as pb, from_radio, to_radio, x_modem::Control};

/// A transfer with no frame in either direction for this long is abandoned.
pub const IDLE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Owner {
    client: u64,
    last: Instant,
    /// The transfer ended; another client may start one.
    finished: bool,
    /// The client sent the opening frame (file name) and the node has not
    /// answered yet.
    opening: bool,
}

/// What to do with an XModem frame from a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// Forward it to the node. With `cancel_first`, send the node a `CAN`
    /// before it: the previous owner went quiet in the middle of a transfer.
    Granted { cancel_first: bool },
    /// Another client's transfer is running: answer `CAN`.
    Busy { owner: u64 },
}

#[derive(Debug, Default)]
pub struct XmodemLock {
    owner: Option<Owner>,
}

impl XmodemLock {
    pub fn new() -> Self {
        Self::default()
    }

    /// A client sent `frame`.
    pub fn claim(&mut self, client: u64, frame: &pb::XModem, now: Instant) -> Claim {
        let mut cancel_first = false;
        if let Some(owner) = self.owner {
            let running = !owner.finished && now.saturating_duration_since(owner.last) < IDLE;
            if owner.client != client && running {
                return Claim::Busy {
                    owner: owner.client,
                };
            }
            cancel_first = owner.client != client && !owner.finished;
        }

        let same = self.owner.filter(|owner| owner.client == client);
        let opens = opens_transfer(frame);
        let finished = match control(frame) {
            Control::Eot | Control::Can => true,
            _ if opens => false,
            // A stray frame (an ACK after the end, say) does not hold the lock.
            _ => same.is_none_or(|owner| owner.finished),
        };
        self.owner = Some(Owner {
            client,
            last: now,
            finished,
            opening: opens,
        });
        Claim::Granted { cancel_first }
    }

    /// The node sent `frame`: the client it belongs to, if any.
    pub fn from_node(&mut self, frame: &pb::XModem, now: Instant) -> Option<u64> {
        let owner = self.owner.as_mut()?;
        if now.saturating_duration_since(owner.last) >= IDLE {
            self.owner = None;
            return None;
        }
        owner.last = now;
        match control(frame) {
            Control::Eot | Control::Can => owner.finished = true,
            // The node could not open the file.
            Control::Nak if owner.opening => owner.finished = true,
            _ => {}
        }
        owner.opening = false;
        Some(owner.client)
    }

    /// A client disconnected; its transfer is over. True when it was still
    /// running: send the node a `CAN` so the firmware leaves it too.
    pub fn client_gone(&mut self, client: u64) -> bool {
        match self.owner {
            Some(owner) if owner.client == client => {
                self.owner = None;
                !owner.finished
            }
            _ => false,
        }
    }

    /// The client that owns a running transfer.
    pub fn running(&self, now: Instant) -> Option<u64> {
        self.owner
            .filter(|owner| !owner.finished && now.saturating_duration_since(owner.last) < IDLE)
            .map(|owner| owner.client)
    }
}

fn control(frame: &pb::XModem) -> Control {
    Control::try_from(frame.control).unwrap_or(Control::Nul)
}

/// `SOH`/`STX` with sequence 0 carries a file name: `SOH` asks the node to
/// store the file that follows, `STX` asks it to send that file.
pub fn opens_transfer(frame: &pb::XModem) -> bool {
    frame.seq == 0 && matches!(control(frame), Control::Soh | Control::Stx)
}

/// The `ToRadio` frame that makes the node abandon its transfer.
pub fn cancel_to_node() -> pb::ToRadio {
    pb::ToRadio {
        payload_variant: Some(to_radio::PayloadVariant::XmodemPacket(pb::XModem {
            control: Control::Can as i32,
            ..Default::default()
        })),
    }
}

/// The `FromRadio` frame that cancels a client's transfer.
pub fn cancel_frame() -> pb::FromRadio {
    pb::FromRadio {
        id: 0,
        payload_variant: Some(from_radio::PayloadVariant::XmodemPacket(pb::XModem {
            control: Control::Can as i32,
            ..Default::default()
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GO: Claim = Claim::Granted {
        cancel_first: false,
    };

    fn frame(control: Control, seq: u32) -> pb::XModem {
        pb::XModem {
            control: control as i32,
            seq,
            ..Default::default()
        }
    }

    fn open_read() -> pb::XModem {
        pb::XModem {
            control: Control::Stx as i32,
            seq: 0,
            buffer: b"/prefs/config.proto".to_vec(),
            ..Default::default()
        }
    }

    fn open_write() -> pb::XModem {
        pb::XModem {
            buffer: b"/static/hello.txt".to_vec(),
            ..frame(Control::Soh, 0)
        }
    }

    #[test]
    fn a_read_belongs_to_one_client_until_the_node_sends_eot() {
        let mut lock = XmodemLock::new();
        let t = Instant::now();
        assert_eq!(lock.claim(1, &open_read(), t), GO);
        assert_eq!(lock.claim(2, &open_read(), t), Claim::Busy { owner: 1 });
        // The node answers with data, then EOT; both go to client 1 only.
        assert_eq!(lock.from_node(&frame(Control::Soh, 1), t), Some(1));
        assert_eq!(lock.claim(1, &frame(Control::Ack, 1), t), GO);
        assert_eq!(lock.claim(2, &open_read(), t), Claim::Busy { owner: 1 });
        assert_eq!(lock.from_node(&frame(Control::Eot, 0), t), Some(1));
        assert_eq!(lock.running(t), None);
        // The owner's last ACK does not take the lock back.
        assert_eq!(lock.claim(1, &frame(Control::Ack, 0), t), GO);
        assert_eq!(lock.claim(2, &open_read(), t), GO);
        assert_eq!(lock.running(t), Some(2));
    }

    #[test]
    fn a_write_ends_with_the_clients_eot_and_the_final_ack_still_arrives() {
        let mut lock = XmodemLock::new();
        let t = Instant::now();
        assert_eq!(lock.claim(1, &open_write(), t), GO);
        assert_eq!(lock.from_node(&frame(Control::Ack, 0), t), Some(1));
        assert_eq!(lock.claim(1, &frame(Control::Soh, 1), t), GO);
        assert_eq!(lock.from_node(&frame(Control::Nak, 1), t), Some(1));
        // A NAK mid-transfer (bad CRC) keeps the transfer running.
        assert_eq!(lock.running(t), Some(1));
        assert_eq!(lock.claim(1, &frame(Control::Eot, 0), t), GO);
        assert_eq!(lock.running(t), None);
        assert_eq!(lock.from_node(&frame(Control::Ack, 0), t), Some(1));
    }

    #[test]
    fn a_refused_open_ends_the_transfer() {
        let mut lock = XmodemLock::new();
        let t = Instant::now();
        lock.claim(1, &open_read(), t);
        assert_eq!(lock.from_node(&frame(Control::Nak, 0), t), Some(1));
        assert_eq!(lock.claim(2, &open_read(), t), GO);
    }

    #[test]
    fn cancel_disconnect_and_silence_free_the_lock() {
        let t = Instant::now();

        let mut lock = XmodemLock::new();
        lock.claim(1, &open_write(), t);
        lock.claim(1, &frame(Control::Can, 0), t);
        assert_eq!(lock.claim(2, &open_write(), t), GO);

        let mut lock = XmodemLock::new();
        lock.claim(1, &open_write(), t);
        assert!(!lock.client_gone(2));
        assert_eq!(lock.running(t), Some(1));
        assert!(
            lock.client_gone(1),
            "a running transfer must be cancelled on the node"
        );
        assert_eq!(lock.from_node(&frame(Control::Ack, 0), t), None);
        assert_eq!(lock.claim(2, &open_write(), t), GO);

        let mut lock = XmodemLock::new();
        lock.claim(1, &open_write(), t);
        let later = t + IDLE;
        let almost = later - Duration::from_millis(1);
        assert_eq!(
            lock.claim(2, &open_write(), almost),
            Claim::Busy { owner: 1 }
        );
        assert_eq!(
            lock.claim(2, &open_write(), later),
            Claim::Granted { cancel_first: true }
        );
        // Node frames after a long silence are not sent to anyone.
        assert_eq!(lock.from_node(&frame(Control::Ack, 0), later + IDLE), None);
    }

    #[test]
    fn a_finished_transfer_needs_no_cancel_when_its_owner_leaves() {
        let mut lock = XmodemLock::new();
        let t = Instant::now();
        lock.claim(1, &open_write(), t);
        lock.claim(1, &frame(Control::Eot, 0), t);
        assert!(!lock.client_gone(1));
    }

    #[test]
    fn with_no_transfer_node_frames_go_nowhere() {
        let mut lock = XmodemLock::new();
        assert_eq!(
            lock.from_node(&frame(Control::Soh, 1), Instant::now()),
            None
        );
    }
}
