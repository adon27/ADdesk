//! How input events travel from viewer to host (phase 1, task 5.4).
//!
//! There are two data channels for input:
//!
//! - **reliable**, ordered: keys, buttons, wheel — nothing may be lost or
//!   reordered, or a key sticks or a click lands twice;
//! - **moves**, unordered with no retransmits: free mouse movement. A lost move
//!   does not matter (the next one replaces it), and a key press must never wait
//!   behind a move that is being retransmitted.
//!
//! Two problems come with splitting them, and this module solves both:
//!
//! 1. A click (reliable) could overtake the move that put the pointer there
//!    (unreliable), and land in the wrong place. So before a button or wheel
//!    event the [`Sequencer`] re-sends the latest position on the *reliable*
//!    channel; ordering there guarantees the click follows it.
//! 2. Unordered moves can arrive late and drag the pointer back. So every event
//!    carries a sequence number from one counter, and the host's [`MoveFilter`]
//!    drops any move on the moves channel older than the newest position it
//!    has applied.
//!
//! The re-sent positions on the reliable channel ("pins") are always applied,
//! even if a newer move overtook them (the user clicked and moved on at once):
//! the click must land where it was made. If a newer position had already been
//! applied, the filter puts the pointer back there right after the click, so a
//! press at A followed by a move to B still ends at B.

use serde::{Deserialize, Serialize};

use crate::InputEvent;

/// One input event and its place in the viewer's sequence. This is what goes
/// over both input channels.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct InputPacket {
    pub seq: u64,
    pub event: InputEvent,
}

/// Which input channel a packet should go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Reliable,
    Moves,
}

/// Viewer side: numbers input events and decides which channel each goes on.
#[derive(Debug, Default)]
pub struct Sequencer {
    next_seq: u64,
    /// The latest pointer position, and whether that exact position has
    /// already gone out on the reliable channel.
    last_move: Option<(f32, f32)>,
    last_move_reliable: bool,
}

impl Sequencer {
    pub fn new() -> Self {
        Self::default()
    }

    fn packet(&mut self, event: InputEvent) -> InputPacket {
        self.next_seq += 1;
        InputPacket {
            seq: self.next_seq,
            event,
        }
    }

    /// Routes one event. Returns the packets to send, in order. Usually one; a
    /// button or wheel event after a fresh move returns the move first.
    pub fn route(&mut self, event: InputEvent) -> Vec<(Lane, InputPacket)> {
        match event {
            InputEvent::MouseMove { x, y } => {
                self.last_move = Some((x, y));
                self.last_move_reliable = false;
                vec![(Lane::Moves, self.packet(event))]
            }
            InputEvent::MouseButton { .. } | InputEvent::MouseWheel { .. } => {
                let mut out = Vec::with_capacity(2);
                // Pin the pointer down on the ordered channel first, so this
                // event cannot overtake the position it belongs to.
                if let (Some((x, y)), false) = (self.last_move, self.last_move_reliable) {
                    out.push((Lane::Reliable, self.packet(InputEvent::MouseMove { x, y })));
                    self.last_move_reliable = true;
                }
                out.push((Lane::Reliable, self.packet(event)));
                out
            }
            InputEvent::Key { .. } => vec![(Lane::Reliable, self.packet(event))],
        }
    }
}

/// Host side: decides which input events to apply, and in what order.
#[derive(Debug, Default)]
pub struct MoveFilter {
    /// The newest position seen: its sequence number and coordinates.
    newest: Option<(u64, f32, f32)>,
    /// True from a pin until its button or wheel event: the pointer is held at
    /// the pin, so the click lands there even if moves arrive in between.
    pinned: bool,
    /// A newer position to move to after that button or wheel event.
    restore: Option<(f32, f32)>,
}

impl MoveFilter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the events to apply for one packet that arrived on `lane`, in
    /// order: none for a stale move, one usually, and for a button or wheel
    /// event after an overtaken pin, the event and then a move back to the
    /// newest position.
    pub fn accept(&mut self, lane: Lane, packet: InputPacket) -> Vec<InputEvent> {
        match (lane, packet.event) {
            (Lane::Moves, InputEvent::MouseMove { x, y }) => {
                if self.newest.is_some_and(|(seq, ..)| packet.seq <= seq) {
                    return Vec::new(); // older than a position already seen
                }
                self.newest = Some((packet.seq, x, y));
                if self.pinned {
                    // Hold the pointer for the coming click; go here after it.
                    self.restore = Some((x, y));
                    return Vec::new();
                }
                vec![packet.event]
            }
            (Lane::Reliable, InputEvent::MouseMove { x, y }) => {
                // A pin: always applied, and held until its click.
                self.pinned = true;
                match self.newest {
                    Some((seq, nx, ny)) if seq > packet.seq => self.restore = Some((nx, ny)),
                    _ => {
                        self.newest = Some((packet.seq, x, y));
                        self.restore = None;
                    }
                }
                vec![packet.event]
            }
            (_, InputEvent::MouseButton { .. } | InputEvent::MouseWheel { .. }) => {
                self.pinned = false;
                let mut out = vec![packet.event];
                if let Some((x, y)) = self.restore.take() {
                    out.push(InputEvent::MouseMove { x, y });
                }
                out
            }
            (_, event) => vec![event],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MouseButton;

    fn mv(x: f32, y: f32) -> InputEvent {
        InputEvent::MouseMove { x, y }
    }
    fn click(pressed: bool) -> InputEvent {
        InputEvent::MouseButton {
            button: MouseButton::Left,
            pressed,
        }
    }

    #[test]
    fn moves_go_unreliable_everything_else_reliable() {
        let mut s = Sequencer::new();
        assert_eq!(s.route(mv(0.1, 0.1))[0].0, Lane::Moves);
        let key = InputEvent::Key {
            hid_usage: 4,
            pressed: true,
        };
        assert_eq!(s.route(key), vec![(Lane::Reliable, InputPacket { seq: 2, event: key })]);
    }

    #[test]
    fn a_click_pins_the_latest_position_on_the_reliable_channel_first() {
        let mut s = Sequencer::new();
        s.route(mv(0.1, 0.1));
        s.route(mv(0.5, 0.6));
        let out = s.route(click(true));
        assert_eq!(
            out,
            vec![
                (Lane::Reliable, InputPacket { seq: 3, event: mv(0.5, 0.6) }),
                (Lane::Reliable, InputPacket { seq: 4, event: click(true) }),
            ]
        );
        // Releasing without moving: no need to resend the position.
        assert_eq!(
            s.route(click(false)),
            vec![(Lane::Reliable, InputPacket { seq: 5, event: click(false) })]
        );
    }

    #[test]
    fn a_click_before_any_move_is_sent_alone() {
        let mut s = Sequencer::new();
        assert_eq!(s.route(click(true)).len(), 1);
    }

    fn p(seq: u64, event: InputEvent) -> InputPacket {
        InputPacket { seq, event }
    }

    #[test]
    fn the_filter_drops_moves_older_than_one_applied() {
        let mut f = MoveFilter::new();
        assert_eq!(f.accept(Lane::Moves, p(1, mv(0.1, 0.1))).len(), 1);
        assert_eq!(f.accept(Lane::Moves, p(3, mv(0.3, 0.3))).len(), 1);
        assert!(f.accept(Lane::Moves, p(2, mv(0.2, 0.2))).is_empty(), "late move must be dropped");
        // Buttons and keys always pass, whatever their number.
        assert_eq!(f.accept(Lane::Reliable, p(2, click(true))), vec![click(true)]);
    }

    #[test]
    fn an_overtaken_click_still_lands_where_it_was_made() {
        // Viewer: move A (1), pin A (2), press (3), move B (4). B overtakes.
        let mut f = MoveFilter::new();
        f.accept(Lane::Moves, p(1, mv(0.1, 0.1)));
        f.accept(Lane::Moves, p(4, mv(0.9, 0.9))); // arrived early
        assert_eq!(f.accept(Lane::Reliable, p(2, mv(0.1, 0.1))), vec![mv(0.1, 0.1)]); // back to A
        // The press happens at A, then the pointer returns to B.
        assert_eq!(f.accept(Lane::Reliable, p(3, click(true))), vec![click(true), mv(0.9, 0.9)]);
    }

    #[test]
    fn a_move_between_a_pin_and_its_click_waits_until_after_the_click() {
        // Viewer: pin A (2), press (3), move B (4). B arrives between pin and press.
        let mut f = MoveFilter::new();
        assert_eq!(f.accept(Lane::Reliable, p(2, mv(0.1, 0.1))), vec![mv(0.1, 0.1)]);
        assert!(f.accept(Lane::Moves, p(4, mv(0.9, 0.9))).is_empty(), "pointer must stay at A");
        assert_eq!(f.accept(Lane::Reliable, p(3, click(true))), vec![click(true), mv(0.9, 0.9)]);
        // Afterwards moves flow normally again.
        assert_eq!(f.accept(Lane::Moves, p(5, mv(0.5, 0.5))), vec![mv(0.5, 0.5)]);
    }

    /// End to end over a simulated bad link: moves are dropped and reordered,
    /// the reliable channel keeps order but may be slower. Every click must
    /// land exactly where the pointer was, and every button event must arrive.
    #[test]
    fn clicks_land_where_the_pointer_was_over_a_lossy_reordering_link() {
        // 200 different random links; across them, moves must overtake clicks
        // many times (otherwise the test proves nothing).
        let overtaken: usize = (1..=200u32).map(simulate_link).sum();
        assert!(overtaken > 100, "moves overtook clicks only {overtaken} times");
    }

    /// One simulated session over a bad link (seeded). Panics if a click lands
    /// away from its position, a button event is lost or reordered, or the
    /// pointer does not end at the last position. Returns how many clicks were
    /// overtaken by a later move.
    fn simulate_link(seed: u32) -> usize {
        let mut seed = seed.wrapping_mul(2_654_435_761) ^ 0xC0FFEE;
        let mut rnd = move || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            seed >> 8
        };

        let mut s = Sequencer::new();
        let mut expected_clicks = Vec::new();
        let (mut moves_lane, mut reliable_lane) = (Vec::new(), Vec::new());
        for i in 0..400u32 {
            let (x, y) = ((i % 97) as f32 / 97.0, (i % 53) as f32 / 53.0);
            let mut send = |out: Vec<(Lane, InputPacket)>| {
                for (lane, p) in out {
                    match lane {
                        Lane::Moves => moves_lane.push(p),
                        Lane::Reliable => reliable_lane.push(p),
                    }
                }
            };
            send(s.route(mv(x, y)));
            if i % 25 == 0 {
                expected_clicks.push((x, y));
                send(s.route(click(true)));
                send(s.route(click(false)));
            }
        }

        // The moves channel loses 30% and shuffles within small windows.
        let mut moves: Vec<InputPacket> = moves_lane.into_iter().filter(|_| rnd() % 10 >= 3).collect();
        for i in 0..moves.len() {
            let j = (i + (rnd() as usize % 4)).min(moves.len() - 1);
            moves.swap(i, j);
        }
        // The last move is the one that must stick at the end: keep it, last.
        let final_move = mv((399 % 97) as f32 / 97.0, (399 % 53) as f32 / 53.0);
        // Interleave the two channels at random; each keeps its own order. The
        // reliable one is slower (a 1-in-3 chance per step), so moves often
        // overtake clicks.
        let (mut mi, mut ri) = (0, 0);
        let mut arrivals = Vec::new();
        while mi < moves.len() || ri < reliable_lane.len() {
            let take_reliable = ri < reliable_lane.len() && (mi >= moves.len() || rnd() % 3 == 0);
            if take_reliable {
                arrivals.push((Lane::Reliable, reliable_lane[ri]));
                ri += 1;
            } else {
                arrivals.push((Lane::Moves, moves[mi]));
                mi += 1;
            }
        }
        arrivals.push((Lane::Moves, InputPacket { seq: u64::MAX, event: final_move }));

        // The host applies what the filter lets through.
        let mut f = MoveFilter::new();
        let mut pointer = (f32::NAN, f32::NAN);
        let mut clicks_at = Vec::new();
        let mut buttons = Vec::new();
        let mut overtaken = 0;
        for (lane, packet) in arrivals {
            let events = f.accept(lane, packet);
            if events.len() == 2 {
                overtaken += 1;
            }
            for e in events {
                match e {
                    InputEvent::MouseMove { x, y } => pointer = (x, y),
                    InputEvent::MouseButton { pressed, .. } => {
                        buttons.push(pressed);
                        if pressed {
                            clicks_at.push(pointer);
                        }
                    }
                    _ => {}
                }
            }
        }

        assert_eq!(clicks_at, expected_clicks, "seed {seed}: a click landed away from its pointer position");
        assert_eq!(buttons.len(), expected_clicks.len() * 2, "seed {seed}: a button event was lost");
        assert!(buttons.chunks(2).all(|c| c == [true, false]), "seed {seed}: button events out of order");
        let (fx, fy) = match final_move {
            InputEvent::MouseMove { x, y } => (x, y),
            _ => unreachable!(),
        };
        assert_eq!(pointer, (fx, fy), "seed {seed}: the pointer did not end at the last position");
        overtaken
    }
}
