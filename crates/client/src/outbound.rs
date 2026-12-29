//! What a hub's one connection sends next: three lanes over a queue per
//! stream, so a stream's bulk data never holds up another stream's small
//! frames or the connection's flow control.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use pill_link_protocol::Frame;
use pill_link_protocol::close::MAX_REASON;
use pill_link_protocol::frame::HEADER_LEN;
use tokio::sync::{OwnedSemaphorePermit, mpsc};

use crate::hub::Grant;

/// The largest `Data` payload sent ahead of bulk data.
pub(crate) const INTERACTIVE_MAX: usize = 16 * 1024;
/// Interactive frames sent in a row while bulk data waits; then one bulk
/// frame goes, so bulk streams never starve.
pub(crate) const INTERACTIVE_RUN: usize = 8;
/// The bytes a bulk stream may send each time its turn comes round (deficit
/// round-robin: what a turn leaves unused is kept, so a larger frame goes
/// after a few turns). Streams share the link by bytes, not by frames.
const BULK_QUANTUM: usize = 64 * 1024;

/// What the writer sends the relay.
pub(crate) enum Out {
    /// A control frame (a stream's close).
    Frame(Frame),
    /// A data frame (or a card's head), holding one of the data slots until
    /// the writer takes it to send.
    Data { frame: Frame, _slot: OwnedSemaphorePermit },
    /// Whatever credit the stream owes by the time it is written.
    Window(u32, Arc<Grant>),
    /// The answer to the latest ping.
    Pong,
}

/// Whether a frame is bulk data: `Data` over [`INTERACTIVE_MAX`].
pub(crate) fn is_bulk(frame: &Frame) -> bool {
    matches!(frame, Frame::Data { payload, .. } if payload.len() > INTERACTIVE_MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane {
    /// Everything but `Data`: always first.
    Control,
    /// `Data` of at most [`INTERACTIVE_MAX`] bytes.
    Interactive,
    /// Larger `Data`.
    Bulk,
}

impl Out {
    /// The stream whose order the item keeps. 0, which no stream has, for a
    /// pong and for credit: credit is for what the relay sends, so it says
    /// nothing about the stream's own data and need not wait behind it.
    fn stream(&self) -> u32 {
        match self {
            Out::Frame(frame) | Out::Data { frame, .. } => frame.stream(),
            Out::Window(..) | Out::Pong => 0,
        }
    }

    fn lane(&self) -> Lane {
        match self {
            Out::Frame(frame) | Out::Data { frame, .. } if is_bulk(frame) => Lane::Bulk,
            Out::Frame(Frame::Data { .. })
            | Out::Data {
                frame: Frame::Data { .. },
                ..
            } => Lane::Interactive,
            _ => Lane::Control,
        }
    }

    /// The bytes it takes on the wire: exact for data and a card's head, at
    /// most this for the rest.
    fn size(&self) -> usize {
        match self {
            Out::Frame(frame) | Out::Data { frame, .. } => match frame {
                Frame::Data { payload, .. } => HEADER_LEN + payload.len(),
                Frame::CardHead { head, .. } => HEADER_LEN + 2 + head.len(),
                _ => HEADER_LEN + 2 + MAX_REASON,
            },
            Out::Window(..) => HEADER_LEN + 4,
            Out::Pong => HEADER_LEN + 8,
        }
    }
}

/// One stream's items, in the order they were queued.
#[derive(Default)]
struct StreamQueue {
    items: VecDeque<Out>,
    /// Bulk bytes the stream may still send this turn.
    deficit: usize,
}

/// Items waiting to be written. A stream's card head, data and close always
/// leave in the order they came in: the lane is that of a stream's **first**
/// item, so only other streams' items, credit and pongs ever overtake it.
#[derive(Default)]
pub(crate) struct Scheduler {
    streams: HashMap<u32, StreamQueue>,
    /// The streams with something queued, each in the one lane its first
    /// item belongs to, in turn.
    control: VecDeque<u32>,
    interactive: VecDeque<u32>,
    bulk: VecDeque<u32>,
    /// Interactive frames sent in a row while bulk data waited.
    run: usize,
    len: usize,
}

impl Scheduler {
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn push(&mut self, item: Out) {
        let (stream, lane) = (item.stream(), item.lane());
        let queue = self.streams.entry(stream).or_default();
        queue.items.push_back(item);
        self.len += 1;
        if queue.items.len() == 1 {
            self.turns(lane).push_back(stream);
        }
    }

    /// Takes everything `out` holds, up to as many items as `out` itself has
    /// room for. The queue as a whole stays bounded: a relay that does not
    /// read still fills `out`, which ends the connection.
    pub(crate) fn fill(&mut self, out: &mut mpsc::Receiver<Out>) {
        while self.len < out.max_capacity() {
            let Ok(item) = out.try_recv() else { break };
            self.push(item);
        }
    }

    /// The next item to send, or `None` when nothing waits or the next one
    /// takes more than `room` bytes (it stays first in its stream).
    pub(crate) fn pop(&mut self, room: usize) -> Option<Out> {
        let lane = if !self.control.is_empty() {
            Lane::Control
        } else if !self.interactive.is_empty() && (self.bulk.is_empty() || self.run < INTERACTIVE_RUN) {
            Lane::Interactive
        } else {
            Lane::Bulk
        };
        if lane == Lane::Bulk {
            self.turn_to_bulk();
        }
        let stream = *self.turns(lane).front()?;
        let queue = self.streams.get_mut(&stream).expect("a stream in a lane has items");
        let size = queue.items.front().expect("a stream in a lane has items").size();
        if size > room {
            return None;
        }
        let item = queue.items.pop_front().expect("checked above");
        if lane == Lane::Bulk {
            queue.deficit -= size;
        }
        // Where the stream waits next: its turn goes on only for bulk data it
        // still has bytes for.
        let next = queue.items.front().map(|item| {
            let goes_on = lane == Lane::Bulk && item.lane() == Lane::Bulk && queue.deficit >= item.size();
            (item.lane(), goes_on)
        });
        self.len -= 1;
        self.turns(lane).pop_front();
        match next {
            None => {
                self.streams.remove(&stream);
            }
            Some((lane, true)) => self.turns(lane).push_front(stream),
            Some((lane, false)) => self.turns(lane).push_back(stream),
        }
        match lane {
            Lane::Control => {}
            Lane::Interactive if self.bulk.is_empty() => self.run = 0,
            Lane::Interactive => self.run += 1,
            Lane::Bulk => self.run = 0,
        }
        Some(item)
    }

    /// Gives bulk streams their turns until the first one may send its frame.
    fn turn_to_bulk(&mut self) {
        while let Some(stream) = self.bulk.front() {
            let queue = self.streams.get_mut(stream).expect("a stream in a lane has items");
            let size = queue.items.front().expect("a stream in a lane has items").size();
            if queue.deficit >= size {
                break;
            }
            queue.deficit += BULK_QUANTUM;
            if queue.deficit >= size {
                break;
            }
            self.bulk.rotate_left(1);
        }
    }

    fn turns(&mut self, lane: Lane) -> &mut VecDeque<u32> {
        match lane {
            Lane::Control => &mut self.control,
            Lane::Interactive => &mut self.interactive,
            Lane::Bulk => &mut self.bulk,
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use tokio::sync::Semaphore;

    use super::*;

    const BULK: usize = 512 * 1024;

    /// A data frame whose first bytes number it.
    fn data(stream: u32, seq: u32, len: usize) -> Out {
        let mut payload = vec![0u8; len];
        payload[..4].copy_from_slice(&seq.to_be_bytes());
        let slot = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        Out::Data {
            frame: Frame::Data {
                stream,
                payload: Bytes::from(payload),
            },
            _slot: slot,
        }
    }

    fn close(stream: u32) -> Out {
        Out::Frame(Frame::Close {
            stream,
            code: 1000,
            reason: String::new(),
        })
    }

    fn head(stream: u32) -> Out {
        let slot = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        Out::Data {
            frame: Frame::CardHead {
                stream,
                status: 200,
                head: Bytes::from(vec![b' '; 20 * 1024]),
            },
            _slot: slot,
        }
    }

    /// What an item is, for comparing: `d<stream>.<seq>`, `c<stream>`, …
    fn name(item: &Out) -> String {
        match item {
            Out::Frame(Frame::Data { stream, payload })
            | Out::Data {
                frame: Frame::Data { stream, payload },
                ..
            } => format!("d{stream}.{}", u32::from_be_bytes(payload[..4].try_into().unwrap())),
            Out::Frame(Frame::Close { stream, .. }) => format!("c{stream}"),
            Out::Frame(frame) | Out::Data { frame, .. } => format!("h{}", frame.stream()),
            Out::Window(stream, _) => format!("w{stream}"),
            Out::Pong => "pong".into(),
        }
    }

    fn drain(scheduler: &mut Scheduler) -> Vec<String> {
        std::iter::from_fn(|| scheduler.pop(usize::MAX))
            .map(|item| name(&item))
            .collect()
    }

    fn scheduler(items: impl IntoIterator<Item = Out>) -> Scheduler {
        let mut scheduler = Scheduler::default();
        for item in items {
            scheduler.push(item);
        }
        scheduler
    }

    #[test]
    fn control_then_small_frames_pass_another_streams_bulk() {
        let mut waiting = scheduler([
            data(1, 0, BULK),
            data(1, 1, BULK),
            data(2, 0, 200),
            Out::Window(3, Arc::new(Grant::default())),
            Out::Pong,
            close(4),
            head(5),
        ]);
        assert_eq!(drain(&mut waiting), ["w3", "c4", "h5", "pong", "d2.0", "d1.0", "d1.1"]);
        assert!(waiting.is_empty());
        assert!(
            waiting.streams.is_empty(),
            "nothing is kept for a stream with nothing queued"
        );
    }

    #[test]
    fn the_interactive_lane_ends_at_16_kib() {
        let mut waiting = scheduler([data(1, 0, INTERACTIVE_MAX + 1), data(2, 0, INTERACTIVE_MAX)]);
        assert_eq!(drain(&mut waiting), ["d2.0", "d1.0"]);
    }

    #[test]
    fn a_streams_own_frames_never_reorder() {
        // Its small frames and close wait behind its own bulk data.
        let mut waiting = scheduler([
            head(1),
            data(1, 0, BULK),
            data(1, 1, 10),
            data(1, 2, BULK),
            data(1, 3, 10),
            close(1),
            data(2, 0, 10),
        ]);
        assert_eq!(
            drain(&mut waiting),
            ["h1", "d2.0", "d1.0", "d1.1", "d1.2", "d1.3", "c1"]
        );
    }

    #[test]
    fn a_streams_credit_passes_its_own_bulk() {
        let mut waiting = scheduler([data(1, 0, BULK), data(1, 1, BULK)]);
        assert_eq!(name(&waiting.pop(usize::MAX).unwrap()), "d1.0");
        waiting.push(Out::Window(1, Arc::default()));
        waiting.push(close(1));
        assert_eq!(drain(&mut waiting), ["w1", "d1.1", "c1"]);
    }

    #[test]
    fn small_frames_leave_bulk_one_frame_in_nine() {
        let mut waiting = scheduler([data(1, 0, BULK), data(1, 1, BULK)]);
        let mut sent = Vec::new();
        for seq in 0..40 {
            // There is always another small frame waiting.
            waiting.push(data(2, seq, 100));
            waiting.push(data(3, seq, 100));
            sent.push(name(&waiting.pop(usize::MAX).unwrap()));
        }
        let bulk: Vec<usize> = (0..sent.len()).filter(|&i| sent[i].starts_with("d1.")).collect();
        assert_eq!(bulk, [INTERACTIVE_RUN, 2 * INTERACTIVE_RUN + 1]);
        assert_eq!((sent[8].as_str(), sent[17].as_str()), ("d1.0", "d1.1"));
    }

    #[test]
    fn small_frames_sent_while_no_bulk_waited_do_not_count() {
        let mut waiting = scheduler((0..20).map(|seq| data(2, seq, 100)));
        for _ in 0..12 {
            waiting.pop(usize::MAX).unwrap();
        }
        waiting.push(data(1, 0, BULK));
        let sent = drain(&mut waiting);
        assert_eq!(sent.iter().position(|name| name == "d1.0"), Some(INTERACTIVE_RUN));
    }

    #[test]
    fn interactive_streams_take_turns() {
        let mut waiting = scheduler([data(1, 0, 10), data(1, 1, 10), data(1, 2, 10), data(2, 0, 10)]);
        assert_eq!(drain(&mut waiting), ["d1.0", "d2.0", "d1.1", "d1.2"]);
    }

    #[test]
    fn bulk_streams_share_by_bytes_whatever_their_frame_size() {
        // One sends 512 KiB frames, the other 32 KiB ones, 8 MiB each.
        let mut waiting = Scheduler::default();
        for seq in 0..16 {
            waiting.push(data(1, seq, BULK));
        }
        for seq in 0..256 {
            waiting.push(data(2, seq, 32 * 1024));
        }
        let (mut one, mut two) = (0usize, 0usize);
        while one + two < 8 * 1024 * 1024 {
            let item = waiting.pop(usize::MAX).unwrap();
            match item.stream() {
                1 => one += item.size(),
                _ => two += item.size(),
            }
            assert!(one.abs_diff(two) <= BULK + 2 * BULK_QUANTUM, "{one} and {two}");
        }
    }

    #[test]
    fn a_bulk_stream_sends_its_whole_turn_then_waits() {
        // Two 30 KiB frames to a 64 KiB turn.
        let mut waiting = Scheduler::default();
        for stream in [1, 2] {
            for seq in 0..4 {
                waiting.push(data(stream, seq, 30 * 1024));
            }
        }
        assert_eq!(
            drain(&mut waiting),
            ["d1.0", "d1.1", "d2.0", "d2.1", "d1.2", "d1.3", "d2.2", "d2.3"]
        );
    }

    #[test]
    fn an_items_size_is_what_it_takes_on_the_wire() {
        for item in [data(1, 0, 4), data(1, 0, BULK), head(1)] {
            let (size, Out::Frame(frame) | Out::Data { frame, .. }) = (item.size(), item) else {
                unreachable!("all are frames");
            };
            assert_eq!(size, frame.encode().len());
        }
        let longest = Frame::Close {
            stream: 1,
            code: 1000,
            reason: "x".repeat(MAX_REASON),
        };
        assert_eq!(Out::Frame(longest.clone()).size(), longest.encode().len());
        let window = Frame::Window { stream: 1, credit: 1 };
        assert_eq!(Out::Window(1, Arc::default()).size(), window.encode().len());
        assert_eq!(Out::Pong.size(), Frame::Pong { nonce: 1 }.encode().len());
    }

    #[test]
    fn an_item_that_does_not_fit_stays_first() {
        let mut waiting = scheduler([data(1, 0, BULK), data(1, 1, 10)]);
        assert!(waiting.pop(BULK).is_none(), "its header does not fit");
        assert!(waiting.pop(0).is_none());
        // Something more urgent still goes first, and then it goes.
        waiting.push(Out::Pong);
        assert_eq!(name(&waiting.pop(1024).unwrap()), "pong");
        assert_eq!(name(&waiting.pop(BULK + HEADER_LEN).unwrap()), "d1.0");
        assert_eq!(name(&waiting.pop(1024).unwrap()), "d1.1");
        assert!(waiting.pop(usize::MAX).is_none());
    }

    #[test]
    fn filling_stops_at_the_channels_own_bound() {
        let (tx, mut rx) = mpsc::channel(4);
        let mut waiting = Scheduler::default();
        for stream in 1..=4 {
            assert!(tx.try_send(close(stream)).is_ok());
        }
        waiting.fill(&mut rx);
        assert_eq!(waiting.len, 4);
        for stream in 5..=8 {
            assert!(tx.try_send(close(stream)).is_ok());
        }
        waiting.fill(&mut rx);
        assert_eq!(waiting.len, 4, "already as many as the channel holds");
        assert!(
            tx.try_send(close(9)).is_err(),
            "so a relay that does not read is noticed"
        );
        waiting.pop(usize::MAX).unwrap();
        waiting.fill(&mut rx);
        assert_eq!(waiting.len, 4);
    }

    #[test]
    fn every_mix_keeps_each_streams_order_and_loses_nothing() {
        // A small deterministic generator (xorshift): the same mixes each run.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        for _ in 0..200 {
            let mut waiting = Scheduler::default();
            let mut queued = [0u32; 6];
            let mut sent = [0u32; 6];
            let mut check = |item: Out| {
                let stream = item.stream() as usize;
                assert_eq!(name(&item), format!("d{stream}.{}", sent[stream]));
                sent[stream] += 1;
            };
            for _ in 0..300 {
                if next(5) < 3 {
                    let stream = 1 + next(5) as usize;
                    let len = [4, 900, INTERACTIVE_MAX, INTERACTIVE_MAX + 1, 70_000, 200_000][next(6) as usize];
                    waiting.push(data(stream as u32, queued[stream], len));
                    queued[stream] += 1;
                } else if let Some(item) = waiting.pop([1000, 100_000, usize::MAX][next(3) as usize]) {
                    check(item);
                }
            }
            while let Some(item) = waiting.pop(usize::MAX) {
                check(item);
            }
            assert_eq!(sent, queued);
            assert!(waiting.is_empty() && waiting.streams.is_empty());
        }
    }
}
