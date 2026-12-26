//! The queue between the code that sees an event and the code that writes
//! or forwards it. A session never waits for a disk: [`Pipeline::submit`]
//! only puts the record into a bounded queue, and a thread of its own
//! hands the records to a [`Deliver`]. What doesn't fit, or fails to
//! deliver, is counted; the first delivery that works afterwards carries a
//! [`DeviceEvent::Dropped`] with the count, at the place of the gap.

use super::event::{DeviceEvent, Record};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError},
    Arc,
};
use std::time::{Duration, Instant};

/// Records waiting at most. A session writes a handful; a transfer of many
/// small jobs some more.
pub const DEFAULT_CAPACITY: usize = 1000;

/// What a delivery came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Delivered {
    /// Records handled, in order from the first; those after them count as
    /// lost.
    pub handled: usize,
    /// Of the handled ones, how many couldn't be written (a line refused,
    /// for example).
    pub lost: u64,
}

impl Delivered {
    pub fn all(n: usize) -> Self {
        Self { handled: n, lost: 0 }
    }
}

/// Where the records go: the file (privileged process) or the privileged
/// process over IPC.
pub trait Deliver: Send + 'static {
    /// Delivers records in their order, after a kept count that is still to
    /// be reported. An error loses all.
    fn deliver(&mut self, records: &[Record]) -> std::io::Result<Delivered>;

    /// Keeps the count of lost records not yet reported, so a restart
    /// doesn't lose it. Called when it changes, and again while it answers
    /// false: not kept.
    fn save_lost(&mut self, _pending: u64) -> bool {
        true
    }

    /// Reports the count a previous process kept, which stays kept until
    /// its line is written. Called at the start, and again while it answers
    /// false: still to be reported.
    fn report_kept(&mut self) -> bool {
        true
    }
}

/// The sending side. Cheap to clone; the thread ends when every clone is
/// gone and the queue is empty.
#[derive(Clone)]
pub struct Pipeline {
    tx: SyncSender<Message>,
    counts: Arc<Counts>,
}

/// Records lost since the start (never goes down) and how many of them a
/// delivered [`DeviceEvent::Dropped`] has reported.
#[derive(Default)]
struct Counts {
    lost: AtomicU64,
    reported: AtomicU64,
}

enum Message {
    /// A record and the number of records lost before it was queued.
    Record(Record, u64),
    /// Answered once everything before it was handed to the Deliver.
    Flush(SyncSender<()>),
}

/// How long the thread waits for more records before it tries to deliver
/// a pending count of lost records on its own.
const RETRY_EVERY: Duration = Duration::from_secs(30);

/// Records handed to the Deliver at most at once.
const BATCH: usize = 100;

impl Pipeline {
    /// Starts the thread that hands records to `deliver`.
    pub fn start<D: Deliver>(deliver: D, capacity: usize) -> Self {
        Self::start_with(deliver, capacity, RETRY_EVERY)
    }

    fn start_with<D: Deliver>(deliver: D, capacity: usize, retry_every: Duration) -> Self {
        let (tx, rx) = sync_channel(capacity.max(1));
        let counts = Arc::new(Counts::default());
        let shared = counts.clone();
        if let Err(err) = std::thread::Builder::new()
            .name("device-audit".to_owned())
            .spawn(move || run(rx, deliver, shared, retry_every))
        {
            log::error!("device audit: no writer thread, nothing is written: {}", err);
        }
        Self { tx, counts }
    }

    /// Queues `record` without waiting. False when it was dropped: the
    /// queue is full or the thread is gone.
    pub fn submit(&self, record: Record) -> bool {
        let lost = self.counts.lost.load(Ordering::SeqCst);
        match self.tx.try_send(Message::Record(record, lost)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.counts.lost.fetch_add(1, Ordering::SeqCst);
                false
            }
        }
    }

    /// Waits up to `timeout` for everything queued so far to be handed to
    /// the Deliver, for a process that is about to stop. True when it was.
    pub fn flush(&self, timeout: Duration) -> bool {
        let (tx, rx) = sync_channel(1);
        let deadline = Instant::now() + timeout;
        let mut message = Message::Flush(tx);
        loop {
            match self.tx.try_send(message) {
                Ok(()) => break,
                Err(TrySendError::Full(m)) if Instant::now() < deadline => {
                    message = m;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return false,
            }
        }
        rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_ok()
    }
}

/// A record of a batch, or the count of lost records that goes before the
/// next one (`upto`: the lost count it reports up to).
enum Item {
    Record(Record),
    Gap(Record, u64),
}

/// Puts a count of lost records where the gap is: before the first record
/// queued after the loss (each record carries the lost count at the time
/// it was queued), and one for what was lost after the last record at the
/// end. `reported` is what earlier counts reported, `lost_now` the lost
/// count now.
fn arrange(
    queued: impl Iterator<Item = (Record, u64)>,
    reported: u64,
    lost_now: u64,
) -> Vec<Item> {
    let mut upto = reported;
    let mut items = Vec::new();
    let gap = |from: u64, to: u64| Item::Gap(Record::now(DeviceEvent::Dropped { count: to - from }), to);
    for (r, lost) in queued {
        if lost > upto {
            items.push(gap(upto, lost));
            upto = lost;
        }
        items.push(Item::Record(r));
    }
    if lost_now > upto {
        items.push(gap(upto, lost_now));
    }
    items
}

fn run<D: Deliver>(rx: Receiver<Message>, mut deliver: D, counts: Arc<Counts>, retry_every: Duration) {
    let mut queued: Vec<(Record, u64)> = Vec::with_capacity(BATCH);
    // Lost before this process started: reported before anything of this
    // process, where the gap is
    let mut kept_reported = deliver.report_kept();
    let mut saved = 0;
    loop {
        let first = match rx.recv_timeout(retry_every) {
            Ok(m) => Some(m),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let mut flushes = Vec::new();
        let mut take = |m: Message, queued: &mut Vec<(Record, u64)>| match m {
            Message::Record(r, lost) => queued.push((r, lost)),
            Message::Flush(done) => flushes.push(done),
        };
        if let Some(m) = first {
            take(m, &mut queued);
        }
        while queued.len() < BATCH {
            match rx.try_recv() {
                Ok(m) => take(m, &mut queued),
                Err(_) => break,
            }
        }
        let items = arrange(
            queued.drain(..),
            counts.reported.load(Ordering::SeqCst),
            counts.lost.load(Ordering::SeqCst),
        );
        if !items.is_empty() {
            let records: Vec<Record> = items
                .iter()
                .map(|i| match i {
                    Item::Record(r) | Item::Gap(r, _) => r.clone(),
                })
                .collect();
            let outcome = deliver.deliver(&records).unwrap_or_default();
            let delivered = outcome.handled.min(records.len());
            if outcome.lost > 0 {
                counts.lost.fetch_add(outcome.lost, Ordering::SeqCst);
            }
            for (n, item) in items.iter().enumerate() {
                match item {
                    Item::Gap(_, upto) if n < delivered => counts.reported.store(*upto, Ordering::SeqCst),
                    // An undelivered count stays to be reported; it isn't
                    // a lost record of its own
                    Item::Gap(..) => {}
                    Item::Record(_) if n < delivered => {}
                    Item::Record(_) => {
                        counts.lost.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        } else if !kept_reported {
            kept_reported = deliver.report_kept();
        }
        let pending = counts.lost.load(Ordering::SeqCst) - counts.reported.load(Ordering::SeqCst);
        if pending != saved && deliver.save_lost(pending) {
            saved = pending;
        }
        for done in flushes {
            let _ = done.try_send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A Deliver the test steers: it records what it got, fails while
    /// `failing` is set and waits while `gate` is held.
    #[derive(Clone, Default)]
    struct Probe {
        got: Arc<Mutex<Vec<Record>>>,
        failing: Arc<std::sync::atomic::AtomicBool>,
        gate: Arc<Mutex<()>>,
        kept: Arc<Mutex<u64>>,
        refusing_to_keep: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Deliver for Probe {
        fn deliver(&mut self, records: &[Record]) -> std::io::Result<Delivered> {
            let _wait = self.gate.lock().unwrap();
            if self.failing.load(Ordering::SeqCst) {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "disk full"));
            }
            self.got.lock().unwrap().extend_from_slice(records);
            Ok(Delivered::all(records.len()))
        }

        fn save_lost(&mut self, pending: u64) -> bool {
            if self.refusing_to_keep.load(Ordering::SeqCst) {
                return false;
            }
            *self.kept.lock().unwrap() = pending;
            true
        }

        fn report_kept(&mut self) -> bool {
            let count = *self.kept.lock().unwrap();
            if count > 0 {
                if self.deliver(&[Record::now(DeviceEvent::Dropped { count })]).is_err() {
                    return false;
                }
                *self.kept.lock().unwrap() = 0;
            }
            true
        }
    }

    fn rec(n: i64) -> Record {
        Record {
            time_ms: n,
            event: DeviceEvent::ServiceStarted,
            forwarded: false,
        }
    }

    /// Records lost and not yet reported in a delivered line.
    fn dropped(p: &Pipeline) -> u64 {
        p.counts.lost.load(Ordering::SeqCst) - p.counts.reported.load(Ordering::SeqCst)
    }

    #[test]
    fn the_lost_count_outlives_the_process() {
        let probe = Probe::default();
        probe.failing.store(true, Ordering::SeqCst);
        let p = Pipeline::start_with(probe.clone(), 10, Duration::from_millis(50));
        for n in 1..=3 {
            assert!(p.submit(rec(n)));
        }
        assert!(p.flush(Duration::from_secs(5)));
        assert_eq!(*probe.kept.lock().unwrap(), 3, "kept for the next process");
        drop(p);
        // The next process starts with the kept count and reports it
        probe.failing.store(false, Ordering::SeqCst);
        let next = Pipeline::start_with(probe.clone(), 10, Duration::from_millis(50));
        assert!(next.submit(rec(9)));
        assert!(next.flush(Duration::from_secs(5)));
        let got = probe.got.lock().unwrap().clone();
        assert_eq!(got[0].event, DeviceEvent::Dropped { count: 3 });
        assert_eq!(*probe.kept.lock().unwrap(), 0);
    }

    #[test]
    fn a_count_that_couldnt_be_kept_is_kept_later() {
        let probe = Probe::default();
        probe.failing.store(true, Ordering::SeqCst);
        probe.refusing_to_keep.store(true, Ordering::SeqCst);
        let p = Pipeline::start_with(probe.clone(), 10, Duration::from_secs(60));
        assert!(p.submit(rec(1)));
        assert!(p.flush(Duration::from_secs(5)));
        assert_eq!(*probe.kept.lock().unwrap(), 0);
        // The same count, no further loss
        probe.refusing_to_keep.store(false, Ordering::SeqCst);
        assert!(p.flush(Duration::from_secs(5)));
        assert_eq!(dropped(&p), 1);
        assert_eq!(*probe.kept.lock().unwrap(), 1);
    }

    #[test]
    fn a_full_queue_drops_and_never_blocks_then_reports_the_count_at_the_gap() {
        let probe = Probe::default();
        let gate = probe.gate.lock().unwrap();
        let p = Pipeline::start_with(probe.clone(), 3, Duration::from_millis(50));
        // The thread takes the first record and waits at the gate with it;
        // three more fill the queue; everything after that is dropped at
        // once, without waiting.
        assert!(p.submit(rec(1)));
        std::thread::sleep(Duration::from_millis(100));
        let (tx, rx) = std::sync::mpsc::channel();
        let sender = p.clone();
        std::thread::spawn(move || {
            let accepted = (2..=20).filter(|n| sender.submit(rec(*n))).count();
            let _ = tx.send(accepted);
        });
        let accepted = rx
            .recv_timeout(Duration::from_millis(500))
            .expect("submit must not wait for the Deliver");
        assert_eq!(accepted, 3, "the queue holds three");
        assert_eq!(dropped(&p), 16);
        drop(gate);
        assert!(p.flush(Duration::from_secs(5)));
        assert!(p.submit(rec(21)));
        assert!(p.flush(Duration::from_secs(5)));
        let got = probe.got.lock().unwrap().clone();
        let times: Vec<i64> = got.iter().map(|r| r.time_ms).collect();
        assert_eq!(&times[..4], &[1, 2, 3, 4]);
        // The count comes after the records queued before the loss and
        // before the one that came after it
        assert_eq!(got[4].event, DeviceEvent::Dropped { count: 16 });
        assert_eq!(got[5].time_ms, 21);
        assert_eq!(got.len(), 6);
        assert_eq!(dropped(&p), 0);
    }

    #[test]
    fn the_count_goes_where_the_gap_is() {
        // r2 and r3 were queued before anything was lost, r4 and r5 after
        // six losses, and three more were lost after r5
        let queued = vec![(rec(2), 0), (rec(3), 0), (rec(4), 6), (rec(5), 6)];
        let shape: Vec<String> = arrange(queued.into_iter(), 0, 9)
            .iter()
            .map(|i| match i {
                Item::Record(r) => format!("r{}", r.time_ms),
                Item::Gap(r, upto) => match r.event {
                    DeviceEvent::Dropped { count } => format!("lost {} upto {}", count, upto),
                    _ => unreachable!(),
                },
            })
            .collect();
        assert_eq!(shape, ["r2", "r3", "lost 6 upto 6", "r4", "r5", "lost 3 upto 9"]);
        // What an earlier count reported isn't reported again
        assert_eq!(arrange(vec![(rec(1), 6)].into_iter(), 6, 6).len(), 1);
    }

    #[test]
    fn failed_deliveries_are_counted_and_reported_when_writing_works_again() {
        let probe = Probe::default();
        probe.failing.store(true, Ordering::SeqCst);
        let p = Pipeline::start_with(probe.clone(), 10, Duration::from_millis(50));
        for n in 1..=4 {
            assert!(p.submit(rec(n)));
        }
        assert!(p.flush(Duration::from_secs(5)));
        assert_eq!(dropped(&p), 4);
        assert!(probe.got.lock().unwrap().is_empty());
        // Still failing: the count is tried again and doesn't grow by its
        // own record
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(dropped(&p), 4);
        probe.failing.store(false, Ordering::SeqCst);
        // No new record needed: the thread retries the count on its own
        let deadline = Instant::now() + Duration::from_secs(5);
        while probe.got.lock().unwrap().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let got = probe.got.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].event, DeviceEvent::Dropped { count: 4 });
        assert_eq!(dropped(&p), 0);
    }
}
