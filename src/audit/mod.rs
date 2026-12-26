//! The device audit file: NeoDesk Desktop, the Companion and Headless
//! write what happens on the device (incoming sessions, refusals, file
//! transfers, terminals, changes to unattended access and to the server,
//! the service's start and stop) as JSON lines to a fixed path, where the
//! Wazuh agent on the same device reads them.
//!
//! - [`event`]: the typed events and the line each becomes, in the event
//!   format of the NeoDesk server's Wazuh events with
//!   `neodesk.event.origin: device`. `device-events.json` describes every
//!   type, its fields and a sample line for both sides to test against.
//! - [`pipeline`]: the bounded queue between the code that sees an event
//!   and the code that writes it, with the count of lost events.
//! - [`file`]: the folder and the file, their rights, rotation and lock.
//!
//! # One authority
//!
//! The privileged writer ([`FileDeliver`]) decides whether a line is
//! written. Under the folder's lock it compares the switch as its process
//! reads it now with the switch the file last recorded (a marker in the
//! folder, shared by every writing process): switching on writes the "on"
//! line first, switching off writes the "off" line last, and while the
//! file is off nothing is written, also no late event from another
//! process and no count of lost events. A process without rights only
//! forwards what it observed.

pub mod event;
pub mod file;
pub mod pipeline;

pub use event::{
    clip, endpoint, line, AccessChange, ApproveMode, AuditSetting, Context, DeviceEvent,
    Direction, Elevation, EndReason, FileTransfer, LetIn, LineError, PasswordChange, Peer, Product,
    Record, Refusal, Route, SecondFactor, ServerDecision, ServerSetting, Session, SessionKind, Start,
    TransferResult, VerificationMethod, Via, MAX_VALUE,
};
pub use file::{FileSink, Folder, Full, StateMode, Unavailable};
pub use pipeline::{Deliver, Delivered, Pipeline};

/// The description of every device event: types, fields with their types
/// and a sample line each. The server vendors this file and runs it
/// through its catalogue's check.
pub const DESCRIPTION: &str = include_str!("device-events.json");

/// The marker of the switch as the file last recorded it: "on" or "off".
const SWITCH_NAME: &str = "device-audit.switch";
/// Lost records not yet reported, kept for the next process. The file is
/// there from the first line on and keeps its size, so that a count can be
/// kept where no new file can be made.
const LOST_NAME: &str = "device-audit.lost";
/// How much of the counts that earlier processes kept was ever reported:
/// it only goes up, so each process sees what another one reported
/// meanwhile.
const REPORTED_NAME: &str = "device-audit.reported";

/// Writes records to the audit file, each with the envelope `context`
/// gives at the moment it is written, gated by `switch`: whether the
/// audit file is on as this process reads the setting now.
pub struct FileDeliver<C, S>
where
    C: Fn() -> Context + Send + 'static,
    S: Fn() -> bool + Send + 'static,
{
    sink: FileSink,
    context: C,
    switch: S,
    share: Share,
}

/// What this process knows of the folder's lost count.
#[derive(Default)]
struct Share {
    /// The part of it this process has to take out: its own unreported
    /// records, and what it reported but couldn't take out yet.
    mine: u64,
    /// Of `mine`, what is reported already.
    owed: u64,
    /// How much of it is from before this process and still to be
    /// reported; None until the folder was looked at.
    earlier: Option<u64>,
    /// [`REPORTED_NAME`] when `earlier` was last brought up to date.
    reported: u64,
    /// The count couldn't be read, which is in the log.
    unreadable: bool,
}

impl Share {
    /// Brings `earlier` up to date under the folder's lock. Answers the
    /// folder's count and how much of it to report now.
    fn look(&mut self, folder: &Folder) -> std::io::Result<(u64, u64)> {
        let total = read_count(folder, LOST_NAME)?;
        let reported = read_count(folder, REPORTED_NAME).unwrap_or(self.reported);
        let others = total.saturating_sub(self.mine);
        let by_others = reported.saturating_sub(self.reported);
        let count = self
            .earlier
            .map_or(others, |n| n.saturating_sub(by_others).min(others));
        self.earlier = Some(count);
        self.reported = reported;
        Ok((total, count))
    }

    /// The line with `count` of the folder's `total` is written: takes it
    /// out of the folder.
    fn written(&mut self, folder: &Folder, total: u64, count: u64) {
        self.earlier = Some(0);
        self.reported = self.reported.saturating_add(count);
        let _ = write_count(folder, REPORTED_NAME, self.reported);
        if write_count(folder, LOST_NAME, total.saturating_sub(count)).is_err() {
            self.mine += count;
            self.owed = count;
        }
    }
}

impl<C, S> FileDeliver<C, S>
where
    C: Fn() -> Context + Send + 'static,
    S: Fn() -> bool + Send + 'static,
{
    pub fn new(sink: FileSink, context: C, switch: S) -> Self {
        Self {
            sink,
            context,
            switch,
            share: Share::default(),
        }
    }
}

fn audit_switch(on: bool) -> Record {
    Record::now(DeviceEvent::AuditChanged {
        setting: AuditSetting::AuditFile,
        on,
    })
}

impl<C, S> Deliver for FileDeliver<C, S>
where
    C: Fn() -> Context + Send + 'static,
    S: Fn() -> bool + Send + 'static,
{
    fn deliver(&mut self, records: &[Record]) -> std::io::Result<Delivered> {
        // Off with no folder: nothing to do, and no folder is made
        if !(self.switch)() && self.sink.folder(false)?.is_none() {
            return Ok(Delivered::all(records.len()));
        }
        let ctx = (self.context)();
        let switch = &self.switch;
        let share = &mut self.share;
        self.sink.locked(|w| {
            // Read under the lock, and the transition is committed with its
            // line before the lock goes: two writers can't interleave
            let wanted = switch();
            let recorded = w
                .folder()
                .read_state(SWITCH_NAME)?
                .map_or(false, |b| b.as_slice() == b"on");
            if !wanted && !recorded {
                return Ok(Delivered::all(records.len()));
            }
            for name in [LOST_NAME, REPORTED_NAME].iter() {
                if let Ok(None) = w.folder().read_state(name) {
                    let _ = write_count(w.folder(), name, 0);
                }
            }
            let mut lines = Vec::with_capacity(records.len() + 2);
            // Which record each line is, to count what got written
            let mut from: Vec<Option<usize>> = Vec::with_capacity(records.len() + 2);
            let mut lost = 0u64;
            if wanted && !recorded {
                if let Ok(l) = line(&audit_switch(true), &ctx, &event::new_event_id()) {
                    lines.push(l);
                    from.push(None);
                }
            }
            // What a previous process kept goes before anything of this one,
            // and leaves the folder only once its line is written. Another
            // process may have reported it meanwhile
            let mut kept = None;
            match share.look(w.folder()) {
                Ok((total, count)) => {
                    share.unreadable = false;
                    if count > 0 {
                        let gap = Record::now(DeviceEvent::Dropped { count });
                        if let Ok(l) = line(&gap, &ctx, &event::new_event_id()) {
                            kept = Some((lines.len(), count, total));
                            lines.push(l);
                            from.push(None);
                        }
                    }
                }
                Err(err) => {
                    if !share.unreadable {
                        log::warn!("device audit: the lost count can't be read: {}", err);
                    }
                    share.unreadable = true;
                }
            }
            for (n, r) in records.iter().enumerate() {
                // The switch's own records only nudge the writer: the
                // transition lines are its own
                if let DeviceEvent::AuditChanged {
                    setting: AuditSetting::AuditFile,
                    ..
                } = r.event
                {
                    continue;
                }
                match line(r, &ctx, &event::new_event_id()) {
                    Ok(l) => {
                        lines.push(l);
                        from.push(Some(n));
                    }
                    Err(err) => {
                        log::warn!("device audit: an event has no line: {}", err);
                        lost += 1;
                    }
                }
            }
            if !wanted && recorded {
                if let Ok(l) = line(&audit_switch(false), &ctx, &event::new_event_id()) {
                    lines.push(l);
                    from.push(None);
                }
            }
            let done = w.append(&lines)?;
            if let Some((at, count, total)) = kept {
                if at < done.written {
                    share.written(w.folder(), total, count);
                }
            }
            // The marker follows what was written: "on" is the first line of
            // its batch, "off" the last
            let switched = if wanted { done.written > 0 } else { done.written == lines.len() };
            if wanted != recorded && switched {
                w.folder().write_state(SWITCH_NAME, if wanted { b"on" } else { b"off" })?;
            }
            // Records up to the last whole line are handled
            let handled = if done.written == lines.len() {
                records.len()
            } else {
                from[..done.written].iter().rev().find_map(|n| *n).map_or(0, |n| n + 1)
            };
            Ok(Delivered { handled, lost })
        })
    }

    /// Keeps this process's unreported count in the folder's lost count,
    /// read, changed and written under the lock: the folder's count is the
    /// sum over the writers, and this process changes only its own part.
    fn save_lost(&mut self, pending: u64) -> bool {
        match self.sink.folder(false) {
            Ok(Some(_)) => {}
            Ok(None) => return pending == 0,
            Err(_) => return false,
        }
        let mine = self.share.mine;
        let saved = self.sink.locked(|w| {
            let folder = w.folder();
            let total = read_count(folder, LOST_NAME)?.saturating_sub(mine).saturating_add(pending);
            write_count(folder, LOST_NAME, total)
        });
        if saved.is_ok() {
            self.share.mine = pending;
            self.share.owed = 0;
        }
        saved.is_ok()
    }

    /// Reports the count that was in the folder when this process first
    /// looked; [`FileDeliver::deliver`] does it with its first lines.
    fn report_kept(&mut self) -> bool {
        if self.share.earlier.is_none() {
            match self.sink.folder(false) {
                Ok(Some(_)) => {
                    let share = &mut self.share;
                    let _ = self.sink.locked(|w| share.look(w.folder()));
                }
                // No folder is made for it
                Ok(None) => self.share.earlier = Some(0),
                Err(_) => {}
            }
        }
        if self.share.earlier.map_or(false, |n| n > 0) && self.deliver(&[]).is_err() {
            return false;
        }
        if self.share.owed > 0 {
            self.save_lost(self.share.mine - self.share.owed);
        }
        self.share.earlier == Some(0) && self.share.owed == 0
    }
}

fn read_count(folder: &Folder, name: &str) -> std::io::Result<u64> {
    Ok(folder
        .read_state(name)?
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0))
}

fn write_count(folder: &Folder, name: &str, count: u64) -> std::io::Result<()> {
    // As wide as the largest number
    folder.write_state_fixed(name, format!("{:020}", count).as_bytes())
}

#[cfg(test)]
mod tests;
