//! The audit file: JSON lines appended to one fixed path, read by the
//! Wazuh agent on the device.
//!
//! # The folder
//!
//! The folder lives where only administrators can create anything:
//! `%ProgramFiles%\NeoDesk Audit` on Windows (the 64-bit Program Files,
//! from its known folder), `/var/lib/neodesk-audit` on Linux and
//! `/Library/Logs/NeoDesk Audit` on macOS. Before the writer creates or
//! uses it, it checks the parent chain up to the root: every component a
//! folder, no link or reparse point, owned by root (on Windows SYSTEM,
//! Administrators or TrustedInstaller), and writable by nobody else (the
//! admin group of macOS counts as administrators). A missing folder is
//! made with its final rights in the creating call: owner and group of
//! the writer and 0750 on Linux and macOS; owner Administrators and a
//! protected list for SYSTEM and Administrators only on Windows.
//!
//! When the parent chain fails the check, or what is at the path is not a
//! folder of ours with exactly those rights, the writer writes nothing and
//! changes nothing: it doesn't move, repair, chmod or chown anything. It
//! says why once in the log, keeps the reason ([`status`]) and checks
//! again after [`RETRY_UNAVAILABLE`]. An administrator put it there and
//! removes it.
//!
//! The writer holds the folder open ([`Folder`]). On Linux and macOS every
//! open, create, rename and delete inside it goes through `openat` and
//! `renameat` on that handle, and before every batch the writer checks
//! that the path still names the folder it holds. On Windows the folder is
//! held without delete sharing, so nobody can rename or replace it, and
//! inside a folder whose list grants SYSTEM and Administrators only, under
//! a parent only administrators may write, nobody else can put anything
//! there: names inside it are used as paths. Files inside must be regular
//! files of the writer with a single link.
//!
//! # The file
//!
//! - **Whole lines.** A batch is one `write` to the file opened for
//!   append, then synced. A write that stops short is ended with a line
//!   break at once; when that fails too, the next batch starts with one.
//!   The file never shrinks: Wazuh's logcollector reads a file that got
//!   shorter again from its start.
//! - **What "written" means:** written and synced to the disk. Whether
//!   Wazuh read it is not known here.
//! - **Rotation by rename** at [`MAX_BYTES`]: `.1` becomes `.2`, the file
//!   becomes `.1`, a new file starts. Wazuh 4.14's logcollector reads a
//!   renamed file to its end through the handle it holds and then opens
//!   the path again; on Windows it opens files with FILE_SHARE_DELETE, so
//!   the rename works, and notices the new file by its file index
//!   (`w_fopen_r` and the rotation check in Wazuh's source at v4.14.11).
//!   A rotation waits [`MIN_ROTATE_AGE`] after the last successful one
//!   (kept in the folder for every writer). A failed rotation is tried
//!   again after [`ROTATE_RETRY`]; meanwhile the file grows to
//!   [`HARD_MAX_BYTES`], and lines that don't fit whole are refused and
//!   counted as lost.
//! - **One writer at a time.** A lock file in the folder is held for a
//!   batch; a writer waits at most [`LOCK_WAIT`] for it.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

/// The file is rotated at this size.
pub const MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Beyond this size, while rotation waits or fails, lines are refused.
pub const HARD_MAX_BYTES: u64 = 20 * 1024 * 1024;
/// Old files kept: `.1` and `.2`.
pub const KEEP: usize = 2;
/// The shortest time between two rotations.
pub const MIN_ROTATE_AGE: Duration = Duration::from_secs(5 * 60);
/// After a rotation failed, the next try.
pub const ROTATE_RETRY: Duration = Duration::from_secs(60);
/// The longest a writer waits for another writer's lock.
pub const LOCK_WAIT: Duration = Duration::from_secs(2);
/// After the folder was found unusable, the next look.
pub const RETRY_UNAVAILABLE: Duration = Duration::from_secs(60);
/// The largest state file read from the folder.
pub const MAX_STATE: usize = 64 * 1024;

/// The audit file's name in its folder.
pub const FILE_NAME: &str = "device-audit.json";
const LOCK_NAME: &str = "device-audit.lock";
/// When the last rotation succeeded, in seconds since 1970.
const ROTATED_NAME: &str = "device-audit.rotated";

/// The folder of the audit file. The same for NeoDesk Desktop, the
/// Companion and Headless on one device.
pub fn dir() -> PathBuf {
    #[cfg(windows)]
    {
        return windows::program_files().join("NeoDesk Audit");
    }
    #[cfg(target_os = "macos")]
    {
        return PathBuf::from("/Library/Logs/NeoDesk Audit");
    }
    #[allow(unreachable_code)]
    PathBuf::from("/var/lib/neodesk-audit")
}

/// The audit file the Wazuh agent's `localfile` names.
pub fn path() -> PathBuf {
    dir().join(FILE_NAME)
}

/// The file is past [`HARD_MAX_BYTES`] and may not be rotated yet.
#[derive(Debug)]
pub struct Full;

impl std::fmt::Display for Full {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the audit file is full until it may be rotated")
    }
}

impl std::error::Error for Full {}

/// The folder can't be used: the reason code, such as
/// `parent_untrusted`, `not_a_folder`, `link`, `wrong_owner`,
/// `wrong_rights` or `file_not_ours`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unavailable(pub String);

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "audit file unavailable: {}", self.0)
    }
}

impl std::error::Error for Unavailable {}

fn unavailable(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, Unavailable(reason.into()))
}

/// The reason an error names when it is an [`Unavailable`].
pub fn unavailable_reason(err: &io::Error) -> Option<String> {
    err.get_ref()
        .and_then(|e| e.downcast_ref::<Unavailable>())
        .map(|u| u.0.clone())
}

/// Why the audit file is unavailable in this process now, for the
/// service to report; None while it is usable or never was tried.
pub fn status() -> Option<String> {
    STATUS.lock().unwrap().clone()
}

static STATUS: Mutex<Option<String>> = Mutex::new(None);

fn other(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.to_owned())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Mode of a state file: readable by the group (the Wazuh agent's) or
/// by its owner only (the watcher's key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateMode {
    Shared,
    Private,
}

/// The audit folder, held open. See the module.
pub struct Folder {
    path: PathBuf,
    #[cfg(unix)]
    inner: unix::Pinned,
    #[cfg(windows)]
    inner: windows::Pinned,
}

impl Folder {
    /// Opens the folder at `path` after checking its parent chain, making
    /// it with its final rights when it is missing. Changes nothing that
    /// is already there; fails with an [`Unavailable`] reason.
    pub fn open_or_create(path: &Path) -> io::Result<Folder> {
        Self::open_trusting(path, Path::new("/"))
    }

    /// The same, with the chain checked only below `base` (tests, where
    /// the temporary folder isn't root's).
    pub(crate) fn open_trusting(path: &Path, base: &Path) -> io::Result<Folder> {
        #[cfg(unix)]
        let inner = unix::Pinned::open_or_create(path, base)?;
        #[cfg(windows)]
        let inner = {
            let _ = base;
            windows::Pinned::open_or_create(path)?
        };
        Ok(Folder {
            path: path.to_owned(),
            inner,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the path still names this folder.
    pub fn still_ours(&self) -> bool {
        self.inner.still_ours()
    }

    fn open_file(&self, name: &str, append: bool) -> io::Result<File> {
        self.inner.open_file(name, append)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn exists(&self, name: &str) -> bool {
        self.inner.exists(name)
    }

    /// Reads a small state file: None when there is none. A name that
    /// holds anything but a regular file of this process with one link is
    /// an error and left as it is. At most [`MAX_STATE`] bytes; never
    /// waits on a pipe.
    pub fn read_state(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        if !self.exists(name) {
            return Ok(None);
        }
        let f = match self.inner.open_read(name)? {
            Some(f) => f,
            None => return Ok(None),
        };
        let mut buf = Vec::new();
        f.take(MAX_STATE as u64 + 1).read_to_end(&mut buf)?;
        if buf.len() > MAX_STATE {
            return Err(other("a state file over its limit"));
        }
        Ok(Some(buf))
    }

    /// Replaces a small state file: written to a new file made exclusively
    /// under a random name, synced, then renamed over the old one.
    pub fn write_state(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        self.write_state_mode(name, bytes, StateMode::Shared)
    }

    pub fn write_state_mode(&self, name: &str, bytes: &[u8], mode: StateMode) -> io::Result<()> {
        #[cfg(test)]
        if tests::FAIL_NEW_STATE.with(|f| f.get()) {
            return Err(other("a new state file refused for the test"));
        }
        let tmp = format!("{}.tmp-{}", name, uuid::Uuid::new_v4().simple());
        let mut f = self.inner.create_new(&tmp, mode)?;
        let written = f.write_all(bytes).and_then(|_| f.sync_data());
        drop(f);
        if let Err(err) = written {
            let _ = self.inner.remove(&tmp);
            return Err(err);
        }
        self.inner.rename(&tmp, name)?;
        self.inner.sync();
        Ok(())
    }

    /// Replaces a state file of a fixed size: as [`Folder::write_state`]
    /// does, or, where no new file can be made, in the place of the old one.
    pub fn write_state_fixed(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let err = match self.write_state(name, bytes) {
            Ok(()) => return Ok(()),
            Err(err) => err,
        };
        if !self.exists(name) {
            return Err(err);
        }
        #[cfg(test)]
        if tests::FAIL_OLD_STATE.with(|f| f.get()) {
            return Err(other("an old state file refused for the test"));
        }
        let mut f = self.open_file(name, false)?;
        f.write_all(bytes)?;
        f.set_len(bytes.len() as u64)?;
        f.sync_data()
    }

    /// Removes a state file; nothing when there is none.
    pub fn remove_state(&self, name: &str) -> io::Result<()> {
        if self.exists(name) {
            self.inner.remove(name)?;
        }
        Ok(())
    }
}

/// Appends lines to the audit file in its folder.
pub struct FileSink {
    dir: PathBuf,
    folder: Option<Folder>,
    max_bytes: u64,
    hard_max_bytes: u64,
    min_rotate_age: Duration,
    lock_wait: Duration,
    rotate_retry_at: Option<Instant>,
    /// Where the parent chain check stops: the root, or a test's folder.
    trust_base: PathBuf,
    /// While the folder is unusable: its reason and the next look.
    unusable: Option<(String, Instant)>,
}

/// What a batch came to: how many of the lines were written whole, in
/// order from the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appended {
    pub written: usize,
}

impl FileSink {
    /// The sink of the audit file in `dir` with the limits above.
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            folder: None,
            max_bytes: MAX_BYTES,
            hard_max_bytes: HARD_MAX_BYTES,
            min_rotate_age: MIN_ROTATE_AGE,
            lock_wait: LOCK_WAIT,
            rotate_retry_at: None,
            trust_base: PathBuf::from("/"),
            unusable: None,
        }
    }

    /// Checks the parent chain only below `base`, for tests.
    pub fn with_trust_base(mut self, base: PathBuf) -> Self {
        self.trust_base = base;
        self
    }

    /// Other limits, for tests.
    pub fn with_limits(mut self, max_bytes: u64, hard_max_bytes: u64, min_rotate_age: Duration) -> Self {
        self.max_bytes = max_bytes;
        self.hard_max_bytes = hard_max_bytes.max(max_bytes);
        self.min_rotate_age = min_rotate_age;
        self
    }

    /// Another bound on the wait for the lock, for tests.
    pub fn with_lock_wait(mut self, wait: Duration) -> Self {
        self.lock_wait = wait;
        self
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(FILE_NAME)
    }

    /// The folder, held and checked: made when `create` and missing; None
    /// when it is missing and `create` is false. While it is unusable this
    /// answers the same reason without looking, until the next look is due.
    pub fn folder(&mut self, create: bool) -> io::Result<Option<&Folder>> {
        if let Some((reason, next)) = &self.unusable {
            if Instant::now() < *next {
                return Err(unavailable(reason.clone()));
            }
        }
        if let Some(f) = &self.folder {
            if !f.still_ours() {
                self.folder = None;
                return Err(self.note_unusable("folder_replaced".to_owned()));
            }
        }
        if self.folder.is_none() {
            if !create && std::fs::symlink_metadata(&self.dir).is_err() {
                return Ok(None);
            }
            match Folder::open_trusting(&self.dir, &self.trust_base) {
                Ok(f) => self.folder = Some(f),
                Err(err) => {
                    return Err(match unavailable_reason(&err) {
                        Some(reason) => self.note_unusable(reason),
                        None => err,
                    })
                }
            }
        }
        if self.unusable.take().is_some() || STATUS.lock().unwrap().is_some() {
            log::info!("device audit: the audit file is usable again");
            *STATUS.lock().unwrap() = None;
        }
        Ok(self.folder.as_ref())
    }

    /// Notes the folder unusable: said once in the log per reason, kept
    /// for [`status`], looked at again after [`RETRY_UNAVAILABLE`].
    fn note_unusable(&mut self, reason: String) -> io::Error {
        let mut status = STATUS.lock().unwrap();
        if status.as_deref() != Some(reason.as_str()) {
            log::warn!("device audit: audit file unavailable: {} ({})", reason, self.dir.display());
            *status = Some(reason.clone());
        }
        self.unusable = Some((reason.clone(), Instant::now() + RETRY_UNAVAILABLE));
        unavailable(reason)
    }

    /// The reason the folder is unusable, while it is.
    pub fn unusable(&self) -> Option<&str> {
        self.unusable.as_ref().map(|(r, _)| r.as_str())
    }

    /// Runs `f` with the folder's lock held, waiting for it at most the
    /// lock bound. The folder is made when it is missing.
    pub fn locked<R>(&mut self, f: impl FnOnce(&mut Locked<'_>) -> io::Result<R>) -> io::Result<R> {
        let wait = self.lock_wait;
        self.folder(true)?;
        let lock = {
            let folder = self.folder.as_ref().ok_or_else(|| other("no folder"))?;
            folder.open_file(LOCK_NAME, false)?
        };
        let deadline = Instant::now() + wait;
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "the audit file's lock is held"))
                }
                Err(std::fs::TryLockError::Error(err)) => return Err(err),
            }
        }
        let mut locked = Locked { sink: self };
        let result = f(&mut locked);
        let _ = lock.unlock();
        result
    }

    /// Appends `lines` (each without its line break) under the lock.
    pub fn append(&mut self, lines: &[String]) -> io::Result<Appended> {
        if lines.is_empty() {
            return Ok(Appended { written: 0 });
        }
        self.locked(|w| w.append(lines))
    }
}

/// The sink with its lock held.
pub struct Locked<'a> {
    sink: &'a mut FileSink,
}

impl Locked<'_> {
    pub fn folder(&self) -> &Folder {
        self.sink.folder.as_ref().expect("held while locked")
    }

    /// Appends `lines` in one write, rotating first when the file is due.
    pub fn append(&mut self, lines: &[String]) -> io::Result<Appended> {
        if lines.is_empty() {
            return Ok(Appended { written: 0 });
        }
        let may_rotate = {
            let folder = self.folder();
            let len = folder.open_file(FILE_NAME, true)?.metadata()?.len();
            len >= self.sink.max_bytes && self.may_rotate(folder)
        };
        if may_rotate {
            match rotate(self.folder()) {
                Ok(()) => {
                    self.sink.rotate_retry_at = None;
                    let _ = self.folder().write_state(ROTATED_NAME, now_secs().to_string().as_bytes());
                }
                Err(err) => {
                    log::warn!("device audit: rotation failed, trying again later: {}", err);
                    self.sink.rotate_retry_at = Some(Instant::now() + ROTATE_RETRY);
                }
            }
        }
        let mut file = self.folder().open_file(FILE_NAME, true)?;
        let len = file.metadata()?.len();
        // The budget holds at line boundaries: a line that doesn't fit
        // whole isn't started
        let mut budget = self.sink.hard_max_bytes.saturating_sub(len);
        let mut buf = Vec::new();
        if len > 0 && last_byte(&file, len)? != Some(b'\n') {
            // Half a line from a write that stopped short or a crash
            buf.push(b'\n');
            budget = budget.saturating_sub(1);
        }
        let skip = buf.len();
        let mut taken = 0;
        for line in lines {
            debug_assert!(!line.contains('\n'));
            let need = line.len() as u64 + 1;
            if need > budget {
                break;
            }
            budget -= need;
            buf.extend_from_slice(line.as_bytes());
            buf.push(b'\n');
            taken += 1;
        }
        if taken == 0 {
            if skip > 0 {
                let _ = file.write(&buf[..skip]);
            }
            return Err(io::Error::new(io::ErrorKind::Other, Full));
        }
        let written = file.write(&buf)?;
        if written < buf.len() {
            // End the half line at once, so nothing is joined to it
            let _ = file.write(b"\n");
            let _ = file.sync_data();
            let whole = buf[..written.max(skip)][skip..]
                .iter()
                .filter(|b| **b == b'\n')
                .count();
            return Ok(Appended { written: whole });
        }
        file.sync_data()?;
        Ok(Appended { written: taken })
    }

    /// Whether a rotation is allowed now: not while a failed one waits for
    /// its retry, and not within the minimum age of the last successful
    /// one (kept in the folder, so every writer sees it). A time later
    /// than now is from a clock that was ahead and says nothing about it.
    fn may_rotate(&self, folder: &Folder) -> bool {
        if let Some(at) = self.sink.rotate_retry_at {
            if Instant::now() < at {
                return false;
            }
        }
        let last = folder
            .read_state(ROTATED_NAME)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        match last {
            Some(t) => now_secs()
                .checked_sub(t)
                .map_or(true, |age| age >= self.sink.min_rotate_age.as_secs()),
            None => true,
        }
    }
}



fn rotated_name(n: usize) -> String {
    format!("{}.{}", FILE_NAME, n)
}

/// `.1` becomes `.2` (the oldest goes), the file becomes `.1`.
fn rotate(folder: &Folder) -> io::Result<()> {
    #[cfg(test)]
    if tests::FAIL_ROTATION.with(|f| f.get()) {
        return Err(other("rotation refused for the test"));
    }
    for n in (1..KEEP).rev() {
        let from = rotated_name(n);
        if folder.exists(&from) {
            folder.rename(&from, &rotated_name(n + 1))?;
        }
    }
    folder.rename(FILE_NAME, &rotated_name(1))?;
    folder.inner.sync();
    Ok(())
}

#[cfg(unix)]
fn last_byte(file: &File, len: u64) -> io::Result<Option<u8>> {
    use std::os::unix::fs::FileExt;
    let mut b = [0u8; 1];
    match file.read_at(&mut b, len - 1)? {
        1 => Ok(Some(b[0])),
        _ => Ok(None),
    }
}

#[cfg(windows)]
fn last_byte(file: &File, len: u64) -> io::Result<Option<u8>> {
    use std::os::windows::fs::FileExt;
    let mut b = [0u8; 1];
    match file.seek_read(&mut b, len - 1)? {
        1 => Ok(Some(b[0])),
        _ => Ok(None),
    }
}

#[cfg(unix)]
pub(crate) mod unix {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    pub const DIR_MODE: u32 = 0o750;
    pub const FILE_MODE: u32 = 0o640;
    pub const PRIVATE_MODE: u32 = 0o600;

    fn cstr(s: &[u8]) -> io::Result<CString> {
        CString::new(s).map_err(|_| other("a name with a NUL"))
    }

    fn euid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn egid() -> u32 {
        unsafe { libc::getegid() }
    }

    fn fstat(fd: RawFd) -> io::Result<libc::stat> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }

    fn lstat(path: &Path) -> io::Result<Option<libc::stat>> {
        let p = cstr(path.as_os_str().as_bytes())?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::lstat(p.as_ptr(), &mut st) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err);
        }
        Ok(Some(st))
    }

    /// lstat of a name in a folder, without following a link.
    fn stat_at(dir: RawFd, name: &CString) -> io::Result<Option<libc::stat>> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err);
        }
        Ok(Some(st))
    }

    fn kind(st: &libc::stat) -> u32 {
        st.st_mode as u32 & libc::S_IFMT as u32
    }

    fn is_dir(st: &libc::stat) -> bool {
        kind(st) == libc::S_IFDIR as u32
    }

    fn is_file(st: &libc::stat) -> bool {
        kind(st) == libc::S_IFREG as u32
    }

    fn is_link(st: &libc::stat) -> bool {
        kind(st) == libc::S_IFLNK as u32
    }

    /// Groups whose members count as administrators: root's, the writer's,
    /// and on macOS `admin` (80), which owns `/Library/Logs`.
    fn trusted_group(gid: u32) -> bool {
        gid == 0 || gid == egid() || (cfg!(target_os = "macos") && gid == 80)
    }

    /// Whether a component of the parent chain is safe: a folder, no
    /// link, owned by root (or the writer), writable by nobody else.
    pub fn component_ok(st: &libc::stat) -> Result<(), &'static str> {
        if is_link(st) {
            return Err("parent_link");
        }
        if !is_dir(st) {
            return Err("parent_not_a_folder");
        }
        if st.st_uid != 0 && st.st_uid != euid() {
            return Err("parent_owner");
        }
        let mode = st.st_mode as u32;
        if mode & 0o002 != 0 || (mode & 0o020 != 0 && !trusted_group(st.st_gid)) {
            return Err("parent_writable");
        }
        Ok(())
    }

    /// Checks every component from `base` down to `parent`.
    fn check_chain(parent: &Path, base: &Path) -> io::Result<()> {
        let mut chain: Vec<&Path> = parent.ancestors().take_while(|p| p.starts_with(base)).collect();
        chain.reverse();
        for p in chain {
            match lstat(p)? {
                Some(st) => {
                    if let Err(reason) = component_ok(&st) {
                        return Err(unavailable(format!("{}:{}", reason, p.display())));
                    }
                }
                None => return Err(unavailable(format!("parent_missing:{}", p.display()))),
            }
        }
        Ok(())
    }

    /// The folder as we make it: ours, our group, exactly 0750.
    fn folder_problem(st: &libc::stat) -> Option<&'static str> {
        if is_link(st) {
            Some("link")
        } else if !is_dir(st) {
            Some("not_a_folder")
        } else if st.st_uid != euid() || st.st_gid != egid() {
            Some("wrong_owner")
        } else if st.st_mode as u32 & 0o7777 != DIR_MODE {
            Some("wrong_rights")
        } else {
            None
        }
    }

    /// A file as we make it: regular, ours, one link, 0640 (0600 for a
    /// private state file).
    fn file_ok(st: &libc::stat) -> bool {
        let mode = st.st_mode as u32 & 0o7777;
        is_file(st) && st.st_uid == euid() && st.st_nlink == 1 && (mode == FILE_MODE || mode == PRIVATE_MODE)
    }

    fn open_dir_at(dir: RawFd, name: &CString) -> io::Result<OwnedFd> {
        let fd = unsafe {
            libc::openat(
                dir,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub struct Pinned {
        parent: OwnedFd,
        name: CString,
        dir: OwnedFd,
        dev: u64,
        ino: u64,
    }

    impl Pinned {
        pub fn open_or_create(path: &Path, base: &Path) -> io::Result<Pinned> {
            // The watcher and the writer open the folder at the same moment
            // when the switch goes on. One at a time, so neither sees the
            // other's new folder before its owner and mode are set
            static CREATING: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let _one = CREATING.lock().unwrap_or_else(|e| e.into_inner());
            let parent_path = path.parent().ok_or_else(|| other("no parent folder"))?;
            let name = cstr(path.file_name().ok_or_else(|| other("no folder name"))?.as_bytes())?;
            check_chain(parent_path, base)?;
            let p = cstr(parent_path.as_os_str().as_bytes())?;
            let fd = unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let parent = unsafe { OwnedFd::from_raw_fd(fd) };
            if let Err(reason) = component_ok(&fstat(parent.as_raw_fd())?) {
                return Err(unavailable(format!("{}:{}", reason, parent_path.display())));
            }
            let made = match stat_at(parent.as_raw_fd(), &name)? {
                Some(st) => {
                    if let Some(problem) = folder_problem(&st) {
                        return Err(unavailable(problem));
                    }
                    false
                }
                None => {
                    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), DIR_MODE as libc::mode_t) } == 0 {
                        unsafe { libc::fsync(parent.as_raw_fd()) };
                        true
                    } else {
                        let err = io::Error::last_os_error();
                        if err.kind() != io::ErrorKind::AlreadyExists {
                            return Err(err);
                        }
                        // Another process made it meanwhile: checked below
                        // like any folder found there
                        false
                    }
                }
            };
            let dir = open_dir_at(parent.as_raw_fd(), &name).map_err(|_| unavailable("not_a_folder"))?;
            if made {
                // The folder we just made, in a parent nobody else may
                // write: the umask may have taken mode bits and macOS gives
                // a new folder the parent's group, so both are set exactly
                unsafe {
                    libc::fchown(dir.as_raw_fd(), euid(), egid());
                    libc::fchmod(dir.as_raw_fd(), DIR_MODE as libc::mode_t);
                }
            }
            let st = fstat(dir.as_raw_fd())?;
            if let Some(problem) = folder_problem(&st) {
                return Err(unavailable(problem));
            }
            Ok(Pinned {
                parent,
                name,
                dir,
                dev: st.st_dev as u64,
                ino: st.st_ino as u64,
            })
        }

        pub fn still_ours(&self) -> bool {
            matches!(stat_at(self.parent.as_raw_fd(), &self.name),
                Ok(Some(st)) if st.st_dev as u64 == self.dev && st.st_ino as u64 == self.ino && folder_problem(&st).is_none())
        }

        pub fn exists(&self, name: &str) -> bool {
            cstr(name.as_bytes()).map_or(false, |n| matches!(stat_at(self.dir.as_raw_fd(), &n), Ok(Some(_))))
        }

        fn open_at(&self, name: &CString, flags: i32, mode: u32) -> io::Result<File> {
            let fd = unsafe {
                libc::openat(
                    self.dir.as_raw_fd(),
                    name.as_ptr(),
                    flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                    mode as libc::c_uint,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { File::from_raw_fd(fd) })
        }

        /// A file of ours: made here with its mode (set exactly on the new
        /// handle, the umask may have taken bits), or found as a regular
        /// file of ours with one link. Anything else is left as it is.
        pub fn open_file(&self, name: &str, append: bool) -> io::Result<File> {
            let n = cstr(name.as_bytes())?;
            let flags = libc::O_RDWR | if append { libc::O_APPEND } else { 0 };
            match self.open_at(&n, flags | libc::O_CREAT | libc::O_EXCL, FILE_MODE) {
                Ok(file) => {
                    unsafe { libc::fchmod(file.as_raw_fd(), FILE_MODE as libc::mode_t) };
                    return Ok(file);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
            let file = self
                .open_at(&n, flags, 0)
                .map_err(|_| unavailable(format!("file_not_ours:{}", name)))?;
            if !file_ok(&fstat(file.as_raw_fd())?) {
                return Err(unavailable(format!("file_not_ours:{}", name)));
            }
            Ok(file)
        }

        pub fn open_read(&self, name: &str) -> io::Result<Option<File>> {
            let n = cstr(name.as_bytes())?;
            match stat_at(self.dir.as_raw_fd(), &n)? {
                None => return Ok(None),
                Some(st) if !file_ok(&st) => return Err(unavailable(format!("file_not_ours:{}", name))),
                Some(_) => {}
            }
            let file = match self.open_at(&n, libc::O_RDONLY, 0) {
                Ok(f) => f,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err),
            };
            if !file_ok(&fstat(file.as_raw_fd())?) {
                return Err(unavailable(format!("file_not_ours:{}", name)));
            }
            Ok(Some(file))
        }

        pub fn create_new(&self, name: &str, mode: StateMode) -> io::Result<File> {
            let n = cstr(name.as_bytes())?;
            let mode = if mode == StateMode::Private { PRIVATE_MODE } else { FILE_MODE };
            let f = self.open_at(&n, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, mode)?;
            unsafe { libc::fchmod(f.as_raw_fd(), mode as libc::mode_t) };
            Ok(f)
        }

        pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            let (f, t) = (cstr(from.as_bytes())?, cstr(to.as_bytes())?);
            if unsafe { libc::renameat(self.dir.as_raw_fd(), f.as_ptr(), self.dir.as_raw_fd(), t.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn remove(&self, name: &str) -> io::Result<()> {
            let n = cstr(name.as_bytes())?;
            if unsafe { libc::unlinkat(self.dir.as_raw_fd(), n.as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn sync(&self) {
            unsafe { libc::fsync(self.dir.as_raw_fd()) };
        }
    }
}

#[cfg(windows)]
pub(crate) mod windows {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use winapi::shared::minwindef::{DWORD, FALSE, LPVOID};
    use winapi::shared::sddl::{ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, SDDL_REVISION_1};
    use winapi::shared::winerror::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
    use winapi::um::accctrl::SE_FILE_OBJECT;
    use winapi::um::aclapi::{GetNamedSecurityInfoW, GetSecurityInfo};
    use winapi::um::combaseapi::CoTaskMemFree;
    use winapi::um::fileapi::{CreateDirectoryW, CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, OPEN_EXISTING};
    use winapi::um::handleapi::INVALID_HANDLE_VALUE;
    use winapi::um::knownfolders::FOLDERID_ProgramFiles;
    use winapi::um::minwinbase::SECURITY_ATTRIBUTES;
    use winapi::um::securitybaseapi::{EqualSid, GetAce, GetSecurityDescriptorControl};
    use winapi::um::shlobj::SHGetKnownFolderPath;
    use winapi::um::winbase::{LocalFree, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT};
    use winapi::um::winnt::{
        ACCESS_ALLOWED_ACE, ACCESS_ALLOWED_ACE_TYPE, ACE_HEADER, ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
        DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GENERIC_ALL, GENERIC_WRITE, INHERIT_ONLY_ACE, OBJECT_INHERIT_ACE,
        OWNER_SECURITY_INFORMATION, PACL, PSECURITY_DESCRIPTOR, PSID, PWSTR, READ_CONTROL, SE_DACL_PROTECTED,
        SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
    };

    /// Owner Administrators; a protected list: SYSTEM and Administrators,
    /// full control, inherited by everything made inside.
    const SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    const SYSTEM: &str = "S-1-5-18";
    const ADMINS: &str = "S-1-5-32-544";
    const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// The 64-bit Program Files, from its known folder.
    pub fn program_files() -> PathBuf {
        let mut p: PWSTR = std::ptr::null_mut();
        let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, std::ptr::null_mut(), &mut p) };
        let path = if hr >= 0 && !p.is_null() {
            let len = (0..).take_while(|&i| unsafe { *p.offset(i) } != 0).count();
            let s = std::ffi::OsString::from_wide(unsafe { std::slice::from_raw_parts(p, len) });
            Some(PathBuf::from(s))
        } else {
            None
        };
        unsafe { CoTaskMemFree(p as _) };
        path.unwrap_or_else(|| PathBuf::from("C:\\Program Files"))
    }

    struct LocalSid(PSID);
    impl Drop for LocalSid {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0 as _) };
        }
    }

    struct LocalSd(PSECURITY_DESCRIPTOR);
    impl Drop for LocalSd {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0 as _) };
        }
    }

    fn sid(s: &str) -> io::Result<LocalSid> {
        let w = wide(OsStr::new(s));
        let mut p: PSID = std::ptr::null_mut();
        if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut p) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(LocalSid(p))
    }

    /// Owner, list and control of a security descriptor.
    struct Security {
        _sd: LocalSd,
        owner: PSID,
        dacl: PACL,
        control: u16,
    }

    fn security(sd: PSECURITY_DESCRIPTOR, owner: PSID, dacl: PACL) -> io::Result<Security> {
        let sd = LocalSd(sd);
        let mut control = 0u16;
        let mut revision: DWORD = 0;
        if unsafe { GetSecurityDescriptorControl(sd.0, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Security { _sd: sd, owner, dacl, control })
    }

    fn security_of_path(path: &Path) -> io::Result<Security> {
        let w = wide(path.as_os_str());
        let (mut owner, mut dacl, mut sd): (PSID, PACL, PSECURITY_DESCRIPTOR) =
            (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
        let rc = unsafe {
            GetNamedSecurityInfoW(
                w.as_ptr() as _,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        security(sd, owner, dacl)
    }

    fn security_of_handle(handle: &File) -> io::Result<Security> {
        let (mut owner, mut dacl, mut sd): (PSID, PACL, PSECURITY_DESCRIPTOR) =
            (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
        let rc = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle() as _,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        security(sd, owner, dacl)
    }

    fn is_trusted(s: PSID) -> io::Result<bool> {
        for t in [SYSTEM, ADMINS, TRUSTED_INSTALLER] {
            if unsafe { EqualSid(s, sid(t)?.0) } != 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The allowed entries of a list that apply to the object itself: the
    /// SID and the rights.
    fn entries(dacl: PACL) -> io::Result<Vec<(PSID, DWORD, u8)>> {
        let mut out = Vec::new();
        let count = unsafe { (*(dacl as *const ACL)).AceCount };
        for n in 0..count as DWORD {
            let mut ace: LPVOID = std::ptr::null_mut();
            if unsafe { GetAce(dacl, n, &mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let header = unsafe { &*(ace as *const ACE_HEADER) };
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceFlags & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            let ace = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
            out.push((&ace.SidStart as *const DWORD as PSID, ace.Mask, header.AceFlags));
        }
        Ok(out)
    }

    /// Whether a component of the parent chain is safe: no reparse point,
    /// owned by SYSTEM, Administrators or TrustedInstaller, and nobody else
    /// may replace it, change its rights, or (for the folder's own parent)
    /// create anything in it.
    fn check_component(path: &Path, own_parent: bool) -> Result<(), String> {
        let at = |reason: &str| format!("{}:{}", reason, path.display());
        let meta = std::fs::symlink_metadata(path).map_err(|_| at("parent_missing"))?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(at("parent_link"));
        }
        if !meta.is_dir() {
            return Err(at("parent_not_a_folder"));
        }
        let sec = security_of_path(path).map_err(|_| at("parent_unreadable"))?;
        if !is_trusted(sec.owner).unwrap_or(false) {
            return Err(at("parent_owner"));
        }
        if sec.dacl.is_null() {
            return Err(at("parent_writable"));
        }
        let mut forbidden = DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
        if own_parent {
            forbidden |= FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | GENERIC_WRITE;
        }
        for (s, mask, _) in entries(sec.dacl).map_err(|_| at("parent_unreadable"))? {
            if mask & forbidden != 0 && !is_trusted(s).unwrap_or(false) {
                return Err(at("parent_writable"));
            }
        }
        Ok(())
    }

    fn check_chain(parent: &Path) -> io::Result<()> {
        for (n, p) in parent.ancestors().enumerate() {
            if p.as_os_str().is_empty() {
                continue;
            }
            check_component(p, n == 0).map_err(unavailable)?;
        }
        Ok(())
    }

    fn info(handle: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
        let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle.as_raw_handle() as _, &mut i) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(i)
    }

    /// What is wrong with the folder behind `handle`, if anything: it must
    /// be a folder, no reparse point, owned by Administrators (or SYSTEM),
    /// with a protected list of exactly SYSTEM and Administrators, full
    /// control, inherited by files and folders.
    fn folder_problem(handle: &File) -> io::Result<Option<&'static str>> {
        let i = info(handle)?;
        if i.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Ok(Some("link"));
        }
        if i.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Ok(Some("not_a_folder"));
        }
        let sec = security_of_handle(handle)?;
        let admins = sid(ADMINS)?;
        let system = sid(SYSTEM)?;
        if unsafe { EqualSid(sec.owner, admins.0) == 0 && EqualSid(sec.owner, system.0) == 0 } {
            return Ok(Some("wrong_owner"));
        }
        if sec.control & SE_DACL_PROTECTED == 0 || sec.dacl.is_null() {
            return Ok(Some("wrong_rights"));
        }
        if unsafe { (*(sec.dacl as *const ACL)).AceCount } != 2 {
            return Ok(Some("wrong_rights"));
        }
        let (mut seen_system, mut seen_admins) = (false, false);
        for (s, mask, flags) in entries(sec.dacl)? {
            if mask != FILE_ALL_ACCESS || flags != (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) {
                return Ok(Some("wrong_rights"));
            }
            if unsafe { EqualSid(s, system.0) } != 0 {
                seen_system = true;
            } else if unsafe { EqualSid(s, admins.0) } != 0 {
                seen_admins = true;
            }
        }
        if !(seen_system && seen_admins) {
            return Ok(Some("wrong_rights"));
        }
        Ok(None)
    }

    /// Opens the folder without following a reparse point and without
    /// delete sharing: nobody can rename, delete or replace it while held.
    fn pin(dir: &Path) -> io::Result<File> {
        let w = wide(dir.as_os_str());
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_handle(h as _) })
    }

    /// Creates the folder with its final security descriptor; false when
    /// something is at the path already (it is then left as it is).
    fn create(dir: &Path) -> io::Result<bool> {
        let sddl = wide(OsStr::new(SDDL));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1 as DWORD, &mut sd, std::ptr::null_mut())
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _sd = LocalSd(sd);
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as DWORD,
            lpSecurityDescriptor: sd,
            bInheritHandle: FALSE,
        };
        let w = wide(dir.as_os_str());
        if unsafe { CreateDirectoryW(w.as_ptr(), &mut sa) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
                return Ok(false);
            }
            return Err(err);
        }
        Ok(true)
    }

    /// The folder held open. Names inside it are used as paths (`dir`
    /// joined with the name): the parent chain is checked, only SYSTEM and
    /// Administrators may create anything in the folder, and the held
    /// handle keeps the folder itself from being renamed or replaced, so no
    /// one else can put a link or another file under those names.
    pub struct Pinned {
        dir: PathBuf,
        handle: File,
    }

    impl Pinned {
        pub fn open_or_create(dir: &Path) -> io::Result<Pinned> {
            let parent = dir.parent().ok_or_else(|| other("no parent folder"))?;
            check_chain(parent)?;
            create(dir)?;
            let handle = pin(dir).map_err(|_| unavailable("not_a_folder"))?;
            if let Some(problem) = folder_problem(&handle)? {
                return Err(unavailable(problem));
            }
            Ok(Pinned {
                dir: dir.to_owned(),
                handle,
            })
        }

        pub fn still_ours(&self) -> bool {
            matches!(folder_problem(&self.handle), Ok(None))
        }

        pub fn exists(&self, name: &str) -> bool {
            std::fs::symlink_metadata(self.dir.join(name)).is_ok()
        }

        fn open(&self, name: &str, o: &mut std::fs::OpenOptions) -> io::Result<File> {
            o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(self.dir.join(name))
        }

        /// A plain file with one link and no reparse point.
        fn file_ok(f: &File) -> io::Result<bool> {
            let i = info(f)?;
            Ok(i.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0 && i.nNumberOfLinks == 1)
        }

        pub fn open_file(&self, name: &str, append: bool) -> io::Result<File> {
            let mut o = std::fs::OpenOptions::new();
            o.read(true).create(true);
            if append {
                o.append(true);
            } else {
                o.write(true);
            }
            let f = self.open(name, &mut o).map_err(|_| unavailable(format!("file_not_ours:{}", name)))?;
            if !Self::file_ok(&f)? {
                return Err(unavailable(format!("file_not_ours:{}", name)));
            }
            Ok(f)
        }

        pub fn open_read(&self, name: &str) -> io::Result<Option<File>> {
            let f = match self.open(name, std::fs::OpenOptions::new().read(true)) {
                Ok(f) => f,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err),
            };
            if !Self::file_ok(&f)? {
                return Err(unavailable(format!("file_not_ours:{}", name)));
            }
            Ok(Some(f))
        }

        /// The folder's list grants SYSTEM and Administrators only, so a
        /// private state file needs nothing more.
        pub fn create_new(&self, name: &str, _mode: StateMode) -> io::Result<File> {
            self.open(name, std::fs::OpenOptions::new().write(true).create_new(true))
        }

        pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            std::fs::rename(self.dir.join(from), self.dir.join(to))
        }

        pub fn remove(&self, name: &str) -> io::Result<()> {
            std::fs::remove_file(self.dir.join(name))
        }

        pub fn sync(&self) {}
    }
}

/// A fresh folder name under the system's temporary folder, for tests.
#[cfg(test)]
pub(crate) fn tests_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "neodesk-audit-test-{}-{}-{}",
        name,
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[cfg(test)]
#[path = "file_tests.rs"]
pub(super) mod tests;
