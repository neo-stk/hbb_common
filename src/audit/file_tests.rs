use super::*;
use std::cell::Cell;
use std::fs;

thread_local! {
    /// Makes this thread's rotations fail, as a reader that holds the file
    /// without delete sharing would on Windows.
    pub static FAIL_ROTATION: Cell<bool> = Cell::new(false);
    /// Makes this thread's new state files fail.
    pub static FAIL_NEW_STATE: Cell<bool> = Cell::new(false);
    /// Makes this thread's writes in the place of an old state file fail.
    pub static FAIL_OLD_STATE: Cell<bool> = Cell::new(false);
}

/// A base folder for a test, trusted like the root (ours, 0755), and the
/// audit folder's path in it.
fn base(name: &str) -> (PathBuf, PathBuf) {
    let base = tests_dir(name);
    fs::create_dir_all(&base).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let dir = base.join("audit");
    (base, dir)
}

fn sink(base: &Path, dir: &Path) -> FileSink {
    FileSink::new(dir.to_owned()).with_trust_base(base.to_owned())
}

/// A JSON line of `len` bytes with its line break.
fn line(n: usize, len: usize) -> String {
    let head = format!("{{\"n\":{},\"p\":\"", n);
    let body = "x".repeat(len - 1 - head.len() - 2);
    format!("{}{}\"}}", head, body)
}

fn lines_of(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn rotated(path: &Path, n: usize) -> PathBuf {
    path.with_file_name(rotated_name(n))
}

#[test]
fn rotates_at_the_limit_and_keeps_three_files() {
    let (b, dir) = base("rotate");
    let mut sink = sink(&b, &dir).with_limits(1000, 100_000, Duration::ZERO);
    let path = dir.join(FILE_NAME);
    for n in 0..10 {
        assert_eq!(sink.append(&[line(n, 100)]).unwrap().written, 1);
    }
    assert_eq!(fs::metadata(&path).unwrap().len(), 1000);
    assert!(!rotated(&path, 1).exists());
    sink.append(&[line(10, 100)]).unwrap();
    assert_eq!(lines_of(&path).len(), 1);
    assert_eq!(lines_of(&rotated(&path, 1)).len(), 10);
    for n in 11..40 {
        sink.append(&[line(n, 100)]).unwrap();
    }
    assert!(rotated(&path, 2).exists());
    assert!(!rotated(&path, 3).exists());
    assert!(lines_of(&path).last().unwrap().starts_with("{\"n\":39,"));
    fs::remove_dir_all(&b).unwrap();
}

#[test]
fn the_hard_limit_holds_at_line_boundaries_for_a_whole_batch() {
    let (b, dir) = base("hard");
    let mut sink = sink(&b, &dir).with_limits(1000, 2000, Duration::from_secs(3600));
    let path = dir.join(FILE_NAME);
    for n in 0..11 {
        sink.append(&[line(n, 100)]).unwrap();
    }
    assert!(rotated(&path, 1).exists());
    let batch: Vec<String> = (100..130).map(|n| line(n, 100)).collect();
    assert_eq!(sink.append(&batch).unwrap().written, 19);
    assert_eq!(fs::metadata(&path).unwrap().len(), 2000);
    let err = sink.append(&[line(200, 100)]).unwrap_err();
    assert!(err.get_ref().map_or(false, |e| e.is::<Full>()), "{}", err);
    fs::remove_dir_all(&b).unwrap();
}

#[test]
fn a_failed_rotation_keeps_the_trail_going_and_is_tried_again() {
    let (b, dir) = base("fail-rotate");
    let mut sink = sink(&b, &dir).with_limits(1000, 3000, Duration::ZERO);
    let path = dir.join(FILE_NAME);
    for n in 0..10 {
        sink.append(&[line(n, 100)]).unwrap();
    }
    FAIL_ROTATION.with(|f| f.set(true));
    for n in 10..15 {
        assert_eq!(sink.append(&[line(n, 100)]).unwrap().written, 1, "line {} lost", n);
    }
    assert!(!rotated(&path, 1).exists());
    FAIL_ROTATION.with(|f| f.set(false));
    sink.rotate_retry_at = Some(Instant::now());
    sink.append(&[line(15, 100)]).unwrap();
    assert_eq!(lines_of(&rotated(&path, 1)).len(), 15);
    fs::remove_dir_all(&b).unwrap();
}

#[test]
fn the_rotation_interval_counts_from_the_last_rotation_not_from_the_old_file() {
    let (b, dir) = base("rotate-age");
    let mut sink = sink(&b, &dir).with_limits(1000, 100_000, Duration::from_secs(3600));
    let path = dir.join(FILE_NAME);
    for n in 0..11 {
        sink.append(&[line(n, 100)]).unwrap();
    }
    let old = SystemTime::now() - Duration::from_secs(7200);
    fs::File::options()
        .write(true)
        .open(rotated(&path, 1))
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(old))
        .unwrap();
    for n in 11..30 {
        sink.append(&[line(n, 100)]).unwrap();
    }
    assert!(!rotated(&path, 2).exists(), "a second rotation within the hour");
    fs::remove_dir_all(&b).unwrap();
}

#[test]
fn a_rotation_time_from_a_clock_that_was_ahead_doesnt_hold_the_next_one() {
    let (b, dir) = base("rotate-ahead");
    let mut sink = sink(&b, &dir).with_limits(1000, 2000, Duration::from_secs(3600));
    let path = dir.join(FILE_NAME);
    for n in 0..10 {
        sink.append(&[line(n, 100)]).unwrap();
    }
    let ahead = now_secs() + 365 * 24 * 3600;
    sink.locked(|w| w.folder().write_state(ROTATED_NAME, ahead.to_string().as_bytes()))
        .unwrap();
    for n in 10..21 {
        assert_eq!(sink.append(&[line(n, 100)]).unwrap().written, 1, "line {} lost", n);
    }
    assert_eq!(lines_of(&rotated(&path, 1)).len(), 10);
    // The time of that rotation counts again
    assert!(!rotated(&path, 2).exists(), "a second rotation within the hour");
    fs::remove_dir_all(&b).unwrap();
}

#[test]
fn half_a_line_from_a_crash_is_ended_before_the_next_line() {
    let (b, dir) = base("crash");
    let mut first = sink(&b, &dir);
    let path = dir.join(FILE_NAME);
    first.append(&[line(1, 50)]).unwrap();
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(b"{\"n\":2,\"p\":\"xx").unwrap();
    drop(f);
    sink(&b, &dir).append(&[line(3, 50), line(4, 50)]).unwrap();
    let parsed: Vec<bool> = lines_of(&path)
        .iter()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).is_ok())
        .collect();
    assert_eq!(parsed, vec![true, false, true, true]);
    fs::remove_dir_all(&b).unwrap();
}

#[test]
fn writers_at_once_rotate_once_and_lose_no_line() {
    for trial in 0..20 {
        let (b, dir) = base("writers");
        let mut first = sink(&b, &dir);
        for n in 0..9 {
            first.append(&[line(n, 100)]).unwrap();
        }
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let writers: Vec<_> = (0..8)
            .map(|w| {
                let (b, dir) = (b.clone(), dir.clone());
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let mut s = sink(&b, &dir).with_limits(1000, 100_000, Duration::from_secs(3600));
                    barrier.wait();
                    for n in 0..5 {
                        s.append(&[line(100 * (w + 1) + n, 100)]).unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        let path = dir.join(FILE_NAME);
        assert!(!rotated(&path, 2).exists(), "trial {}: rotated twice", trial);
        let mut all = lines_of(&path);
        all.extend(lines_of(&rotated(&path, 1)));
        assert_eq!(all.len(), 9 + 8 * 5, "trial {}", trial);
        fs::remove_dir_all(&b).unwrap();
    }
}

#[test]
fn a_held_lock_doesnt_stall_the_writer() {
    let (b, dir) = base("lock");
    let mut s = sink(&b, &dir).with_lock_wait(Duration::from_millis(300));
    s.append(&[line(1, 50)]).unwrap();
    let holder = fs::OpenOptions::new().read(true).write(true).open(dir.join(LOCK_NAME)).unwrap();
    holder.lock().unwrap();
    let started = Instant::now();
    assert_eq!(s.append(&[line(2, 50)]).unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(2));
    holder.unlock().unwrap();
    assert_eq!(s.append(&[line(3, 50)]).unwrap().written, 1);
    fs::remove_dir_all(&b).unwrap();
}

#[cfg(unix)]
mod unix_rules {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn mode(p: &Path) -> u32 {
        fs::symlink_metadata(p).unwrap().mode() & 0o7777
    }

    /// Everything under `p`, with modes and contents, to tell that nothing
    /// was touched.
    fn snapshot(p: &Path) -> Vec<(String, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![p.to_owned()];
        while let Some(at) = stack.pop() {
            let m = fs::symlink_metadata(&at).unwrap();
            let content = if m.file_type().is_file() {
                fs::read(&at).unwrap()
            } else if m.file_type().is_symlink() {
                fs::read_link(&at).unwrap().to_string_lossy().as_bytes().to_vec()
            } else {
                Vec::new()
            };
            out.push((at.to_string_lossy().into_owned(), m.mode(), content));
            if m.file_type().is_dir() {
                for e in fs::read_dir(&at).unwrap() {
                    stack.push(e.unwrap().path());
                }
            }
        }
        out.sort();
        out
    }

    fn refused(s: &mut FileSink) -> String {
        let err = s.append(&[line(1, 50)]).unwrap_err();
        unavailable_reason(&err).unwrap_or_else(|| panic!("not an unavailable: {}", err))
    }

    #[test]
    fn folder_is_0750_and_file_0640_of_the_writer_even_under_a_strict_umask() {
        let (b, dir) = base("modes");
        let old = unsafe { libc::umask(0o077) };
        let mut s = sink(&b, &dir);
        let done = s.append(&[line(1, 50)]);
        unsafe { libc::umask(old) };
        done.unwrap();
        assert_eq!(mode(&dir), 0o750);
        assert_eq!(mode(&dir.join(FILE_NAME)), 0o640);
        let me = unsafe { libc::geteuid() };
        assert_eq!(fs::metadata(&dir).unwrap().uid(), me);
        fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn the_folder_opens_for_everyone_who_makes_it_at_the_same_moment() {
        let (b, _) = base("at-once");
        for round in 0..20 {
            let dir = b.join(format!("audit-{}", round));
            let start = std::sync::Arc::new(std::sync::Barrier::new(8));
            let openers: Vec<_> = (0..8)
                .map(|_| {
                    let (b, dir, start) = (b.clone(), dir.clone(), start.clone());
                    std::thread::spawn(move || {
                        start.wait();
                        Folder::open_trusting(&dir, &b).map(|_| ()).map_err(|e| e.to_string())
                    })
                })
                .collect();
            for o in openers {
                let opened = o.join().unwrap();
                assert!(opened.is_ok(), "round {}: {:?}", round, opened);
            }
            assert_eq!(mode(&dir), 0o750);
        }
        fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn an_untrusted_parent_is_refused_and_nothing_is_made() {
        let (b, dir) = base("untrusted");
        fs::set_permissions(&b, fs::Permissions::from_mode(0o777)).unwrap();
        let before = snapshot(&b);
        let mut s = sink(&b, &dir);
        assert!(refused(&mut s).starts_with("parent_writable:"));
        assert_eq!(snapshot(&b), before, "the parent was changed");
        assert!(!dir.exists(), "a folder was made");
        assert!(s.unusable.map_or(false, |(r, _)| r.starts_with("parent_writable:")));
        fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn a_foreign_folder_link_or_file_at_the_path_is_refused_and_left_as_it_was() {
        // A folder with other modes and a forged line
        let (b, dir) = base("foreign");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(FILE_NAME), b"{\"forged\":true}\n").unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
        let before = snapshot(&b);
        assert_eq!(refused(&mut sink(&b, &dir)), "wrong_rights");
        assert_eq!(snapshot(&b), before);
        fs::remove_dir_all(&b).unwrap();
        // A link to a folder that would pass
        let (b, dir) = base("foreign-link");
        let elsewhere = b.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o750)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
        let before = snapshot(&b);
        assert_eq!(refused(&mut sink(&b, &dir)), "link");
        assert_eq!(snapshot(&b), before);
        fs::remove_dir_all(&b).unwrap();
        // A file
        let (b, dir) = base("foreign-file");
        fs::write(&dir, b"a file").unwrap();
        let before = snapshot(&b);
        assert_eq!(refused(&mut sink(&b, &dir)), "not_a_folder");
        assert_eq!(snapshot(&b), before);
        fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn a_folder_swapped_in_while_held_is_refused_and_left_as_it_was() {
        let (b, dir) = base("swap");
        let mut s = sink(&b, &dir);
        s.append(&[line(1, 50)]).unwrap();
        fs::rename(&dir, b.join("stolen")).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        fs::write(dir.join(FILE_NAME), b"{\"forged\":true}\n").unwrap();
        let before = snapshot(&b);
        assert_eq!(refused(&mut s), "folder_replaced");
        // The next look, once due, refuses it for what it is
        s.unusable = Some(("folder_replaced".into(), Instant::now()));
        assert_eq!(refused(&mut s), "wrong_rights");
        assert_eq!(snapshot(&b), before);
        fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn a_file_that_isnt_ours_in_the_folder_is_refused_and_left_as_it_was() {
        let (b, dir) = base("file-links");
        let victim = b.join("victim");
        fs::write(&victim, b"keep\n").unwrap();
        let mut s = sink(&b, &dir);
        s.append(&[line(1, 50)]).unwrap();
        // A second name for the file
        fs::hard_link(dir.join(FILE_NAME), b.join("other-name")).unwrap();
        let before = snapshot(&b);
        assert!(refused(&mut s).starts_with("file_not_ours"));
        assert_eq!(snapshot(&b), before);
        fs::remove_file(b.join("other-name")).unwrap();
        // A symlink in the file's place
        fs::remove_file(dir.join(FILE_NAME)).unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(FILE_NAME)).unwrap();
        let before = snapshot(&b);
        assert!(refused(&mut s).starts_with("file_not_ours"));
        assert_eq!(snapshot(&b), before);
        assert_eq!(fs::read(&victim).unwrap(), b"keep\n");
        fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn an_unusable_folder_is_looked_at_again_later() {
        let (b, dir) = base("retry");
        fs::write(&dir, b"a file").unwrap();
        let mut s = sink(&b, &dir);
        assert_eq!(refused(&mut s), "not_a_folder");
        // An administrator removes it; until the next look the writer
        // doesn't look
        fs::remove_file(&dir).unwrap();
        assert_eq!(refused(&mut s), "not_a_folder");
        s.unusable = Some(("not_a_folder".into(), Instant::now()));
        assert_eq!(s.append(&[line(2, 50)]).unwrap().written, 1);
        assert_eq!(s.unusable, None);
        fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn state_files_are_bounded_private_when_asked_and_a_fifo_never_blocks() {
        let (b, dir) = base("state");
        let folder = Folder::open_trusting(&dir, &b).unwrap();
        let fifo = std::ffi::CString::new(dir.join("x.state").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o640) }, 0);
        let started = Instant::now();
        assert!(folder.read_state("x.state").is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        folder.write_state("y.state", b"hello").unwrap();
        assert_eq!(folder.read_state("y.state").unwrap().unwrap(), b"hello");
        assert_eq!(mode(&dir.join("y.state")), 0o640);
        folder.write_state_mode("k.state", b"key", StateMode::Private).unwrap();
        assert_eq!(mode(&dir.join("k.state")), 0o600);
        assert_eq!(folder.read_state("k.state").unwrap().unwrap(), b"key");
        folder.write_state("z.state", &vec![b'a'; MAX_STATE + 1]).unwrap();
        assert!(folder.read_state("z.state").is_err());
        fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn a_component_is_trusted_only_when_nobody_else_may_write_it() {
        let me = unsafe { libc::geteuid() };
        let st = |uid: u32, gid: u32, mode: u32| {
            let mut s: libc::stat = unsafe { std::mem::zeroed() };
            s.st_uid = uid;
            s.st_gid = gid;
            s.st_mode = (libc::S_IFDIR as u32 | mode) as _;
            s
        };
        assert!(unix::component_ok(&st(0, 0, 0o755)).is_ok());
        assert!(unix::component_ok(&st(me, 0, 0o755)).is_ok());
        assert_eq!(unix::component_ok(&st(0, 0, 0o777)), Err("parent_writable"));
        assert_eq!(unix::component_ok(&st(0, 4242, 0o775)), Err("parent_writable"));
        assert_eq!(unix::component_ok(&st(4242, 0, 0o755)), Err("parent_owner"));
        let mut link = st(0, 0, 0o777);
        link.st_mode = (libc::S_IFLNK as u32 | 0o777) as _;
        assert_eq!(unix::component_ok(&link), Err("parent_link"));
    }
}
