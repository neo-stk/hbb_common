//! The apps' names before 2026-11-29: NeoDesk Desktop was NeoDesk Client and
//! NeoDesk Companion was NeoDesk Support Agent. The config folder and the
//! files in it are named after the app, so the first process of a renamed
//! app carries the old app's config over before it reads its own: the
//! computer keeps its ID, key pair, server and settings.
//!
//! - The old folder is copied, not moved, and left as it is: an older
//!   version started again still finds its config.
//! - A folder of the new name that holds a config already is the app's
//!   config: nothing is carried over and the old one is not read again,
//!   unless the old app changed its config after the new one last did (a
//!   new app that was removed again left its folder, and the old app ran
//!   since). The copy keeps the files' times, so a carried config is never
//!   older than the one it came from.
//! - The copy goes to a folder next to the new one and becomes the new
//!   folder in one rename, so a config of the new name is always whole.
//! - One process at a time carries over: processes of the same app that
//!   start together (window, tray, server, service) wait for each other.

use std::{
    ffi::{OsStr, OsString},
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

/// (new name, old name) of each renamed app.
pub const RENAMED_APPS: &[(&str, &str)] = &[
    ("NeoDesk Desktop", "NeoDesk Client"),
    ("NeoDesk Companion", "NeoDesk Support Agent"),
];

/// The name the app `app_name` had before the rename, None for an app that
/// kept its name (a branded build, quick support, RustDesk).
pub fn old_app_name(app_name: &str) -> Option<&'static str> {
    RENAMED_APPS
        .iter()
        .find(|(new, _)| *new == app_name)
        .map(|(_, old)| *old)
}

/// The app's name after the rename for an old name, None for any other.
pub fn new_app_name(old_name: &str) -> Option<&'static str> {
    RENAMED_APPS
        .iter()
        .find(|(_, old)| *old == old_name)
        .map(|(new, _)| *new)
}

/// Whether `dir` holds the config of the app `name`: its `<name>.toml`.
pub fn has_config(dir: &Path, name: &str) -> bool {
    dir.join(format!("{name}.toml")).is_file()
}

/// When the app `name` last changed its config in `dir`: the newer of
/// `<name>.toml` (ID, key) and `<name>2.toml` (settings).
fn config_time(dir: &Path, name: &str) -> Option<std::time::SystemTime> {
    [format!("{name}.toml"), format!("{name}2.toml")]
        .iter()
        .filter_map(|file| fs::metadata(dir.join(file)).and_then(|m| m.modified()).ok())
        .max()
}

/// Whether the config of the old name is to be carried over: there is one,
/// and the new folder has none or an older one.
fn takes_old_config(old_dir: &Path, new_dir: &Path, old_name: &str, new_name: &str) -> bool {
    if !has_config(old_dir, old_name) {
        return false;
    }
    if !has_config(new_dir, new_name) {
        return true;
    }
    match (config_time(old_dir, old_name), config_time(new_dir, new_name)) {
        (Some(old), Some(new)) => old > new,
        _ => false,
    }
}

/// The name of a file of the app `old_name` for the app `new_name`: a name
/// that starts with the old app name (`<old>.toml`, `<old>2.toml`,
/// `<old>_local.toml`, `<old>_ab` and so on) starts with the new one.
pub fn renamed_file_name(name: &str, old_name: &str, new_name: &str) -> String {
    match name.strip_prefix(old_name) {
        Some(rest) => format!("{new_name}{rest}"),
        None => name.to_owned(),
    }
}

/// Carries the config folder `old_dir` of the app `old_name` over to
/// `new_dir` for the app `new_name`, when `new_dir` has no config and
/// `old_dir` has one. True when it carried it over.
pub fn carry_over(
    old_dir: &Path,
    new_dir: &Path,
    old_name: &str,
    new_name: &str,
) -> io::Result<bool> {
    carry_over_with(old_dir, new_dir, old_name, new_name, &|from, to| {
        fs::copy(from, to).map(|_| ())
    })
}

pub(super) type CopyFile = dyn Fn(&Path, &Path) -> io::Result<()>;

/// [`carry_over`] with `copy` for each file.
pub(super) fn carry_over_with(
    old_dir: &Path,
    new_dir: &Path,
    old_name: &str,
    new_name: &str,
    copy: &CopyFile,
) -> io::Result<bool> {
    if !takes_old_config(old_dir, new_dir, old_name, new_name) {
        return Ok(false);
    }
    let parent = new_dir
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent folder"))?;
    fs::create_dir_all(parent)?;
    let base = new_dir
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lock_path = parent.join(format!(".{base}.carry.lock"));
    let _lock = Lock::take(&lock_path)?;
    let staging = parent.join(format!(".{base}.carrying"));
    let mut tries = 1;
    let done = loop {
        // Another process may have carried it over while this one waited
        if !takes_old_config(old_dir, new_dir, old_name, new_name) {
            break Ok(false);
        }
        match carry_over_locked(old_dir, new_dir, &staging, old_name, new_name, copy) {
            // Without its config the app makes a new ID, which then stays:
            // a file another program holds open for a moment is tried again
            Err(_) if tries < COPY_TRIES => {
                tries += 1;
                std::thread::sleep(COPY_WAIT);
            }
            done => break done.map(|_| true),
        }
    };
    if done.is_ok() {
        // No process that still waits for it copies anything now
        fs::remove_file(&lock_path).ok();
    }
    done
}

/// How often a copy that fails is made before the app goes on without it.
const COPY_TRIES: usize = 5;
const COPY_WAIT: Duration = Duration::from_millis(200);

/// Copies the old config to `staging` and puts it in the place of `new_dir`.
fn carry_over_locked(
    old_dir: &Path,
    new_dir: &Path,
    staging: &Path,
    old_name: &str,
    new_name: &str,
    copy: &CopyFile,
) -> io::Result<()> {
    if staging.exists() {
        // A copy a crash left behind
        fs::remove_dir_all(staging)?;
    }
    let done = copy_renamed(old_dir, staging, old_name, new_name, copy).and_then(|_| {
        if new_dir.exists() {
            merge(staging, new_dir, new_name)
        } else {
            fs::rename(staging, new_dir)
        }
    });
    if done.is_err() {
        fs::remove_dir_all(staging).ok();
    }
    done
}

/// Moves what `staging` holds into the folder `new_dir`, which exists
/// without a config or with an older one, in place of what it has; the
/// config file goes last. When a step fails, `new_dir` gets back what it had.
fn merge(staging: &Path, new_dir: &Path, new_name: &str) -> io::Result<()> {
    let replaced = staging.with_extension("replaced");
    match fs::symlink_metadata(&replaced) {
        Ok(meta) if meta.is_dir() => put_back(&replaced, new_dir)?,
        // Never through a link
        Ok(_) => fs::remove_dir_all(&replaced)?,
        Err(_) => {}
    }
    if !replaced.exists() {
        fs::create_dir(&replaced)?;
    }
    let mut moved = Vec::new();
    let done = move_in(staging, new_dir, &replaced, new_name, &mut moved);
    if done.is_ok() {
        fs::remove_dir_all(staging).ok();
        fs::remove_dir_all(&replaced).ok();
    } else {
        for (name, aside) in &moved {
            let target = new_dir.join(name);
            fs::rename(&target, staging.join(name)).ok();
            fs::rename(aside, &target).ok();
        }
        // Stays when something in it couldn't go back
        fs::remove_dir(&replaced).ok();
    }
    done
}

/// Moves what a failed merge had to leave in `replaced` back to `new_dir`. It
/// can be the only copy: what `new_dir` has under the same name leaves it there.
fn put_back(replaced: &Path, new_dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(replaced)? {
        let entry = entry?;
        let target = new_dir.join(entry.file_name());
        if fs::symlink_metadata(&target).is_err() {
            fs::rename(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// A path for `name` in `replaced` that nothing has yet.
fn free_path(replaced: &Path, name: &OsStr) -> PathBuf {
    let mut path = replaced.join(name);
    let mut n = 1;
    while fs::symlink_metadata(&path).is_ok() {
        path = replaced.join(format!("{}.{n}", name.to_string_lossy()));
        n += 1;
    }
    path
}

/// The moves of [`merge`]: what `new_dir` had goes to `replaced`, and the
/// names it touched to `moved`, each with its path in `replaced`.
fn move_in(
    staging: &Path,
    new_dir: &Path,
    replaced: &Path,
    new_name: &str,
    moved: &mut Vec<(OsString, PathBuf)>,
) -> io::Result<()> {
    let config = format!("{new_name}.toml");
    for entry in fs::read_dir(staging)? {
        let name = entry?.file_name();
        if name.to_string_lossy() == config {
            continue;
        }
        let target = new_dir.join(&name);
        let aside = free_path(replaced, &name);
        if fs::symlink_metadata(&target).is_ok() {
            fs::rename(&target, &aside)?;
        }
        moved.push((name.clone(), aside));
        fs::rename(staging.join(&name), &target)?;
    }
    fs::rename(staging.join(&config), new_dir.join(&config))
}

/// Copies `from` to the new folder `to`, the files at its top named for the
/// new app, leaving out links.
fn copy_renamed(
    from: &Path,
    to: &Path,
    old_name: &str,
    new_name: &str,
    copy: &CopyFile,
) -> io::Result<()> {
    fs::create_dir(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if file_type.is_dir() {
            copy_tree(&entry.path(), &to.join(&name), copy)?;
        } else if file_type.is_file() {
            copy(
                &entry.path(),
                &to.join(renamed_file_name(&name, old_name, new_name)),
            )?;
        }
    }
    Ok(())
}

/// Copies the files and folders in `from` to the new folder `to` with
/// `copy`, leaving out links.
pub(super) fn copy_tree(from: &Path, to: &Path, copy: &CopyFile) -> io::Result<()> {
    fs::create_dir(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let target = to.join(entry.file_name());
        if file_type.is_dir() {
            copy_tree(&entry.path(), &target, copy)?;
        } else if file_type.is_file() {
            copy(&entry.path(), &target)?;
        }
    }
    Ok(())
}

/// A file only one process at a time can lock: the lock of a carry-over. The
/// system lets go of it when its process ends, also in a crash.
struct Lock(fs::File);

impl Lock {
    const WAIT: Duration = Duration::from_millis(100);
    const TRIES: usize = 300;

    fn take(path: &Path) -> io::Result<Self> {
        // The lock of an earlier version is a folder, which a crash leaves behind
        fs::remove_dir(path).ok();
        let mut open = fs::OpenOptions::new();
        #[cfg(unix)]
        {
            // As root in a person's folder: never through a link of theirs
            use std::os::unix::fs::OpenOptionsExt;
            open.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = open
            .write(true)
            .create(true)
            .open(path)
            // One that root left in the person's folder
            .or_else(|_| open.read(true).write(false).create(false).open(path))?;
        for _ in 0..Self::TRIES {
            match file.try_lock() {
                // A disk without locks doesn't keep the app from its config
                Ok(()) | Err(fs::TryLockError::Error(_)) => return Ok(Self(file)),
                Err(fs::TryLockError::WouldBlock) => std::thread::sleep(Self::WAIT),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "another process keeps carrying the config over",
        ))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        self.0.unlock().ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "NeoDesk Client";
    const NEW: &str = "NeoDesk Desktop";

    fn temp_base(name: &str) -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("neodesk-app-rename-{name}-{}", std::process::id()));
        fs::remove_dir_all(&base).ok();
        fs::create_dir_all(&base).unwrap();
        base
    }

    /// An old app's config folder with ID and key, settings, peers and the
    /// other files named after the app.
    fn old_config(base: &Path) -> PathBuf {
        let old = base.join(OLD).join("config");
        fs::create_dir_all(old.join("peers")).unwrap();
        fs::write(
            old.join(format!("{OLD}.toml")),
            b"enc_id = 'id'\nkey_pair = 'kp'",
        )
        .unwrap();
        fs::write(
            old.join(format!("{OLD}2.toml")),
            b"custom-rendezvous-server = 'srv'",
        )
        .unwrap();
        fs::write(old.join(format!("{OLD}_local.toml")), b"local").unwrap();
        fs::write(old.join(format!("{OLD}_ab")), b"ab").unwrap();
        fs::write(old.join("peers").join(format!("{OLD} peer.toml")), b"peer").unwrap();
        old
    }

    #[test]
    fn only_the_renamed_apps_have_an_old_name() {
        assert_eq!(old_app_name("NeoDesk Desktop"), Some("NeoDesk Client"));
        assert_eq!(
            old_app_name("NeoDesk Companion"),
            Some("NeoDesk Support Agent")
        );
        assert_eq!(
            new_app_name("NeoDesk Support Agent"),
            Some("NeoDesk Companion")
        );
        assert_eq!(old_app_name("NeoDesk Client"), None);
        assert_eq!(old_app_name("NeoDesk Quick Support"), None);
        assert_eq!(old_app_name("Acme Remote"), None);
    }

    #[test]
    fn the_config_of_the_old_name_comes_over_whole() {
        let base = temp_base("whole");
        let old = old_config(&base);
        let new = base.join(NEW).join("config");

        assert!(carry_over(&old, &new, OLD, NEW).unwrap());
        assert_eq!(
            fs::read(new.join(format!("{NEW}.toml"))).unwrap(),
            b"enc_id = 'id'\nkey_pair = 'kp'"
        );
        assert_eq!(
            fs::read(new.join(format!("{NEW}2.toml"))).unwrap(),
            b"custom-rendezvous-server = 'srv'"
        );
        assert_eq!(
            fs::read(new.join(format!("{NEW}_local.toml"))).unwrap(),
            b"local"
        );
        assert_eq!(fs::read(new.join(format!("{NEW}_ab"))).unwrap(), b"ab");
        // Files in folders keep their names
        assert_eq!(
            fs::read(new.join("peers").join(format!("{OLD} peer.toml"))).unwrap(),
            b"peer"
        );
        assert!(!new.join(format!("{OLD}.toml")).exists());
        // The old folder stays as it was, for an older version
        assert!(old.join(format!("{OLD}.toml")).exists());
        assert!(!base.join(NEW).join(".config.carrying").exists());
        assert!(!base.join(NEW).join(".config.carry.lock").exists());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_second_run_changes_nothing() {
        let base = temp_base("twice");
        let old = old_config(&base);
        let new = base.join(NEW).join("config");
        assert!(carry_over(&old, &new, OLD, NEW).unwrap());
        // The copy keeps the times: started again at once, nothing comes over
        assert!(!carry_over(&old, &new, OLD, NEW).unwrap());
        // The app changed its settings since
        fs::write(new.join(format!("{NEW}2.toml")), b"changed").unwrap();
        assert!(!carry_over(&old, &new, OLD, NEW).unwrap());
        assert_eq!(
            fs::read(new.join(format!("{NEW}2.toml"))).unwrap(),
            b"changed"
        );
        fs::remove_dir_all(&base).ok();
    }

    /// Sets the modification time of `path` to `secs_ago` seconds ago.
    fn age(path: &Path, secs_ago: u64) {
        let time = std::time::SystemTime::now() - Duration::from_secs(secs_ago);
        filetime::set_file_mtime(path, filetime::FileTime::from_system_time(time)).unwrap();
    }

    #[test]
    fn an_old_config_changed_after_the_new_one_comes_over_again() {
        // A NeoDesk Desktop that was removed left its folder; NeoDesk Client
        // ran since and changed a setting (B's exe update run, 04:00)
        let base = temp_base("newer-old");
        let old = old_config(&base);
        let new = base.join(NEW).join("config");
        fs::create_dir_all(&new).unwrap();
        for (file, text) in [("", "enc_id = 'id'"), ("2", "rename-test-marker = 'kept'")] {
            let path = new.join(format!("{NEW}{file}.toml"));
            fs::write(&path, text).unwrap();
            age(&path, 3600);
        }
        fs::write(
            old.join(format!("{OLD}2.toml")),
            b"rename-test-marker = 'exe-kept'",
        )
        .unwrap();
        assert!(carry_over(&old, &new, OLD, NEW).unwrap());
        assert_eq!(
            fs::read(new.join(format!("{NEW}2.toml"))).unwrap(),
            b"rename-test-marker = 'exe-kept'"
        );
        assert_eq!(
            fs::read(new.join(format!("{NEW}.toml"))).unwrap(),
            b"enc_id = 'id'\nkey_pair = 'kp'"
        );
        assert!(!base.join(NEW).join(".config.carrying").exists());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_config_of_the_new_name_wins() {
        let base = temp_base("both");
        let old = old_config(&base);
        for file in ["", "2"] {
            age(&old.join(format!("{OLD}{file}.toml")), 3600);
        }
        let new = base.join(NEW).join("config");
        fs::create_dir_all(&new).unwrap();
        fs::write(new.join(format!("{NEW}.toml")), b"enc_id = 'new'").unwrap();
        assert!(!carry_over(&old, &new, OLD, NEW).unwrap());
        assert_eq!(
            fs::read(new.join(format!("{NEW}.toml"))).unwrap(),
            b"enc_id = 'new'"
        );
        assert!(
            !new.join(format!("{NEW}2.toml")).exists(),
            "the old settings came in"
        );
        // The old one is left alone
        assert_eq!(
            fs::read(old.join(format!("{OLD}.toml"))).unwrap(),
            b"enc_id = 'id'\nkey_pair = 'kp'"
        );
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn nothing_to_carry_without_an_old_config() {
        let base = temp_base("fresh");
        let new = base.join(NEW).join("config");
        assert!(!carry_over(&base.join(OLD).join("config"), &new, OLD, NEW).unwrap());
        assert!(!new.exists());
        // A folder without the app's config file is not a config
        let old = base.join(OLD).join("config");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("log.txt"), b"x").unwrap();
        assert!(!carry_over(&old, &new, OLD, NEW).unwrap());
        assert!(!new.exists());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_folder_of_the_new_name_without_config_takes_the_old_one() {
        let base = temp_base("empty-new");
        let old = old_config(&base);
        let new = base.join(NEW).join("config");
        fs::create_dir_all(new.join("peers")).unwrap();
        fs::write(new.join(format!("{NEW}2.toml")), b"written before").unwrap();
        fs::write(new.join("icons"), b"kept").unwrap();
        assert!(carry_over(&old, &new, OLD, NEW).unwrap());
        assert_eq!(
            fs::read(new.join(format!("{NEW}.toml"))).unwrap(),
            b"enc_id = 'id'\nkey_pair = 'kp'"
        );
        assert_eq!(
            fs::read(new.join(format!("{NEW}2.toml"))).unwrap(),
            b"custom-rendezvous-server = 'srv'"
        );
        assert!(new.join("peers").join(format!("{OLD} peer.toml")).exists());
        assert_eq!(fs::read(new.join("icons")).unwrap(), b"kept");
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_folder_the_old_config_cant_go_into_whole_stays_as_it_was() {
        let base = temp_base("merge-fails");
        let old = old_config(&base);
        let new = base.join(NEW).join("config");
        fs::create_dir_all(new.join("peers")).unwrap();
        fs::write(new.join("peers").join("mine.toml"), b"mine").unwrap();
        fs::write(new.join(format!("{NEW}2.toml")), b"written before").unwrap();
        // The config file, which goes last, can't take the place of a folder
        fs::create_dir(new.join(format!("{NEW}.toml"))).unwrap();
        assert!(carry_over(&old, &new, OLD, NEW).is_err());
        assert_eq!(
            fs::read(new.join(format!("{NEW}2.toml"))).unwrap(),
            b"written before"
        );
        assert_eq!(fs::read(new.join("peers").join("mine.toml")).unwrap(), b"mine");
        assert!(!new.join(format!("{NEW}_local.toml")).exists());
        assert!(!base.join(NEW).join(".config.replaced").exists());
        // The next start carries it over
        fs::remove_dir(new.join(format!("{NEW}.toml"))).unwrap();
        assert!(carry_over(&old, &new, OLD, NEW).unwrap());
        assert!(!base.join(NEW).join(".config.replaced").exists());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn what_a_failed_merge_left_aside_is_not_lost() {
        let base = temp_base("left-aside");
        let old = old_config(&base);
        let new = base.join(NEW).join("config");
        let left = base.join(NEW).join(".config.replaced");
        fs::create_dir_all(left.join("peers")).unwrap();
        fs::write(left.join("peers").join("mine.toml"), b"mine").unwrap();
        fs::write(left.join(format!("{NEW}2.toml")), b"mine").unwrap();
        // The config file, which goes last, can't take the place of a folder
        fs::create_dir_all(new.join(format!("{NEW}.toml"))).unwrap();
        fs::write(new.join(format!("{NEW}2.toml")), b"written since").unwrap();
        assert!(carry_over(&old, &new, OLD, NEW).is_err());
        assert_eq!(fs::read(new.join("peers").join("mine.toml")).unwrap(), b"mine");
        // Both have settings: both stay
        assert_eq!(fs::read(left.join(format!("{NEW}2.toml"))).unwrap(), b"mine");
        assert_eq!(
            fs::read(new.join(format!("{NEW}2.toml"))).unwrap(),
            b"written since"
        );
        // Gone once the old config is in
        fs::remove_dir(new.join(format!("{NEW}.toml"))).unwrap();
        assert!(carry_over(&old, &new, OLD, NEW).unwrap());
        assert!(!left.exists());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_copy_that_fails_halfway_leaves_no_config() {
        let base = temp_base("halfway");
        let old = old_config(&base);
        let new = base.join(NEW).join("config");
        let copy = |from: &Path, to: &Path| {
            if from.ends_with(format!("{OLD}2.toml")) {
                Err(io::Error::new(io::ErrorKind::Other, "no space left"))
            } else {
                fs::copy(from, to).map(|_| ())
            }
        };
        assert!(carry_over_with(&old, &new, OLD, NEW, &copy).is_err());
        assert!(!new.exists(), "a partial copy became the config");
        assert!(!base.join(NEW).join(".config.carrying").exists());
        // The next start carries it over
        assert!(carry_over(&old, &new, OLD, NEW).unwrap());
        assert!(new.join(format!("{NEW}2.toml")).exists());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn processes_that_start_together_carry_over_once() {
        let base = temp_base("together");
        let old = old_config(&base);
        let new = base.join(NEW).join("config");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let copies = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (old, new, barrier, copies) =
                    (old.clone(), new.clone(), barrier.clone(), copies.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    let copy = |from: &Path, to: &Path| {
                        std::thread::sleep(Duration::from_millis(20));
                        fs::copy(from, to).map(|_| ())
                    };
                    let carried = carry_over_with(&old, &new, OLD, NEW, &copy).unwrap();
                    if carried {
                        copies.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    // Every process sees the whole config once it returns
                    assert!(has_config(&new, NEW));
                    assert!(new.join(format!("{NEW}2.toml")).exists());
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(copies.load(std::sync::atomic::Ordering::SeqCst), 1);
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_lock_a_crash_left_behind_does_not_block() {
        for folder in [false, true] {
            let base = temp_base("left-lock");
            let old = old_config(&base);
            let new = base.join(NEW).join("config");
            let lock = base.join(NEW).join(".config.carry.lock");
            fs::create_dir_all(base.join(NEW)).unwrap();
            if folder {
                fs::create_dir(&lock).unwrap();
            } else {
                fs::write(&lock, b"").unwrap();
            }
            let start = std::time::Instant::now();
            assert!(carry_over(&old, &new, OLD, NEW).unwrap());
            assert!(start.elapsed() < Duration::from_secs(10));
            assert!(!lock.exists());
            fs::remove_dir_all(&base).ok();
        }
    }

    #[test]
    fn a_copy_that_fails_once_is_made_again() {
        let base = temp_base("once");
        let old = old_config(&base);
        let new = base.join(NEW).join("config");
        let failed = std::cell::Cell::new(false);
        let copy = move |from: &Path, to: &Path| {
            if failed.replace(true) {
                fs::copy(from, to).map(|_| ())
            } else {
                Err(io::Error::new(io::ErrorKind::Other, "in use"))
            }
        };
        assert!(carry_over_with(&old, &new, OLD, NEW, &copy).unwrap());
        assert!(has_config(&new, NEW));
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn file_names_follow_the_app() {
        assert_eq!(
            renamed_file_name("NeoDesk Client.toml", OLD, NEW),
            "NeoDesk Desktop.toml"
        );
        assert_eq!(
            renamed_file_name("NeoDesk Client_sequence", OLD, NEW),
            "NeoDesk Desktop_sequence"
        );
        assert_eq!(renamed_file_name("peers", OLD, NEW), "peers");
        assert_eq!(
            renamed_file_name(
                "NeoDesk Support Agent2.toml",
                "NeoDesk Support Agent",
                "NeoDesk Companion"
            ),
            "NeoDesk Companion2.toml"
        );
    }
}
