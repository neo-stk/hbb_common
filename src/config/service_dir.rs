//! The Windows service's own folder (L442): `%ProgramData%\<app name>`, which
//! only SYSTEM and Administrators can open. The service's processes run as
//! LocalSystem, whose profile Windows replaces on feature updates, so their
//! config lived in the LocalService profile, which every service running as
//! LOCAL SERVICE can read. The first of the service's processes that needs
//! its config moves it from there.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use super::app_rename::{self, copy_tree, CopyFile};
use crate::log;

/// The folder in `root` that holds the service's config.
const CONFIG: &str = "config";
/// Where a move copies the config to before it renames it to [`CONFIG`].
const MOVING: &str = "config.moving";
/// The file in the service's folder that one move at a time holds open.
#[cfg(windows)]
const MOVE_LOCK: &str = "move.lock";

/// Log lines of the move, kept until the logger runs: the first process of
/// the service moves its config while its logger asks for its log folder.
static NOTES: std::sync::Mutex<Vec<(log::Level, String)>> = std::sync::Mutex::new(Vec::new());

pub(super) fn note(level: log::Level, message: String) {
    if level <= log::max_level() {
        log::log!(level, "{message}");
    } else {
        NOTES
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push((level, message));
    }
}

/// Writes the kept log lines once the logger runs (L487).
pub(super) fn flush_notes() {
    if log::max_level() == log::LevelFilter::Off {
        return;
    }
    let notes = std::mem::take(&mut *NOTES.lock().unwrap_or_else(|err| err.into_inner()));
    for (level, message) in notes {
        log::log!(level, "{message}");
    }
}

/// Whether `config_dir` is a config folder in LocalSystem's profile, the
/// folder the service's processes get from Windows.
pub(super) fn is_system_profile(config_dir: &Path) -> bool {
    config_dir
        .to_string_lossy()
        .to_lowercase()
        .contains("\\system32\\config\\systemprofile\\")
}

/// The service's config folder, for a process of the service whose config
/// was kept in `old_dir` so far. The first call in a process makes
/// `%ProgramData%\<app_name>` a folder only SYSTEM and Administrators can
/// open and moves the config there; when that fails, the service keeps its
/// config in `old_dir` this time. `renamed_from` is the app's old name and
/// its config folder in the LocalService profile, for an app that was
/// renamed ([`carry_renamed`]).
#[cfg(windows)]
pub(super) fn config_dir(
    app_name: &str,
    old_dir: PathBuf,
    renamed_from: Option<(&str, PathBuf)>,
) -> PathBuf {
    static DIRS: std::sync::Mutex<Vec<(String, PathBuf)>> = std::sync::Mutex::new(Vec::new());
    let mut dirs = DIRS.lock().unwrap_or_else(|err| err.into_inner());
    if let Some((_, dir)) = dirs.iter().find(|(name, _)| name == app_name) {
        flush_notes();
        return dir.clone();
    }
    let root = program_data().join(app_name);
    let renamed_from = renamed_from
        .map(|(old_name, old_app_dir)| (old_name, program_data().join(old_name), old_app_dir));
    let dir = match prepare(app_name, &root, &old_dir, renamed_from) {
        Ok(dir) => dir,
        Err(err) => {
            note(
                log::Level::Error,
                format!(
                    "The service keeps its config in {}, {} could not take it: {err}",
                    old_dir.display(),
                    root.display()
                ),
            );
            old_dir
        }
    };
    dirs.push((app_name.to_owned(), dir.clone()));
    flush_notes();
    dir
}

#[cfg(windows)]
fn program_data() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

#[cfg(windows)]
fn prepare(
    app_name: &str,
    root: &Path,
    old_dir: &Path,
    renamed_from: Option<(&str, PathBuf, PathBuf)>,
) -> io::Result<PathBuf> {
    secure::make_root(root)?;
    let lock = lock(root)?;
    if let Some((old_name, old_root, old_app_dir)) = renamed_from {
        match carry_protected(root, old_dir, app_name, old_name, &old_root, &old_app_dir) {
            Ok(true) => note(
                log::Level::Info,
                format!("The service took the config of {old_name}"),
            ),
            Ok(false) => {}
            Err(err) => note(
                log::Level::Error,
                format!("The service could not take the config of {old_name}: {err}"),
            ),
        }
    }
    let moved = move_config(old_dir, root);
    drop(lock);
    // A process still waiting for the lock makes the file again
    fs::remove_file(root.join(MOVE_LOCK)).ok();
    moved
}

/// [`carry_renamed`] with `old_root` as the app made it, a folder of SYSTEM
/// and Administrators, and without it otherwise. It stays open until its
/// config is copied.
#[cfg(windows)]
fn carry_protected(
    root: &Path,
    old_dir: &Path,
    app_name: &str,
    old_name: &str,
    old_root: &Path,
    old_app_dir: &Path,
) -> io::Result<bool> {
    let held = match fs::symlink_metadata(old_root) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        _ => match secure::hold_config(old_root) {
            Ok(held) => Some(held),
            Err(err) => {
                secure::warn_administrators(
                    app_name,
                    format!(
                        "The service does not take the config of {old_name} from {}: {err}",
                        old_root.display()
                    ),
                );
                None
            }
        },
    };
    let old_root = held.as_ref().map(|_| old_root);
    carry_renamed(root, old_dir, app_name, old_name, old_root, old_app_dir)
}

/// Holds `root\move.lock` open without sharing, so one process of the
/// service moves the config at a time.
#[cfg(windows)]
fn lock(root: &Path) -> io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    let path = root.join(MOVE_LOCK);
    for _ in 0..300 {
        match fs::OpenOptions::new()
            .write(true)
            .create(true)
            .share_mode(0)
            .open(&path)
        {
            Err(err) if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            result => return result,
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "another process of the service holds the move lock",
    ))
}

/// For an app that was renamed (config/app_rename.rs): carries the service
/// config of the old app `old_name` over to the app `app_name` before the
/// move. It comes from `old_root\config`, the old app's folder in
/// %ProgramData%, or else from the old app's folder in the LocalService
/// profile, `old_app_dir`, into `old_dir`, which the move takes next. A
/// service that has its config in `root` already takes nothing, unless the
/// one in `old_root` is newer: the old app was installed again since.
pub(super) fn carry_renamed(
    root: &Path,
    old_dir: &Path,
    app_name: &str,
    old_name: &str,
    old_root: Option<&Path>,
    old_app_dir: &Path,
) -> io::Result<bool> {
    if let Some(old_config) = old_root
        .map(|old_root| old_root.join(CONFIG))
        .filter(|old_config| app_rename::has_config(old_config, old_name))
    {
        return app_rename::carry_over(&old_config, &root.join(CONFIG), old_name, app_name);
    }
    if root.join(CONFIG).is_dir() {
        return Ok(false);
    }
    app_rename::carry_over(old_app_dir, old_dir, old_name, app_name)
}

/// Moves the config folder `old_dir` into `root` once and returns the
/// config folder in `root`. The move copies `old_dir` to `root\config.moving`,
/// renames that to `root\config` and then removes `old_dir`, so
/// `root\config` exists only once it holds the whole config. A `root\config`
/// that exists is the service's config already. When the copy fails, the
/// config stays in `old_dir` (Err).
pub(super) fn move_config(old_dir: &Path, root: &Path) -> io::Result<PathBuf> {
    move_config_with(old_dir, root, &|from, to| fs::copy(from, to).map(|_| ()))
}

/// [`move_config`] with `copy` for each file.
fn move_config_with(old_dir: &Path, root: &Path, copy: &CopyFile) -> io::Result<PathBuf> {
    let dir = root.join(CONFIG);
    if dir.is_dir() {
        // A move whose removal of the old folder failed
        remove_old(old_dir);
        return Ok(dir);
    }
    if !old_dir.is_dir() {
        fs::create_dir_all(&dir)?;
        return Ok(dir);
    }
    let moving = root.join(MOVING);
    if moving.exists() {
        fs::remove_dir_all(&moving)?;
    }
    if let Err(err) = copy_tree(old_dir, &moving, copy) {
        fs::remove_dir_all(&moving).ok();
        return Err(err);
    }
    fs::rename(&moving, &dir)?;
    note(
        log::Level::Info,
        format!(
            "Moved the service's config from {} to {}",
            old_dir.display(),
            dir.display()
        ),
    );
    remove_old(old_dir);
    Ok(dir)
}

fn remove_old(old_dir: &Path) {
    if old_dir.exists() {
        if let Err(err) = fs::remove_dir_all(old_dir) {
            note(
                log::Level::Error,
                format!(
                    "The service's old config folder {} stays: {err}",
                    old_dir.display()
                ),
            );
        }
    }
}

#[cfg(windows)]
mod secure {
    use super::*;
    use std::{ffi::OsStr, mem, os::windows::ffi::OsStrExt, ptr};
    use winapi::{
        shared::{
            minwindef::{DWORD, FALSE, LPVOID},
            sddl::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
            winerror::ERROR_SUCCESS,
        },
        um::{
            accctrl::SE_FILE_OBJECT,
            aclapi::GetSecurityInfo,
            fileapi::{
                CreateDirectoryW, CreateFileW, GetFileInformationByHandle,
                BY_HANDLE_FILE_INFORMATION, OPEN_EXISTING,
            },
            handleapi::{CloseHandle, INVALID_HANDLE_VALUE},
            minwinbase::SECURITY_ATTRIBUTES,
            securitybaseapi::{GetAce, GetAclInformation, IsWellKnownSid},
            winbase::{LocalFree, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT},
            winnt::{
                AclSizeInformation, WinBuiltinAdministratorsSid, WinLocalSystemSid,
                ACCESS_ALLOWED_ACE, ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, ACE_HEADER,
                ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
                FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ,
                FILE_SHARE_WRITE, HANDLE, OWNER_SECURITY_INFORMATION, PACL, PSECURITY_DESCRIPTOR,
                PSID, READ_CONTROL,
            },
        },
    };

    /// Full control for SYSTEM and Administrators, inherited by everything
    /// in the folder, and nothing inherited from its parent.
    const SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    /// Makes `root` a folder only SYSTEM and Administrators can open. A
    /// folder or link at that path this did not make (another owner, a DACL
    /// that lets others in, a reparse point) is moved aside first, so
    /// nothing another account put there stays in use.
    pub(super) fn make_root(root: &Path) -> io::Result<()> {
        for _ in 0..3 {
            match fs::symlink_metadata(root) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    match create_protected_dir(root) {
                        Ok(()) => return Ok(()),
                        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                        Err(err) => return Err(err),
                    }
                }
                Err(err) => return Err(err),
                Ok(_) => {
                    if is_protected_dir(root) {
                        return Ok(());
                    }
                    let name = root
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let time = crate::get_time() / 1000;
                    let aside = root.with_file_name(format!("{name}.untrusted-{time}"));
                    let message = format!(
                        "{} is open to other accounts than SYSTEM and Administrators; it moves to {} and the service starts a folder of its own",
                        root.display(),
                        aside.display()
                    );
                    // Not in time: again at the next start
                    let from = root.to_owned();
                    in_time(move || fs::rename(from, aside))?;
                    warn_administrators(&name, message);
                }
            }
        }
        Err(io::Error::other("another account keeps making the folder"))
    }

    /// Writes `message` to the service's log and, for an administrator, to
    /// the Application log.
    pub(super) fn warn_administrators(app_name: &str, message: String) {
        let written =
            crate::platform::windows::write_application_event(app_name, true, 1, &message);
        note(log::Level::Warn, message);
        if !written {
            note(
                log::Level::Error,
                "Could not write that to the Application log".to_owned(),
            );
        }
    }

    /// Opens `root`, its config folder and everything in that, and fails
    /// when one of them is not SYSTEM's and Administrators' alone or is a
    /// link. While the handles are open, nothing in it can be renamed,
    /// removed or replaced.
    pub(super) fn hold_config(root: &Path) -> io::Result<Vec<Handle>> {
        look(root)?;
        let mut tries = 1;
        loop {
            let mut held = Vec::new();
            match hold(root, false, &mut held) {
                // Another program has a file open for a moment
                Err(err) if err.raw_os_error().is_some() && tries < 5 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                done => return done.map(|_| held),
            }
        }
    }

    /// Adds `path` to `held`, and what is in it: of the service's folder
    /// only the config folder, `whole` for everything.
    fn hold(path: &Path, whole: bool, held: &mut Vec<Handle>) -> io::Result<()> {
        let (handle, is_dir) = open_protected(
            path,
            READ_CONTROL | FILE_READ_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )?;
        held.push(handle);
        if !whole {
            let config = path.join(CONFIG);
            return match fs::symlink_metadata(&config) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                _ => hold(&config, true, held),
            };
        }
        if is_dir {
            for entry in fs::read_dir(path)? {
                hold(&entry?.path(), true, held)?;
            }
        }
        Ok(())
    }

    fn wide(path: &Path) -> Vec<u16> {
        OsStr::new(path).encode_wide().chain(Some(0)).collect()
    }

    pub(super) struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Memory Windows allocated with LocalAlloc.
    struct Local(LPVOID);

    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn create_protected_dir(root: &Path) -> io::Result<()> {
        let sddl: Vec<u16> = OsStr::new(SDDL).encode_wide().chain(Some(0)).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1 as DWORD,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 || descriptor.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _descriptor = Local(descriptor);
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: mem::size_of::<SECURITY_ATTRIBUTES>() as DWORD,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: FALSE,
        };
        if unsafe { CreateDirectoryW(wide(root).as_ptr(), &mut attributes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Whether `root` is a folder of SYSTEM or Administrators that lets no
    /// one else in.
    fn is_protected_dir(root: &Path) -> bool {
        look(root).is_ok()
    }

    /// Whether `root` is one, or why not. Shares everything, so a program that
    /// uses the folder does not delay it.
    fn look(root: &Path) -> io::Result<()> {
        if !fs::symlink_metadata(root)?.is_dir() {
            return Err(io::Error::other(format!("{} is not a folder", root.display())));
        }
        let root = root.to_owned();
        in_time(move || {
            let shared = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
            match open_protected(&root, READ_CONTROL, shared)? {
                (_, true) => Ok(()),
                _ => Err(io::Error::other(format!("{} is not a folder", root.display()))),
            }
        })
    }

    /// Runs `step`, which can wait for a program that uses the same file or
    /// folder. The service goes on without it after two seconds.
    fn in_time(step: impl FnOnce() -> io::Result<()> + Send + 'static) -> io::Result<()> {
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(step()));
        result
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
    }

    /// Opens `path`, a file or folder but not a reparse point, owned by
    /// SYSTEM or Administrators, whose DACL lets no one else in, and says
    /// whether it is a folder. Checked through the handle it returns, which
    /// does not follow reparse points.
    fn open_protected(path: &Path, access: DWORD, share: DWORD) -> io::Result<(Handle, bool)> {
        let handle = unsafe {
            CreateFileW(
                wide(path).as_ptr(),
                access,
                share,
                ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let handle = Handle(handle);
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::other(format!("{} is a link", path.display())));
        }
        let mut owner: PSID = ptr::null_mut();
        let mut dacl: PACL = ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle.0,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut descriptor,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let _descriptor = Local(descriptor);
        if !is_system_or_admins(owner) || !dacl_lets_only_system_and_admins_in(dacl) {
            return Err(io::Error::other(format!(
                "{} is open to other accounts than SYSTEM and Administrators",
                path.display()
            )));
        }
        let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        Ok((handle, is_dir))
    }

    fn is_system_or_admins(sid: PSID) -> bool {
        !sid.is_null()
            && unsafe {
                IsWellKnownSid(sid, WinLocalSystemSid) != 0
                    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
            }
    }

    /// No DACL at all lets everyone in.
    fn dacl_lets_only_system_and_admins_in(dacl: PACL) -> bool {
        if dacl.is_null() {
            return false;
        }
        let mut size: ACL_SIZE_INFORMATION = unsafe { mem::zeroed() };
        let ok = unsafe {
            GetAclInformation(
                dacl,
                &mut size as *mut ACL_SIZE_INFORMATION as LPVOID,
                mem::size_of::<ACL_SIZE_INFORMATION>() as DWORD,
                AclSizeInformation,
            )
        };
        if ok == 0 {
            return false;
        }
        (0..size.AceCount).all(|index| {
            let mut ace: LPVOID = ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                return false;
            }
            match unsafe { (*(ace as *const ACE_HEADER)).AceType } {
                ACCESS_ALLOWED_ACE_TYPE => {
                    let sid = unsafe { &(*(ace as *const ACCESS_ALLOWED_ACE)).SidStart }
                        as *const DWORD as PSID;
                    is_system_or_admins(sid)
                }
                ACCESS_DENIED_ACE_TYPE => true,
                _ => false,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::file::tests_dir;

    #[test]
    fn only_the_config_folder_of_localsystem_s_profile_is_the_service_s() {
        assert!(is_system_profile(Path::new(
            r"C:\Windows\System32\config\systemprofile\AppData\Roaming\NeoDesk Client\config"
        )));
        assert!(!is_system_profile(Path::new(
            r"C:\Users\tester\AppData\Roaming\NeoDesk Client\config"
        )));
        assert!(!is_system_profile(Path::new(
            r"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\NeoDesk Client\config"
        )));
    }

    #[test]
    fn the_config_moves_once_with_everything_in_it() {
        let base = tests_dir("move");
        let old = base.join("old").join("config");
        fs::create_dir_all(old.join("peers")).unwrap();
        fs::write(old.join("NeoDesk Client.toml"), b"enc_id = 'x'").unwrap();
        fs::write(old.join("NeoDesk Client_local.toml"), b"token").unwrap();
        fs::write(old.join("peers").join("123.toml"), b"peer").unwrap();
        let root = base.join("root");
        fs::create_dir_all(&root).unwrap();

        let dir = move_config(&old, &root).unwrap();
        assert_eq!(dir, root.join(CONFIG));
        assert_eq!(
            fs::read(dir.join("NeoDesk Client.toml")).unwrap(),
            b"enc_id = 'x'"
        );
        assert_eq!(
            fs::read(dir.join("NeoDesk Client_local.toml")).unwrap(),
            b"token"
        );
        assert_eq!(
            fs::read(dir.join("peers").join("123.toml")).unwrap(),
            b"peer"
        );
        assert!(!old.exists(), "the old folder stayed");
        assert!(!root.join(MOVING).exists());

        // Later starts use the moved config and never move again
        fs::write(dir.join("NeoDesk Client.toml"), b"changed").unwrap();
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("NeoDesk Client.toml"), b"stale").unwrap();
        assert_eq!(move_config(&old, &root).unwrap(), dir);
        assert_eq!(
            fs::read(dir.join("NeoDesk Client.toml")).unwrap(),
            b"changed"
        );
        assert!(!old.exists(), "a stale old folder stayed");
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_fresh_install_gets_an_empty_config_folder() {
        let base = tests_dir("fresh");
        let root = base.join("root");
        fs::create_dir_all(&root).unwrap();
        let dir = move_config(&base.join("missing"), &root).unwrap();
        assert!(dir.is_dir());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn an_unfinished_move_leaves_the_config_where_it_was() {
        let base = tests_dir("unfinished");
        let old = base.join("old");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("NeoDesk Client.toml"), b"enc_id = 'x'").unwrap();
        let root = base.join("root");
        fs::create_dir_all(&root).unwrap();
        // A copy a crash left behind is made again from the old folder
        fs::create_dir_all(root.join(MOVING)).unwrap();
        fs::write(root.join(MOVING).join("partial"), b"").unwrap();

        // A root the move cannot write to keeps the config where it was
        let blocked = base.join("blocked");
        fs::write(&blocked, b"a file, not a folder").unwrap();
        assert!(move_config(&old, &blocked).is_err());
        assert!(old.join("NeoDesk Client.toml").exists());
        assert!(!blocked.join(CONFIG).exists());

        let dir = move_config(&old, &root).unwrap();
        assert!(dir.join("NeoDesk Client.toml").exists());
        assert!(
            !dir.join("partial").exists(),
            "a partial copy went into the config"
        );
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_copy_that_fails_halfway_leaves_the_config_where_it_was() {
        let base = tests_dir("halfway");
        let old = base.join("old");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("NeoDesk Client.toml"), b"enc_id = 'x'").unwrap();
        fs::write(old.join("NeoDesk Client2.toml"), b"options").unwrap();
        let root = base.join("root");
        fs::create_dir_all(&root).unwrap();

        // The copy of one file fails, as on a full disk
        let copy = |from: &Path, to: &Path| {
            if from.ends_with("NeoDesk Client2.toml") {
                Err(io::Error::other("no space left"))
            } else {
                fs::copy(from, to).map(|_| ())
            }
        };
        let moved = move_config_with(&old, &root, &copy);
        assert!(moved.is_err(), "a partial copy became the config");
        assert!(!root.join(CONFIG).exists());
        assert!(!root.join(MOVING).exists());
        assert!(old.join("NeoDesk Client.toml").exists());
        assert!(old.join("NeoDesk Client2.toml").exists());
        fs::remove_dir_all(&base).ok();
    }

    /// The layout of a renamed app's service: %ProgramData%, the LocalService
    /// profile's Roaming folder, and the new app's folder in both.
    struct Renamed {
        base: PathBuf,
        program_data: PathBuf,
        roaming: PathBuf,
    }

    impl Renamed {
        const OLD: &'static str = "NeoDesk Client";
        const NEW: &'static str = "NeoDesk Desktop";

        fn new(name: &str) -> Self {
            let base = tests_dir(name);
            let program_data = base.join("ProgramData");
            let roaming = base.join("LocalService").join("Roaming");
            fs::create_dir_all(program_data.join(Self::NEW)).unwrap();
            fs::create_dir_all(&roaming).unwrap();
            Self {
                base,
                program_data,
                roaming,
            }
        }

        fn write_config(dir: &Path, name: &str, id: &str) {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join(format!("{name}.toml")), id).unwrap();
            fs::write(dir.join(format!("{name}2.toml")), b"options").unwrap();
        }

        fn root(&self) -> PathBuf {
            self.program_data.join(Self::NEW)
        }

        fn old_dir(&self) -> PathBuf {
            self.roaming.join(Self::NEW).join(CONFIG)
        }

        /// What the service's first process does: carry over, then move.
        fn start(&self) -> PathBuf {
            carry_renamed(
                &self.root(),
                &self.old_dir(),
                Self::NEW,
                Self::OLD,
                Some(&self.program_data.join(Self::OLD)),
                &self.roaming.join(Self::OLD).join(CONFIG),
            )
            .unwrap();
            move_config(&self.old_dir(), &self.root()).unwrap()
        }

        fn id(dir: &Path) -> String {
            fs::read_to_string(dir.join(format!("{}.toml", Self::NEW))).unwrap()
        }
    }

    impl Drop for Renamed {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.base).ok();
        }
    }

    #[test]
    fn a_renamed_service_takes_the_config_of_its_old_name_from_program_data() {
        let r = Renamed::new("renamed-pd");
        Renamed::write_config(&r.program_data.join(Renamed::OLD).join(CONFIG), Renamed::OLD, "id-pd");
        let dir = r.start();
        assert_eq!(dir, r.root().join(CONFIG));
        assert_eq!(Renamed::id(&dir), "id-pd");
        assert!(dir.join(format!("{}2.toml", Renamed::NEW)).exists());
        // The old service's folder is left as it is
        assert!(r
            .program_data
            .join(Renamed::OLD)
            .join(CONFIG)
            .join(format!("{}.toml", Renamed::OLD))
            .exists());
        // Started again: nothing comes over the config it has
        fs::write(dir.join(format!("{}.toml", Renamed::NEW)), "changed").unwrap();
        assert_eq!(Renamed::id(&r.start()), "changed");
    }

    #[test]
    fn a_renamed_service_of_a_version_before_l442_takes_the_localservice_config() {
        let r = Renamed::new("renamed-ls");
        Renamed::write_config(&r.roaming.join(Renamed::OLD).join(CONFIG), Renamed::OLD, "id-ls");
        let dir = r.start();
        assert_eq!(dir, r.root().join(CONFIG));
        assert_eq!(Renamed::id(&dir), "id-ls");
        // The move takes the copy out of the LocalService profile again
        assert!(!r.old_dir().exists());
    }

    #[test]
    fn a_renamed_service_with_its_own_config_takes_nothing() {
        let r = Renamed::new("renamed-own");
        Renamed::write_config(&r.root().join(CONFIG), Renamed::NEW, "id-own");
        // The old service's configs are older than its own
        let hour_ago = filetime::FileTime::from_system_time(
            std::time::SystemTime::now() - std::time::Duration::from_secs(3600),
        );
        for dir in [
            r.program_data.join(Renamed::OLD).join(CONFIG),
            r.roaming.join(Renamed::OLD).join(CONFIG),
        ] {
            let id = if dir.starts_with(&r.program_data) { "id-pd" } else { "id-ls" };
            Renamed::write_config(&dir, Renamed::OLD, id);
            for file in ["", "2"] {
                let path = dir.join(format!("{}{file}.toml", Renamed::OLD));
                filetime::set_file_mtime(&path, hour_ago).unwrap();
            }
        }
        assert_eq!(Renamed::id(&r.start()), "id-own");
        assert!(!r.old_dir().exists(), "the LocalService copy was made");
    }

    #[cfg(windows)]
    impl Renamed {
        /// [`Renamed::start`] as `prepare` does it.
        fn start_checked(&self) -> PathBuf {
            carry_protected(
                &self.root(),
                &self.old_dir(),
                Self::NEW,
                Self::OLD,
                &self.program_data.join(Self::OLD),
                &self.roaming.join(Self::OLD).join(CONFIG),
            )
            .unwrap();
            move_config(&self.old_dir(), &self.root()).unwrap()
        }

        fn icacls(path: &Path, args: &[&str]) {
            let done = std::process::Command::new("icacls").arg(path).args(args).output();
            let done = done.unwrap();
            assert!(done.status.success(), "{:?}", done);
        }
    }

    /// Runs without administrator rights too.
    #[cfg(windows)]
    #[test]
    fn a_renamed_service_prefers_the_system_s_config() {
        let r = Renamed::new("renamed-open");
        Renamed::write_config(&r.program_data.join(Renamed::OLD).join(CONFIG), Renamed::OLD, "id-pd");
        Renamed::write_config(&r.roaming.join(Renamed::OLD).join(CONFIG), Renamed::OLD, "id-ls");
        assert_eq!(Renamed::id(&r.start_checked()), "id-ls");
        // The same with a config of its own
        let hour_ago = filetime::FileTime::from_system_time(
            std::time::SystemTime::now() - std::time::Duration::from_secs(3600),
        );
        for file in ["", "2"] {
            let path = r.root().join(CONFIG).join(format!("{}{file}.toml", Renamed::NEW));
            filetime::set_file_mtime(&path, hour_ago).unwrap();
        }
        assert_eq!(Renamed::id(&r.start_checked()), "id-ls");
    }

    /// Needs administrator rights, which CI has: only then does what the
    /// test makes belong to Administrators, as the service's own does.
    #[cfg(windows)]
    #[test]
    fn a_renamed_service_takes_the_config_of_the_system_s_folder() {
        let elevated = std::process::Command::new("net").arg("session").output();
        if !elevated.map_or(false, |done| done.status.success()) {
            eprintln!("skipped: no administrator rights");
            return;
        }
        // The folder as the app made it, then with other rights
        const USERS: &[&str] = &["/grant", "*S-1-5-32-545:(M)"];
        const OWNER: &[&str] = &["/setowner", "*S-1-5-32-545"];
        let peer = r"config\peers\123.toml";
        for (changed, args) in [
            (None, USERS),
            (Some(""), USERS),
            (Some(""), OWNER),
            (Some("config"), USERS),
            (Some(r"config\NeoDesk Client2.toml"), USERS),
            (Some(r"config\NeoDesk Client2.toml"), OWNER),
            (Some(r"config\peers"), USERS),
            (Some(peer), USERS),
        ] {
            let r = Renamed::new("renamed-closed");
            let old = r.program_data.join(Renamed::OLD);
            secure::make_root(&old).unwrap();
            Renamed::write_config(&old.join(CONFIG), Renamed::OLD, "id-pd");
            fs::create_dir(old.join(CONFIG).join("peers")).unwrap();
            fs::write(old.join(peer), b"peer").unwrap();
            Renamed::icacls(&old, &["/setowner", "*S-1-5-32-544", "/T"]);
            Renamed::write_config(&r.roaming.join(Renamed::OLD).join(CONFIG), Renamed::OLD, "id-ls");
            if let Some(changed) = changed {
                Renamed::icacls(&old.join(changed), args);
            }
            let id = Renamed::id(&r.start_checked());
            assert_eq!(id, if changed.is_none() { "id-pd" } else { "id-ls" }, "{changed:?} {args:?}");
        }

        // A config folder that is a link
        let r = Renamed::new("renamed-linked");
        let old = r.program_data.join(Renamed::OLD);
        let elsewhere = r.base.join("elsewhere");
        secure::make_root(&old).unwrap();
        secure::make_root(&elsewhere).unwrap();
        Renamed::write_config(&elsewhere, Renamed::OLD, "id-pd");
        Renamed::write_config(&r.roaming.join(Renamed::OLD).join(CONFIG), Renamed::OLD, "id-ls");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([old.join(CONFIG), elsewhere])
            .output();
        assert!(made.unwrap().status.success());
        assert_eq!(Renamed::id(&r.start_checked()), "id-ls");
    }

    #[cfg(windows)]
    #[test]
    fn the_old_config_stays_in_place_while_it_is_copied() {
        let elevated = std::process::Command::new("net").arg("session").output();
        if !elevated.map_or(false, |done| done.status.success()) {
            eprintln!("skipped: no administrator rights");
            return;
        }
        let r = Renamed::new("renamed-held");
        let old = r.program_data.join(Renamed::OLD);
        let config = old.join(CONFIG);
        secure::make_root(&old).unwrap();
        Renamed::write_config(&config, Renamed::OLD, "id-pd");
        Renamed::icacls(&old, &["/setowner", "*S-1-5-32-544", "/T"]);
        let held = secure::hold_config(&old).unwrap();
        let aside = r.base.join("aside");
        for path in [&old, &config, &config.join("NeoDesk Client.toml")] {
            assert!(fs::rename(path, &aside).is_err(), "{} moved", path.display());
        }
        drop(held);
        fs::rename(&old, &aside).unwrap();
    }

    /// Opens `path` the way a program does that wants to hear before another
    /// one uses it (an oplock), for as long as the file is open.
    #[cfg(windows)]
    fn in_use(path: &Path) -> fs::File {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        #[link(name = "kernel32")]
        extern "system" {
            fn DeviceIoControl(
                file: *mut std::ffi::c_void,
                code: u32,
                input: *const u32,
                input_size: u32,
                output: *mut u32,
                output_size: u32,
                returned: *mut u32,
                overlapped: *mut usize,
            ) -> i32;
        }
        const REQUEST_BATCH: u32 = 0x0009_0008;
        const REQUEST: u32 = 0x0009_0240;
        const PENDING: i32 = 997;
        let folder = path.is_dir();
        // Backup semantics and overlapped; for a folder the right to delete
        let used = fs::OpenOptions::new()
            .access_mode(0x8000_0000 | if folder { 0x0001_0000 } else { 0 })
            .share_mode(7)
            .custom_flags(0x4200_0000)
            .open(path)
            .unwrap();
        // Version 1, 12 bytes; caches reads and the handle; a request
        let input = [0x000C_0001u32, 3, 1];
        // Windows writes to both when the request ends: they stay
        let output = Box::leak(Box::new([0u32; 6]));
        let overlapped = Box::leak(Box::new([0usize; 4]));
        let (code, input_size, output_size) =
            if folder { (REQUEST, 12, 24) } else { (REQUEST_BATCH, 0, 0) };
        let asked = unsafe {
            DeviceIoControl(
                used.as_raw_handle() as _,
                code,
                input.as_ptr(),
                input_size,
                output.as_mut_ptr(),
                output_size,
                std::ptr::null_mut(),
                overlapped.as_mut_ptr(),
            )
        };
        let error = io::Error::last_os_error().raw_os_error();
        assert!(asked == 0 && error == Some(PENDING), "{:?}", error);
        used
    }

    /// What `start` gives within five seconds while `path` is in use.
    #[cfg(windows)]
    fn while_in_use<T: Send>(path: &Path, start: impl FnOnce() -> T + Send) -> Option<T> {
        let used = in_use(path);
        let (done, started) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(move || done.send(start()).ok());
            let result = started.recv_timeout(std::time::Duration::from_secs(5)).ok();
            drop(used);
            result
        })
    }

    /// Runs without administrator rights too.
    #[cfg(windows)]
    #[test]
    fn a_renamed_service_starts_at_once_while_a_program_uses_the_old_folder() {
        for folder in [true, false] {
            let r = Renamed::new("renamed-used");
            let old = r.program_data.join(Renamed::OLD);
            if folder {
                Renamed::write_config(&old.join(CONFIG), Renamed::OLD, "id-pd");
            } else {
                fs::write(&old, b"a file").unwrap();
            }
            Renamed::write_config(&r.roaming.join(Renamed::OLD).join(CONFIG), Renamed::OLD, "id-ls");
            let id = while_in_use(&old, || Renamed::id(&r.start_checked()));
            assert_eq!(id.as_deref(), Some("id-ls"), "folder: {folder}");
        }
    }

    /// Runs without administrator rights too.
    #[cfg(windows)]
    #[test]
    fn the_service_goes_on_while_a_program_uses_its_folder() {
        for folder in [true, false] {
            let base = tests_dir("root-used");
            let root = base.join("root");
            if folder {
                fs::create_dir(&root).unwrap();
            } else {
                fs::write(&root, b"a file").unwrap();
            }
            let made = while_in_use(&root, || secure::make_root(&root).map_err(|err| err.kind()));
            assert_eq!(made, Some(Err(io::ErrorKind::TimedOut)), "folder: {folder}");
            fs::remove_dir_all(&base).ok();
        }
    }

    #[cfg(unix)]
    #[test]
    fn links_in_the_old_folder_are_not_followed() {
        let base = tests_dir("links");
        let old = base.join("old");
        fs::create_dir_all(&old).unwrap();
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret"), b"not the service's").unwrap();
        std::os::unix::fs::symlink(&outside, old.join("link")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), old.join("file-link")).unwrap();
        let root = base.join("root");
        fs::create_dir_all(&root).unwrap();
        let dir = move_config(&old, &root).unwrap();
        assert!(!dir.join("link").exists());
        assert!(!dir.join("file-link").exists());
        assert!(
            outside.join("secret").exists(),
            "the move removed a file it linked to"
        );
        fs::remove_dir_all(&base).ok();
    }
}
