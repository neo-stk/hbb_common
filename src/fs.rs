#[cfg(windows)]
use std::os::windows::prelude::*;
use std::{
    fmt::{Debug, Display},
    io::Cursor,
    path::{Path, PathBuf},
    sync::atomic::{AtomicI32, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use serde_derive::{Deserialize, Serialize};
use serde_json::json;
use tokio::{
    fs::{File, OpenOptions},
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufStream as TokioBufStream},
};

use crate::{anyhow::anyhow, bail, get_version_number, message_proto::*, ResultType, Stream};
// https://doc.rust-lang.org/std/os/windows/fs/trait.MetadataExt.html
use crate::{
    compress::{compress, decompress},
    config::Config,
};

mod content_check;
pub use content_check::WriteCheck;

static NEXT_JOB_ID: AtomicI32 = AtomicI32::new(1);

pub fn get_next_job_id() -> i32 {
    NEXT_JOB_ID.fetch_add(1, Ordering::SeqCst)
}

pub fn update_next_job_id(id: i32) {
    NEXT_JOB_ID.store(id, Ordering::SeqCst);
}

pub fn read_dir(path: &Path, include_hidden: bool) -> ResultType<FileDirectory> {
    let mut dir = FileDirectory {
        path: get_string(path),
        ..Default::default()
    };
    #[cfg(windows)]
    if "/" == &get_string(path) {
        let drives = unsafe { winapi::um::fileapi::GetLogicalDrives() };
        for i in 0..32 {
            if drives & (1 << i) != 0 {
                let name = format!(
                    "{}:",
                    std::char::from_u32('A' as u32 + i as u32).unwrap_or('A')
                );
                dir.entries.push(FileEntry {
                    name,
                    entry_type: FileType::DirDrive.into(),
                    ..Default::default()
                });
            }
        }
        return Ok(dir);
    }
    for entry in path.read_dir()?.flatten() {
        let p = entry.path();
        let name = p
            .file_name()
            .map(|p| p.to_str().unwrap_or(""))
            .unwrap_or("")
            .to_owned();
        if name.is_empty() {
            continue;
        }
        let mut is_hidden = false;
        let meta;
        if let Ok(tmp) = std::fs::symlink_metadata(&p) {
            meta = tmp;
        } else {
            continue;
        }
        // docs.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants
        #[cfg(windows)]
        if meta.file_attributes() & 0x2 != 0 {
            is_hidden = true;
        }
        #[cfg(not(windows))]
        if name.find('.').unwrap_or(usize::MAX) == 0 {
            is_hidden = true;
        }
        if is_hidden && !include_hidden {
            continue;
        }
        let (entry_type, size) = {
            if p.is_dir() {
                if meta.file_type().is_symlink() {
                    (FileType::DirLink.into(), 0)
                } else {
                    (FileType::Dir.into(), 0)
                }
            } else if meta.file_type().is_symlink() {
                (FileType::FileLink.into(), 0)
            } else {
                (FileType::File.into(), meta.len())
            }
        };
        let modified_time = meta
            .modified()
            .map(|x| {
                x.duration_since(std::time::SystemTime::UNIX_EPOCH)
                    .map(|x| x.as_secs())
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        dir.entries.push(FileEntry {
            name: get_file_name(&p),
            entry_type,
            is_hidden,
            size,
            modified_time,
            ..Default::default()
        });
    }
    Ok(dir)
}

#[inline]
pub fn get_file_name(p: &Path) -> String {
    p.file_name()
        .map(|p| p.to_str().unwrap_or(""))
        .unwrap_or("")
        .to_owned()
}

#[inline]
pub fn get_string(path: &Path) -> String {
    path.to_str().unwrap_or("").to_owned()
}

#[inline]
pub fn get_path(path: &str) -> PathBuf {
    Path::new(path).to_path_buf()
}

#[inline]
pub fn get_home_as_string() -> String {
    get_string(&Config::get_home())
}

fn read_dir_recursive(
    path: &Path,
    prefix: &Path,
    include_hidden: bool,
) -> ResultType<Vec<FileEntry>> {
    let mut files = Vec::new();
    if path.is_dir() {
        // to-do: symbol link handling, cp the link rather than the content
        // to-do: file mode, for unix
        let fd = read_dir(path, include_hidden)?;
        for entry in fd.entries.iter() {
            match entry.entry_type.enum_value() {
                Ok(FileType::File) => {
                    let mut entry = entry.clone();
                    entry.name = get_string(&prefix.join(entry.name));
                    files.push(entry);
                }
                Ok(FileType::Dir) => {
                    if let Ok(mut tmp) = read_dir_recursive(
                        &path.join(&entry.name),
                        &prefix.join(&entry.name),
                        include_hidden,
                    ) {
                        for entry in tmp.drain(0..) {
                            files.push(entry);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(files)
    } else if path.is_file() {
        let (size, modified_time) = if let Ok(meta) = std::fs::metadata(path) {
            (
                meta.len(),
                meta.modified()
                    .map(|x| {
                        x.duration_since(std::time::SystemTime::UNIX_EPOCH)
                            .map(|x| x.as_secs())
                            .unwrap_or(0)
                    })
                    .unwrap_or(0),
            )
        } else {
            (0, 0)
        };
        files.push(FileEntry {
            entry_type: FileType::File.into(),
            size,
            modified_time,
            ..Default::default()
        });
        Ok(files)
    } else {
        bail!("Not exists");
    }
}

// Like OpenSSH sftp, copy only regular files: opening a FIFO blocks until a writer
// appears, and a socket cannot be opened at all.
#[cfg(unix)]
fn is_special_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).map_or(false, |meta| !meta.file_type().is_file())
}

#[cfg(not(unix))]
fn is_special_file(_path: &Path) -> bool {
    false
}

pub fn get_recursive_files(path: &str, include_hidden: bool) -> ResultType<Vec<FileEntry>> {
    read_dir_recursive(&get_path(path), &get_path(""), include_hidden)
}

fn read_empty_dirs_recursive(
    path: &Path,
    prefix: &Path,
    include_hidden: bool,
) -> ResultType<Vec<FileDirectory>> {
    let mut dirs = Vec::new();
    if path.is_dir() {
        // to-do: symbol link handling, cp the link rather than the content
        // to-do: file mode, for unix
        let mut fd = read_dir(path, include_hidden)?;
        // Links are skipped by the file transfer, so they cannot populate a folder.
        if fd.entries.iter().all(|entry| {
            matches!(
                entry.entry_type.enum_value(),
                Ok(FileType::FileLink | FileType::DirLink)
            )
        }) {
            fd.entries.clear();
            dirs.push(fd);
        } else {
            for entry in fd.entries.iter() {
                match entry.entry_type.enum_value() {
                    Ok(FileType::Dir) => {
                        if let Ok(mut tmp) = read_empty_dirs_recursive(
                            &path.join(&entry.name),
                            &prefix.join(&entry.name),
                            include_hidden,
                        ) {
                            for entry in tmp.drain(0..) {
                                dirs.push(entry);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(dirs)
    } else if path.is_file() {
        Ok(dirs)
    } else {
        bail!("Not exists");
    }
}

pub fn get_empty_dirs_recursive(
    path: &str,
    include_hidden: bool,
) -> ResultType<Vec<FileDirectory>> {
    read_empty_dirs_recursive(&get_path(path), &get_path(""), include_hidden)
}

#[inline]
pub fn is_file_exists(file_path: &str) -> bool {
    return Path::new(file_path).exists();
}

#[inline]
pub fn can_enable_overwrite_detection(version: i64) -> bool {
    version >= get_version_number("1.1.10")
}

#[repr(i32)]
#[derive(Copy, Clone, Serialize, Debug, PartialEq)]
pub enum JobType {
    Generic = 0,
    Printer = 1,
}

impl Default for JobType {
    fn default() -> Self {
        JobType::Generic
    }
}

impl From<JobType> for file_transfer_send_request::FileType {
    fn from(t: JobType) -> Self {
        match t {
            JobType::Generic => file_transfer_send_request::FileType::Generic,
            JobType::Printer => file_transfer_send_request::FileType::Printer,
        }
    }
}

impl From<i32> for JobType {
    fn from(value: i32) -> Self {
        match value {
            0 => JobType::Generic,
            1 => JobType::Printer,
            _ => JobType::Generic,
        }
    }
}

impl Into<i32> for JobType {
    fn into(self) -> i32 {
        self as i32
    }
}

impl JobType {
    pub fn from_proto(t: ::protobuf::EnumOrUnknown<file_transfer_send_request::FileType>) -> Self {
        match t.enum_value() {
            Ok(file_transfer_send_request::FileType::Generic) => JobType::Generic,
            Ok(file_transfer_send_request::FileType::Printer) => JobType::Printer,
            _ => JobType::Generic,
        }
    }
}

#[derive(Debug)]
pub enum DataSource {
    FilePath(PathBuf),
    MemoryCursor(Cursor<Vec<u8>>),
}

impl Default for DataSource {
    fn default() -> Self {
        DataSource::FilePath(PathBuf::new())
    }
}

impl serde::Serialize for DataSource {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            DataSource::FilePath(p) => serializer.serialize_str(p.to_str().unwrap_or("")),
            DataSource::MemoryCursor(_) => serializer.serialize_str(""),
        }
    }
}

impl Display for DataSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DataSource::FilePath(p) => write!(f, "File: {}", p.to_string_lossy().to_string()),
            DataSource::MemoryCursor(_) => write!(f, "Bytes"),
        }
    }
}

impl DataSource {
    fn to_meta(&self) -> String {
        match self {
            DataSource::FilePath(p) => p.to_string_lossy().to_string(),
            DataSource::MemoryCursor(_) => "".to_string(),
        }
    }
}

enum DataStream {
    FileStream(File),
    BufStream(TokioBufStream<Cursor<Vec<u8>>>),
}

impl Debug for DataStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DataStream::FileStream(fs) => write!(f, "{:?}", fs),
            DataStream::BufStream(_) => write!(f, "BufStream"),
        }
    }
}

impl DataStream {
    async fn write_all(&mut self, buf: &[u8]) -> ResultType<()> {
        match self {
            DataStream::FileStream(fs) => fs.write_all(buf).await?,
            DataStream::BufStream(bs) => bs.write_all(buf).await?,
        }
        Ok(())
    }

    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            DataStream::FileStream(fs) => fs.read(buf).await,
            DataStream::BufStream(bs) => bs.read(buf).await,
        }
    }
}

#[derive(Default, Serialize, Deserialize, Debug)]
pub struct FileDigest {
    pub size: u64,
    pub modified: u64,
}

#[derive(Default, Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TransferJob {
    pub id: i32,
    pub r#type: JobType,
    pub remote: String,
    pub data_source: DataSource,
    pub show_hidden: bool,
    pub is_remote: bool,
    pub is_last_job: bool,
    pub is_resume: bool,
    pub file_num: i32,
    #[serde(skip_serializing)]
    files: Vec<FileEntry>,
    pub conn_id: i32, // server only

    #[serde(skip_serializing)]
    data_stream: Option<DataStream>,
    pub total_size: u64,
    finished_size: u64,
    transferred: u64,
    enable_overwrite_detection: bool,
    file_confirmed: bool,
    // indicating the last file is skipped
    file_skipped: bool,
    file_is_waiting: bool,
    default_overwrite_strategy: Option<bool>,
    #[serde(skip_serializing)]
    digest: FileDigest,
    #[serde(skip_serializing)]
    content_check: content_check::ContentCheck,
    /// The file of a download that may be written over: the person, or their
    /// answer for all files, said yes for it.
    #[serde(skip)]
    replace: Option<i32>,
    /// The other side takes `FileTransferError.skipped`: a file that can't be
    /// opened is left out and the job goes on.
    #[serde(skip)]
    pub skip_unreadable: bool,
    /// Why the first file that couldn't take its name failed.
    #[serde(skip)]
    save_error: std::sync::OnceLock<String>,
    /// Data protection (neodeskapp/neodesk#1464): the file indices a policy
    /// blocks on a send. The read job skips them with a notice instead of
    /// reading them, so not a byte of a blocked file leaves, the caller is told
    /// which were left out, and the rest of a folder still go.
    #[serde(skip)]
    dlp_blocked: std::collections::HashSet<i32>,
    /// The notice shown for each file [`dlp_blocked`] leaves out.
    #[serde(skip)]
    dlp_block_message: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct TransferJobMeta {
    #[serde(default)]
    pub id: i32,
    #[serde(default)]
    pub remote: String,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub show_hidden: bool,
    #[serde(default)]
    pub file_num: i32,
    #[serde(default)]
    pub is_remote: bool,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct RemoveJobMeta {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub is_remote: bool,
    #[serde(default)]
    pub no_confirm: bool,
}

#[inline]
fn get_ext(name: &str) -> &str {
    if let Some(i) = name.rfind('.') {
        return &name[i + 1..];
    }
    ""
}

#[inline]
fn is_compressed_file(name: &str) -> bool {
    let compressed_exts = ["xz", "gz", "zip", "7z", "rar", "bz2", "tgz", "png", "jpg"];
    let ext = get_ext(name);
    compressed_exts.iter().any(|x| ext.eq_ignore_ascii_case(x))
}

pub fn validate_file_name_no_traversal(name: &str) -> ResultType<()> {
    if name.bytes().any(|b| b == 0) {
        bail!("file name contains null bytes");
    }
    let has_traversal = name
        .split(|c: char| c == '/' || (cfg!(windows) && c == '\\'))
        .filter(|s| !s.is_empty())
        .any(|s| s == "..");
    if has_traversal {
        bail!("path traversal detected in file name");
    }
    #[cfg(windows)]
    {
        if name.len() >= 2 {
            let bytes = name.as_bytes();
            if bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                bail!("absolute path detected in file name");
            }
        }
        if name.starts_with('/') || name.starts_with('\\') {
            bail!("absolute path detected in file name");
        }
    }
    #[cfg(not(windows))]
    if name.starts_with('/') {
        bail!("absolute path detected in file name");
    }
    Ok(())
}

fn validate_transfer_file_names(files: &[FileEntry]) -> ResultType<()> {
    // Single-file transfer may use an empty relative name, because
    // the destination file path is carried by transfer metadata.
    if files.len() == 1 && files.first().map_or(false, |f| f.name.is_empty()) {
        return Ok(());
    }
    for file in files {
        if file.name.is_empty() {
            bail!("empty file name in multi-file transfer");
        }
        validate_file_name_no_traversal(&file.name)?;
    }
    Ok(())
}

#[inline]
fn validate_fs_path_argument(path: &str, arg_name: &str) -> ResultType<()> {
    if path.is_empty() {
        bail!("{arg_name} cannot be empty");
    }
    if path.bytes().any(|b| b == 0) {
        bail!("{arg_name} contains null bytes");
    }
    Ok(())
}

fn validate_no_symlink_components(base: &PathBuf, name: &str) -> ResultType<()> {
    if name.is_empty() {
        return Ok(());
    }
    let mut current = base.clone();
    for component in Path::new(name).components() {
        match component {
            std::path::Component::Normal(seg) => {
                current.push(seg);
                // Best-effort guard: path-based checks are inherently TOCTOU-prone
                // if local filesystem state changes between validation and write.
                match std::fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        // This is inherent to filesystem-based checks and acknowledged as a limitation.
                        // For true protection, you'd need openat(2) / O_NOFOLLOW at write time.
                        if meta.file_type().is_symlink() {
                            bail!("symlink path component is not allowed");
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        // Component does not exist yet, continue best-effort validation.
                    }
                    Err(err) => {
                        bail!(
                            "failed to validate path component '{}': {}",
                            current.display(),
                            err
                        );
                    }
                }
            }
            std::path::Component::CurDir => {}
            _ => {
                bail!("invalid file name component");
            }
        }
    }
    Ok(())
}

/// Validate an untrusted relative file name and existing path components before joining it.
pub fn join_validated_path(base: &PathBuf, name: &str) -> ResultType<PathBuf> {
    validate_file_name_no_traversal(name)?;
    validate_no_symlink_components(base, name)?;
    Ok(TransferJob::join(base, name))
}

impl TransferJob {
    #[allow(clippy::too_many_arguments)]
    pub fn new_write(
        id: i32,
        r#type: JobType,
        remote: String,
        data_source: DataSource,
        file_num: i32,
        show_hidden: bool,
        is_remote: bool,
        enable_overwrite_detection: bool,
    ) -> Self {
        log::info!("new write {}", data_source);
        Self {
            id,
            r#type,
            remote,
            data_source,
            file_num,
            show_hidden,
            is_remote,
            files: Vec::new(),
            total_size: 0,
            enable_overwrite_detection,
            ..Default::default()
        }
    }

    pub fn with_files(mut self, files: Vec<FileEntry>) -> ResultType<Self> {
        self.set_files(files)?;
        Ok(self)
    }

    /// Data protection (neodeskapp/neodesk#1464): marks the file indices a policy
    /// blocks on this send, with the notice shown for each. The read job then
    /// skips them (`skip_unreadable_files`) instead of reading them.
    pub fn set_dlp_blocked(&mut self, blocked: std::collections::HashSet<i32>, message: String) {
        self.dlp_blocked = blocked;
        self.dlp_block_message = message;
    }

    pub fn new_read(
        id: i32,
        r#type: JobType,
        remote: String,
        data_source: DataSource,
        file_num: i32,
        show_hidden: bool,
        is_remote: bool,
        enable_overwrite_detection: bool,
    ) -> ResultType<Self> {
        log::info!("new read {}", data_source);
        let (files, total_size) = match &data_source {
            DataSource::FilePath(p) => {
                let p = p.to_str().ok_or(anyhow!("Invalid path"))?;
                let mut files = get_recursive_files(p, show_hidden)?;
                // Not in the listing itself: a folder delete lists with it and must remove these.
                let dir = Path::new(p);
                files.retain(|f| f.name.is_empty() || !is_special_file(&dir.join(&f.name)));
                let total_size = files.iter().map(|x| x.size).sum();
                (files, total_size)
            }
            DataSource::MemoryCursor(c) => (Vec::new(), c.get_ref().len() as u64),
        };
        Ok(Self {
            id,
            r#type,
            remote,
            data_source,
            file_num,
            show_hidden,
            is_remote,
            files,
            total_size,
            enable_overwrite_detection,
            ..Default::default()
        })
    }

    pub async fn get_buf_data(self) -> ResultType<Option<Vec<u8>>> {
        match self.data_stream {
            Some(DataStream::BufStream(mut bs)) => {
                bs.flush().await?;
                Ok(Some(bs.into_inner().into_inner()))
            }
            _ => Ok(None),
        }
    }

    #[inline]
    pub fn files(&self) -> &Vec<FileEntry> {
        &self.files
    }

    #[inline]
    pub fn set_files(&mut self, files: Vec<FileEntry>) -> ResultType<()> {
        validate_transfer_file_names(&files)?;
        if let DataSource::FilePath(base) = &self.data_source {
            for file in &files {
                validate_no_symlink_components(base, &file.name)?;
            }
        }
        self.total_size = files.iter().map(|x| x.size).sum();
        self.files = files;
        Ok(())
    }

    #[inline]
    pub fn set_digest(&mut self, size: u64, modified: u64) {
        self.digest.size = size;
        self.digest.modified = modified;
    }

    #[inline]
    pub fn id(&self) -> i32 {
        self.id
    }

    #[inline]
    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    #[inline]
    pub fn finished_size(&self) -> u64 {
        self.finished_size
    }

    #[inline]
    pub fn transferred(&self) -> u64 {
        self.transferred
    }

    #[inline]
    pub fn file_num(&self) -> i32 {
        self.file_num
    }

    fn resolve_entry_path(&self, base: &PathBuf, name: &str) -> Option<PathBuf> {
        if self.r#type == JobType::Generic {
            match join_validated_path(base, name) {
                Ok(path) => Some(path),
                Err(err) => {
                    log::error!("Invalid file name in transfer job {}: {}", self.id, err);
                    None
                }
            }
        } else {
            Some(Self::join(base, name))
        }
    }

    /// Puts the received file in its place. [`Self::job_error`] says when that
    /// failed.
    pub fn modify_time(&self) {
        if let Err(err) = self.save_received_file() {
            log::error!("{err}");
            self.save_error.set(err.to_string()).ok();
        }
    }

    /// Puts the last received file in its place and says when that failed for
    /// it or an earlier file of the job, so the other computer isn't told that
    /// a file arrived which didn't.
    pub fn finish_upload_file(&self) -> ResultType<()> {
        self.modify_time();
        match self.save_error.get() {
            Some(err) => bail!("{err}"),
            None => Ok(()),
        }
    }

    fn save_received_file(&self) -> ResultType<()> {
        if self.r#type == JobType::Printer {
            return Ok(());
        }
        // Nothing of the file was written: a partial download beside it is
        // left from an earlier transfer and must not take its place.
        if self.data_stream.is_none() {
            return Ok(());
        }
        if let DataSource::FilePath(p) = &self.data_source {
            let file_num = self.file_num as usize;
            if file_num < self.files.len() {
                let entry = &self.files[file_num];
                let Some(path) = self.resolve_entry_path(p, &entry.name) else {
                    return Ok(());
                };
                let download_path = format!("{}.download", get_string(&path));
                let digest_path = format!("{}.digest", get_string(&path));
                std::fs::remove_file(digest_path).ok();
                if let Err(err) = std::fs::rename(&download_path, &path) {
                    // The target is in use (a file locked on Windows): the
                    // original stays, so the temporary beside it goes rather
                    // than lingering with its .download name (#524).
                    std::fs::remove_file(&download_path).ok();
                    bail!("Failed to save {}: {}", get_string(&path), err);
                }
                filetime::set_file_mtime(
                    &path,
                    filetime::FileTime::from_unix_time(entry.modified_time as _, 0),
                )
                .ok();
            }
        }
        Ok(())
    }

    pub fn remove_download_file(&self) {
        // One that this job didn't open is left from an earlier transfer
        if self.r#type == JobType::Printer || self.data_stream.is_none() {
            return;
        }
        if let DataSource::FilePath(p) = &self.data_source {
            let file_num = self.file_num as usize;
            if file_num < self.files.len() {
                let entry = &self.files[file_num];
                let Some(path) = self.resolve_entry_path(p, &entry.name) else {
                    return;
                };
                let download_path = format!("{}.download", get_string(&path));
                let digest_path = format!("{}.digest", get_string(&path));
                std::fs::remove_file(download_path).ok();
                std::fs::remove_file(digest_path).ok();
            }
        }
    }

    #[inline]
    pub fn set_finished_size_on_resume(&mut self) {
        if self.is_resume && self.file_num > 0 {
            let finished_size: u64 = self
                .files
                .iter()
                .take(self.file_num as usize)
                .map(|file| file.size)
                .sum();
            self.finished_size = finished_size;
        }
    }

    pub async fn write(&mut self, block: FileTransferBlock) -> ResultType<()> {
        if block.id != self.id {
            bail!("Wrong id");
        }
        match &self.data_source {
            DataSource::FilePath(p) => {
                let file_num = block.file_num as usize;
                if file_num >= self.files.len() {
                    bail!("Wrong file number");
                }
                if file_num != self.file_num as usize || self.data_stream.is_none() {
                    self.modify_time();
                    if let Some(DataStream::FileStream(file)) = self.data_stream.as_mut() {
                        file.sync_all().await?;
                    }
                    self.data_stream = None;
                    self.file_num = block.file_num;
                    let entry = &self.files[file_num];
                    // The other computer asks first when it opens a file. One
                    // that sends the contents without asking replaces nothing.
                    if self.asks_before_replacing()
                        && self.replace != Some(block.file_num)
                        && join_validated_path(p, &entry.name)?.exists()
                    {
                        bail!("{} exists already", entry.name);
                    }
                    let (path, digest_path) = if self.r#type == JobType::Printer {
                        (p.to_string_lossy().to_string(), None)
                    } else {
                        let path = join_validated_path(p, &entry.name)?;
                        // NOTE: We intentionally keep path-based validation + regular file open here.
                        // This still has a known TOCTOU window for symlink races, but avoids a large
                        // cross-platform rewrite for now.
                        // Revisit with descriptor/handle-based no-follow open in future hardening.
                        if let Some(pp) = path.parent() {
                            std::fs::create_dir_all(pp).ok();
                        }
                        let file_path = get_string(&path);
                        (
                            format!("{}.download", &file_path),
                            Some(format!("{}.digest", &file_path)),
                        )
                    };
                    if let Some(dp) = digest_path.as_ref() {
                        if Path::new(dp).exists() {
                            std::fs::remove_file(dp)?;
                        }
                    }
                    self.data_stream = Some(DataStream::FileStream(File::create(&path).await?));
                    if let Some(dp) = digest_path.as_ref() {
                        std::fs::write(dp, json!(self.digest).to_string()).ok();
                    }
                }
            }
            DataSource::MemoryCursor(c) => {
                if self.data_stream.is_none() {
                    self.data_stream = Some(DataStream::BufStream(TokioBufStream::new(c.clone())));
                }
            }
        }
        if block.compressed {
            let tmp = decompress(&block.data);
            self.data_stream
                .as_mut()
                .ok_or(anyhow!("data stream is None"))?
                .write_all(&tmp)
                .await?;
            self.finished_size += tmp.len() as u64;
        } else {
            self.data_stream
                .as_mut()
                .ok_or(anyhow!("file is None"))?
                .write_all(&block.data)
                .await?;
            self.finished_size += block.data.len() as u64;
        }
        // A write to a file goes on in the background. Wait for it, so that an
        // error of the last block isn't lost and the file is complete.
        if let Some(DataStream::FileStream(file)) = self.data_stream.as_mut() {
            file.flush().await?;
        }
        self.transferred += block.data.len() as u64;
        Ok(())
    }

    fn asks_before_replacing(&self) -> bool {
        self.is_remote && self.enable_overwrite_detection && self.r#type == JobType::Generic
    }

    #[inline]
    pub fn join(p: &PathBuf, name: &str) -> PathBuf {
        if name.is_empty() {
            p.clone()
        } else {
            p.join(name)
        }
    }

    /// Open the data stream for the current file.
    /// Returns Ok(true) if job is done, Ok(false) otherwise.
    async fn open_data_stream(&mut self) -> ResultType<bool> {
        let file_num = self.file_num as usize;
        match &mut self.data_source {
            DataSource::FilePath(p) => {
                if file_num >= self.files.len() {
                    // job done
                    self.data_stream.take();
                    return Ok(true);
                };
                if self.data_stream.is_none() {
                    match File::open(Self::join(p, &self.files[file_num].name)).await {
                        Ok(file) => {
                            self.data_stream = Some(DataStream::FileStream(file));
                            self.file_confirmed = false;
                            self.file_is_waiting = false;
                        }
                        // On open error, behave the same as validation failure: advance
                        // to next file and return the error.
                        Err(err) => {
                            self.file_num += 1;
                            self.file_confirmed = false;
                            self.file_is_waiting = false;
                            return Err(err.into());
                        }
                    }
                }
            }
            DataSource::MemoryCursor(c) => {
                if self.data_stream.is_none() {
                    let mut t = std::io::Cursor::new(Vec::new());
                    std::mem::swap(&mut t, c);
                    self.data_stream = Some(DataStream::BufStream(TokioBufStream::new(t)));
                }
            }
        }
        Ok(false)
    }

    /// Opens the next file of a folder job, stepping over files that cannot be opened
    /// (locked, unreadable or removed since the listing). Returns them as `(file_num, error)`.
    pub async fn skip_unreadable_files(&mut self) -> Vec<(i32, String)> {
        let mut skipped = Vec::new();
        let DataSource::FilePath(p) = &self.data_source else {
            return skipped;
        };
        if self.data_stream.is_some() || (self.files.len() == 1 && self.files[0].name.is_empty()) {
            return skipped;
        }
        while let Some(entry) = self.files.get(self.file_num as usize) {
            // Data protection (#1464): a file a policy blocks is skipped with its
            // notice, never opened, so not a byte of it is read.
            if self.dlp_blocked.contains(&self.file_num) {
                skipped.push((self.file_num, self.dlp_block_message.clone()));
                self.file_num += 1;
                continue;
            }
            match File::open(Self::join(p, &entry.name)).await {
                Ok(file) => {
                    self.data_stream = Some(DataStream::FileStream(file));
                    self.file_confirmed = false;
                    self.file_is_waiting = false;
                    break;
                }
                Err(err) => {
                    skipped.push((self.file_num, err.to_string()));
                    self.file_num += 1;
                }
            }
        }
        skipped
    }

    /// Get current file's digest (last_modified, file_size) for overwrite detection.
    async fn get_current_digest(&self) -> ResultType<(u64, u64)> {
        let meta = match self.data_stream.as_ref().ok_or(anyhow!("file is None"))? {
            DataStream::FileStream(file) => file.metadata().await?,
            DataStream::BufStream(_) => bail!("No digest for buf stream"),
        };
        let last_modified = meta
            .modified()?
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs();
        Ok((last_modified, meta.len()))
    }

    async fn init_data_stream(&mut self, stream: &mut crate::Stream) -> ResultType<()> {
        if self.open_data_stream().await? {
            return Ok(());
        }
        if self.r#type == JobType::Generic
            && self.enable_overwrite_detection
            && !self.file_confirmed()
            && !self.file_is_waiting()
        {
            self.send_current_digest(stream).await?;
            self.set_file_is_waiting(true);
        }
        Ok(())
    }

    /// Initialize data stream for CM (Connection Manager) scenario.
    /// Returns digest info (last_modified, file_size) if overwrite detection is enabled,
    /// so caller can send it via IPC instead of network stream.
    /// Returns Ok(None) if job is done or already initialized.
    pub async fn init_data_stream_for_cm(&mut self) -> ResultType<Option<(u64, u64)>> {
        if self.open_data_stream().await? {
            return Ok(None);
        }
        // For overwrite detection, return digest info instead of sending via stream
        if self.r#type == JobType::Generic
            && self.enable_overwrite_detection
            && !self.file_confirmed()
            && !self.file_is_waiting()
        {
            let digest = self.get_current_digest().await?;
            self.set_file_is_waiting(true);
            return Ok(Some(digest));
        }
        Ok(None)
    }

    pub async fn read(&mut self) -> ResultType<Option<FileTransferBlock>> {
        if self.r#type == JobType::Generic {
            if self.enable_overwrite_detection && !self.file_confirmed() {
                return Ok(None);
            }
        }

        let file_num = self.file_num as usize;
        let name = match &self.data_source {
            DataSource::FilePath(p) => {
                if file_num >= self.files.len() {
                    self.data_stream.take();
                    return Ok(None);
                };
                if self.files.len() == 1 && self.files[file_num].name.is_empty() {
                    p.file_name()
                        .map(|p| p.to_str().unwrap_or(""))
                        .unwrap_or("")
                } else {
                    &self.files[file_num].name
                }
            }
            DataSource::MemoryCursor(..) => "",
        };
        const BUF_SIZE: usize = 128 * 1024;
        let mut buf: Vec<u8> = vec![0; BUF_SIZE];
        let mut compressed = false;
        let mut offset: usize = 0;
        loop {
            match self
                .data_stream
                .as_mut()
                .ok_or(anyhow!("data stream is None"))?
                .read(&mut buf[offset..])
                .await
            {
                Err(err) => {
                    self.file_num += 1;
                    self.data_stream = None;
                    self.file_confirmed = false;
                    self.file_is_waiting = false;
                    return Err(err.into());
                }
                Ok(n) => {
                    offset += n;
                    if n == 0 || offset == BUF_SIZE {
                        break;
                    }
                }
            }
        }
        unsafe { buf.set_len(offset) };
        if offset == 0 {
            if matches!(self.data_source, DataSource::MemoryCursor(_)) {
                self.data_stream.take();
                return Ok(None);
            }
            self.file_num += 1;
            self.data_stream = None;
            self.file_confirmed = false;
            self.file_is_waiting = false;
        } else {
            self.finished_size += offset as u64;
            if matches!(self.data_source, DataSource::FilePath(_)) && !is_compressed_file(name) {
                let tmp = compress(&buf);
                if tmp.len() < buf.len() {
                    buf = tmp;
                    compressed = true;
                }
            }
            self.transferred += buf.len() as u64;
        }
        Ok(Some(FileTransferBlock {
            id: self.id,
            file_num: file_num as _,
            data: buf.into(),
            compressed,
            ..Default::default()
        }))
    }

    // Only for generic job and file stream
    async fn send_current_digest(&mut self, stream: &mut Stream) -> ResultType<()> {
        let (last_modified, file_size) = self.get_current_digest().await?;
        let mut msg = Message::new();
        let mut resp = FileResponse::new();
        resp.set_digest(FileTransferDigest {
            id: self.id,
            file_num: self.file_num,
            last_modified,
            file_size,
            is_resume: self.is_resume,
            nd_content_hash: self.offers_content_hash(),
            ..Default::default()
        });
        msg.set_file_response(resp);
        stream.send(&msg).await?;
        log::info!(
            "id: {}, file_num: {}, digest message is sent. waiting for confirm. msg: {:?}",
            self.id,
            self.file_num,
            msg
        );
        Ok(())
    }

    pub fn set_overwrite_strategy(&mut self, overwrite_strategy: Option<bool>) {
        self.default_overwrite_strategy = overwrite_strategy;
    }

    pub fn default_overwrite_strategy(&self) -> Option<bool> {
        self.default_overwrite_strategy
    }

    pub fn set_file_confirmed(&mut self, file_confirmed: bool) {
        log::info!("id: {}, file_confirmed: {}", self.id, file_confirmed);
        self.file_confirmed = file_confirmed;
        self.file_skipped = false;
    }

    pub fn set_file_is_waiting(&mut self, file_is_waiting: bool) {
        self.file_is_waiting = file_is_waiting;
    }

    #[inline]
    pub fn file_is_waiting(&self) -> bool {
        self.file_is_waiting
    }

    #[inline]
    pub fn file_confirmed(&self) -> bool {
        self.file_confirmed
    }

    /// Indicating whether the last file is skipped
    #[inline]
    pub fn file_skipped(&self) -> bool {
        self.file_skipped
    }

    /// Indicating whether the whole task is skipped
    #[inline]
    pub fn job_skipped(&self) -> bool {
        self.file_skipped() && self.files.len() == 1
    }

    /// Check whether the job is completed after `read` returns `None`
    /// This is a helper function which gives additional lifecycle when the job reads `None`.
    /// If returns `true`, it means we can delete the job automatically. `False` otherwise.
    ///
    /// [`Note`]
    /// Conditions:
    /// 1. Files are not waiting for confirmation by peers.
    #[inline]
    pub fn job_completed(&self) -> bool {
        // has no error, Condition 2
        !self.enable_overwrite_detection || (!self.file_confirmed && !self.file_is_waiting)
    }

    /// Get job error message, useful for getting status when job had finished
    pub fn job_error(&self) -> Option<String> {
        if self.job_skipped() {
            return Some("skipped".to_string());
        }
        self.save_error.get().cloned()
    }

    pub fn set_file_skipped(&mut self) -> bool {
        log::debug!("skip file {} in job {}", self.file_num, self.id);
        self.data_stream.take();
        self.set_file_confirmed(false);
        self.set_file_is_waiting(false);
        self.file_num += 1;
        self.file_skipped = true;
        true
    }

    async fn set_stream_offset(&mut self, file_num: usize, offset: u64) {
        // The number of a finished job is one past its last file
        if file_num >= self.files.len() {
            return;
        }
        if let DataSource::FilePath(p) = &self.data_source {
            let entry = &self.files[file_num];
            let Some(path) = self.resolve_entry_path(p, &entry.name) else {
                return;
            };
            let file_path = get_string(&path);
            let download_path = format!("{}.download", &file_path);
            let digest_path = format!("{}.digest", &file_path);

            let mut f = if Path::new(&download_path).exists() && Path::new(&digest_path).exists() {
                // If both download and digest files exist, seek (writer) to the offset
                // NOTE: same as write path: best-effort symlink validation happened earlier,
                // but this reopen remains TOCTOU-prone by design for now.
                match OpenOptions::new()
                    .create(true)
                    .write(true)
                    .open(&download_path)
                    .await
                {
                    Ok(f) => f,
                    Err(e) => {
                        log::warn!("Failed to open file {}: {}", download_path, e);
                        return;
                    }
                }
            } else if Path::new(&file_path).exists() {
                // If `file_path` exists, seek (reader) to the offset
                match File::open(&file_path).await {
                    Ok(f) => f,
                    Err(e) => {
                        log::warn!("Failed to open file {}: {}", file_path, e);
                        return;
                    }
                }
            } else {
                log::warn!(
                    "File {} not found, cannot seek to offset {}",
                    file_path,
                    offset
                );
                return;
            };
            if f.seek(std::io::SeekFrom::Start(offset)).await.is_ok() {
                self.data_stream = Some(DataStream::FileStream(f));
                self.transferred += offset;
                self.finished_size += offset;
            }
        }
    }

    pub async fn confirm(&mut self, r: &FileTransferSendConfirmRequest) -> bool {
        use file_transfer_send_confirm_request::Union;
        self.replace = match r.union {
            Some(Union::OffsetBlk(_)) | Some(Union::Skip(false)) => Some(r.file_num),
            _ => None,
        };
        if self.file_num() != r.file_num {
            // This branch will always be hit if:
            // 1. `confirm()` is called in `ui_cm_interface.rs`
            // 2. Not resuming
            //
            // It is ok. Because `confirm()` in `ui_cm_interface.rs` is only used for resuming.
            log::info!("file num truncated, ignoring");
        } else {
            match r.union {
                Some(file_transfer_send_confirm_request::Union::Skip(s)) => {
                    if s {
                        self.set_file_skipped();
                    } else {
                        self.set_file_confirmed(true);
                    }
                }
                Some(file_transfer_send_confirm_request::Union::OffsetBlk(offset)) => {
                    self.set_file_confirmed(true);
                    // If offset is greater than 0, we need to seek to the offset
                    if offset > 0 {
                        self.set_stream_offset(r.file_num as usize, offset as u64)
                            .await;
                    }
                }
                _ => {}
            }
        }
        true
    }

    #[inline]
    pub fn gen_meta(&self) -> TransferJobMeta {
        TransferJobMeta {
            id: self.id,
            remote: self.remote.to_string(),
            to: self.data_source.to_meta(),
            file_num: self.file_num,
            show_hidden: self.show_hidden,
            is_remote: self.is_remote,
        }
    }
}

#[inline]
pub fn new_error<T: std::string::ToString>(id: i32, err: T, file_num: i32) -> Message {
    let mut resp = FileResponse::new();
    resp.set_error(FileTransferError {
        id,
        error: err.to_string(),
        file_num,
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_file_response(resp);
    msg_out
}

#[inline]
pub fn new_skip_error(id: i32, err: String, file_num: i32) -> Message {
    let mut msg_out = new_error(id, err, file_num);
    msg_out.mut_file_response().mut_error().skipped = true;
    msg_out
}

#[inline]
pub fn new_dir(id: i32, path: String, files: Vec<FileEntry>) -> Message {
    let mut resp = FileResponse::new();
    resp.set_dir(FileDirectory {
        id,
        path,
        entries: files,
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_file_response(resp);
    msg_out
}

#[inline]
pub fn new_block(block: FileTransferBlock) -> Message {
    let mut resp = FileResponse::new();
    resp.set_block(block);
    let mut msg_out = Message::new();
    msg_out.set_file_response(resp);
    msg_out
}

#[inline]
pub fn new_send_confirm(r: FileTransferSendConfirmRequest) -> Message {
    let mut msg_out = Message::new();
    let mut action = FileAction::new();
    action.set_send_confirm(r);
    msg_out.set_file_action(action);
    msg_out
}

#[inline]
pub fn new_receive(
    id: i32,
    path: String,
    file_num: i32,
    files: Vec<FileEntry>,
    total_size: u64,
) -> Message {
    let mut action = FileAction::new();
    action.set_receive(FileTransferReceiveRequest {
        id,
        path,
        files,
        file_num,
        total_size,
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_file_action(action);
    msg_out
}

#[inline]
pub fn new_send(
    id: i32,
    r#type: JobType,
    path: String,
    file_num: i32,
    include_hidden: bool,
) -> Message {
    log::info!("new send: {}, id: {}", path, id);
    let mut action = FileAction::new();
    let t: file_transfer_send_request::FileType = r#type.into();
    action.set_send(FileTransferSendRequest {
        id,
        path,
        include_hidden,
        file_num,
        file_type: t.into(),
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_file_action(action);
    msg_out
}

#[inline]
pub fn new_done(id: i32, file_num: i32) -> Message {
    let mut resp = FileResponse::new();
    resp.set_done(FileTransferDone {
        id,
        file_num,
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_file_response(resp);
    msg_out
}

#[inline]
pub fn remove_job(id: i32, jobs: &mut Vec<TransferJob>) -> Option<TransferJob> {
    jobs.iter()
        .position(|x| x.id() == id)
        .map(|index| jobs.remove(index))
}

#[inline]
pub fn get_job(id: i32, jobs: &mut [TransferJob]) -> Option<&mut TransferJob> {
    jobs.iter_mut().find(|x| x.id() == id)
}

#[inline]
pub fn get_job_immutable(id: i32, jobs: &[TransferJob]) -> Option<&TransferJob> {
    jobs.iter().find(|x| x.id() == id)
}

/// Opens the next file of each job. A job whose file can't be opened is taken
/// out and returned: the other computer drops it on the error and would never
/// confirm the next file, which held up every later job.
async fn init_jobs(
    jobs: &mut Vec<TransferJob>,
    stream: &mut crate::Stream,
) -> ResultType<Vec<FinishedReadJob>> {
    let mut failed = Vec::new();
    for job in jobs.iter_mut() {
        if job.is_last_job {
            continue;
        }
        if job.skip_unreadable {
            for (file_num, err) in job.skip_unreadable_files().await {
                stream
                    .send(&new_skip_error(job.id(), err, file_num))
                    .await?;
            }
        }
        if let Err(err) = job.init_data_stream(stream).await {
            failed.push(FinishedReadJob::failed(job, &err));
            stream
                .send(&new_error(job.id(), err, job.file_num()))
                .await?;
        }
    }
    for job in &failed {
        let _ = remove_job(job.id, jobs);
    }
    Ok(failed)
}

pub async fn handle_read_jobs(
    jobs: &mut Vec<TransferJob>,
    stream: &mut crate::Stream,
) -> ResultType<String> {
    handle_read_jobs_finished(jobs, stream).await.map(|(log, _)| log)
}

/// A read job that ended in [`handle_read_jobs_finished`]: its id, the
/// bytes it read, its files and its error, if it had one.
#[derive(Debug, Clone)]
pub struct FinishedReadJob {
    pub id: i32,
    pub bytes: u64,
    pub files: usize,
    pub error: Option<String>,
}

impl FinishedReadJob {
    fn failed(job: &TransferJob, err: &anyhow::Error) -> Self {
        Self {
            id: job.id(),
            bytes: job.finished_size(),
            files: job.files().len(),
            error: Some(err.to_string()),
        }
    }
}

/// [`handle_read_jobs`], also naming the jobs that ended, for the device
/// audit file.
pub async fn handle_read_jobs_finished(
    jobs: &mut Vec<TransferJob>,
    stream: &mut crate::Stream,
) -> ResultType<(String, Vec<FinishedReadJob>)> {
    let mut ended = init_jobs(jobs, stream).await?;

    let mut job_log = Default::default();
    let mut finished = Vec::new();
    for job in jobs.iter_mut() {
        if job.is_last_job {
            continue;
        }
        match job.read().await {
            Err(err) => {
                // As in init_jobs: the other computer drops the job
                finished.push(job.id());
                ended.push(FinishedReadJob::failed(job, &err));
                stream
                    .send(&new_error(job.id(), err, job.file_num()))
                    .await?;
            }
            Ok(Some(block)) => {
                stream.send(&new_block(block)).await?;
            }
            Ok(None) => {
                if job.job_completed() {
                    job_log = serialize_transfer_job(job, true, false, "");
                    finished.push(job.id());
                    ended.push(FinishedReadJob {
                        id: job.id(),
                        bytes: job.finished_size(),
                        files: job.files().len(),
                        error: job.job_error(),
                    });
                    match job.job_error() {
                        Some(err) => {
                            job_log = serialize_transfer_job(job, false, false, &err);
                            stream
                                .send(&new_error(job.id(), err, job.file_num()))
                                .await?
                        }
                        None => stream.send(&new_done(job.id(), job.file_num())).await?,
                    }
                } else {
                    // waiting confirmation.
                }
            }
        }
        // Break to handle jobs one by one.
        break;
    }
    for id in finished {
        let _ = remove_job(id, jobs);
    }
    Ok((job_log, ended))
}

pub fn remove_all_empty_dir(path: &Path) -> ResultType<()> {
    let fd = read_dir(path, true)?;
    for entry in fd.entries.iter() {
        match entry.entry_type.enum_value() {
            Ok(FileType::Dir) => {
                remove_all_empty_dir(&path.join(&entry.name)).ok();
            }
            Ok(FileType::DirLink) | Ok(FileType::FileLink) => {
                std::fs::remove_file(path.join(&entry.name)).ok();
            }
            _ => {}
        }
    }
    std::fs::remove_dir(path).ok();
    Ok(())
}

#[inline]
pub fn remove_file(file: &str) -> ResultType<()> {
    validate_fs_path_argument(file, "file path")?;
    std::fs::remove_file(get_path(file))?;
    Ok(())
}

#[inline]
pub fn create_dir(dir: &str) -> ResultType<()> {
    validate_fs_path_argument(dir, "directory path")?;
    std::fs::create_dir_all(get_path(dir))?;
    Ok(())
}

#[inline]
pub fn rename_file(path: &str, new_name: &str) -> ResultType<()> {
    validate_fs_path_argument(path, "path")?;
    if new_name.is_empty() {
        bail!("new file name cannot be empty");
    }
    validate_file_name_no_traversal(new_name)?;
    let path = std::path::Path::new(&path);
    if path.exists() {
        let dir = path
            .parent()
            .ok_or(anyhow!("Parent directoy of {path:?} not exists"))?;
        let new_path = dir.join(&new_name);
        std::fs::rename(&path, &new_path)?;
        Ok(())
    } else {
        bail!("{path:?} not exists");
    }
}

#[inline]
pub fn transform_windows_path(entries: &mut Vec<FileEntry>) {
    for entry in entries {
        entry.name = entry.name.replace('\\', "/");
    }
}

#[derive(Debug, Clone)]
pub enum DigestCheckResult {
    IsSame,
    NeedConfirm(FileTransferDigest),
    NoSuchFile,
}

#[inline]
pub fn is_write_need_confirmation(
    is_resume: bool,
    file_path: &str,
    digest: &FileTransferDigest,
) -> ResultType<DigestCheckResult> {
    let path = Path::new(file_path);
    let digest_file = format!("{}.digest", file_path);
    let download_file = format!("{}.download", file_path);
    if is_resume && Path::new(&digest_file).exists() && Path::new(&download_file).exists() {
        // If the digest file exists, it means the file was transferred before.
        // We can use the digest file to check whether the file is the same.
        if let Ok(content) = std::fs::read_to_string(digest_file) {
            if let Ok(local_digest) = serde_json::from_str::<FileDigest>(&content) {
                let is_identical = local_digest.modified == digest.last_modified
                    && local_digest.size == digest.file_size;
                if is_identical {
                    if let Ok(download_metadata) = std::fs::metadata(download_file) {
                        // Get the file size of the local file
                        // Only send confirmation if the file is not empty.
                        let transferred_size = download_metadata.len();
                        if transferred_size > 0 && transferred_size <= digest.file_size {
                            return Ok(DigestCheckResult::NeedConfirm(FileTransferDigest {
                                id: digest.id,
                                file_num: digest.file_num,
                                last_modified: digest.last_modified,
                                file_size: digest.file_size,
                                is_identical,
                                transferred_size,
                                ..Default::default()
                            }));
                        }
                    }
                }
            }
        }
    }

    if path.exists() && path.is_file() {
        let metadata = std::fs::metadata(path)?;
        let modified_time = metadata.modified()?;
        let local_mt = modified_time.duration_since(UNIX_EPOCH)?;
        // [Note]
        // We decide to give the decision whether to override the existing file to users,
        // which obey the behavior of the file manager in our system.
        let mut is_identical = false;
        // The peer digest carries whole seconds.
        if digest.last_modified == local_mt.as_secs() && digest.file_size == metadata.len() {
            is_identical = true;
        }
        Ok(DigestCheckResult::NeedConfirm(FileTransferDigest {
            id: digest.id,
            file_num: digest.file_num,
            last_modified: local_mt.as_secs(),
            file_size: metadata.len(),
            is_identical,
            ..Default::default()
        }))
    } else {
        // If the file does not exist, or the digest file and download file do not exist, we return NoSuchFile.
        Ok(DigestCheckResult::NoSuchFile)
    }
}

pub fn serialize_transfer_jobs(jobs: &[TransferJob]) -> String {
    let mut v = vec![];
    for job in jobs {
        let value = serde_json::to_value(job).unwrap_or_default();
        v.push(value);
    }
    serde_json::to_string(&v).unwrap_or_default()
}

pub fn serialize_transfer_job(job: &TransferJob, done: bool, cancel: bool, error: &str) -> String {
    let mut value = serde_json::to_value(job).unwrap_or_default();
    value["done"] = json!(done);
    value["cancel"] = json!(cancel);
    value["error"] = json!(error);
    serde_json::to_string(&value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_file_extensions_ignore_case() {
        assert!(is_compressed_file("IMG_0001.JPG"));
        assert!(is_compressed_file("Backup.ZIP"));
        assert!(!is_compressed_file("archive.txt"));
    }

    #[test]
    fn write_confirmation_compares_modified_time_in_seconds() {
        let tmp_root = TestTempDir::new("neodesk_digest_seconds");
        std::fs::create_dir_all(&tmp_root.path).unwrap();
        let file = tmp_root.join("same.txt");
        std::fs::write(&file, b"content").unwrap();
        filetime::set_file_mtime(
            &file,
            filetime::FileTime::from_unix_time(1_700_000_000, 500_000_000),
        )
        .unwrap();

        let digest = FileTransferDigest {
            last_modified: 1_700_000_000,
            file_size: 7,
            ..Default::default()
        };
        let confirmation = is_write_need_confirmation(false, file.to_str().unwrap(), &digest);
        assert!(matches!(confirmation, Ok(DigestCheckResult::NeedConfirm(d)) if d.is_identical));

        let digest = FileTransferDigest { file_size: 8, ..digest };
        let confirmation = is_write_need_confirmation(false, file.to_str().unwrap(), &digest);
        assert!(matches!(confirmation, Ok(DigestCheckResult::NeedConfirm(d)) if !d.is_identical));
    }

    #[tokio::test]
    async fn a_confirmation_past_the_last_file_changes_nothing() {
        let tmp_root = TestTempDir::new("neodesk_confirm_past_the_end");
        std::fs::create_dir_all(&tmp_root.path).unwrap();
        let path = tmp_root.join("one.txt");
        std::fs::write(&path, b"content").unwrap();
        let mut job = TransferJob::new_read(
            1,
            JobType::Generic,
            "".to_owned(),
            DataSource::FilePath(path),
            0,
            false,
            false,
            true,
        )
        .unwrap();
        job.file_num = job.files.len() as i32;
        let mut confirm = FileTransferSendConfirmRequest::new();
        confirm.file_num = job.file_num;
        confirm.set_offset_blk(3);
        assert!(job.confirm(&confirm).await);
        assert_eq!(job.transferred, 0);
    }

    #[test]
    fn only_a_partial_within_the_advertised_size_can_resume() {
        let tmp_root = TestTempDir::new("neodesk_resume_length");
        std::fs::create_dir_all(&tmp_root.path).unwrap();
        let path = tmp_root.join("resume.txt");
        let path = path.to_str().unwrap();
        let digest = FileTransferDigest {
            last_modified: 1_700_000_000,
            file_size: 8,
            is_resume: true,
            ..Default::default()
        };
        std::fs::write(
            format!("{path}.digest"),
            json!(FileDigest {
                size: digest.file_size,
                modified: digest.last_modified,
            })
            .to_string(),
        )
        .unwrap();

        std::fs::write(format!("{path}.download"), b"part").unwrap();
        assert!(matches!(
            is_write_need_confirmation(true, path, &digest),
            Ok(DigestCheckResult::NeedConfirm(d)) if d.is_identical && d.transferred_size == 4
        ));

        std::fs::write(format!("{path}.download"), b"over size").unwrap();
        assert!(matches!(
            is_write_need_confirmation(true, path, &digest),
            Ok(DigestCheckResult::NoSuchFile)
        ));
    }

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            Self {
                path: unique_temp_dir(prefix),
            }
        }

        fn join(&self, path: &str) -> PathBuf {
            self.path.join(path)
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!("{}_{}_{}", prefix, std::process::id(), timestamp))
    }

    fn new_file_entry(name: &str) -> FileEntry {
        let mut entry = FileEntry::new();
        entry.name = name.to_string();
        entry
    }

    fn new_validation_job(id: i32) -> TransferJob {
        TransferJob::new_write(
            id,
            JobType::Generic,
            "/fake/remote".to_string(),
            DataSource::FilePath(std::env::temp_dir().join(format!("rustdesk_validation_{id}"))),
            0,
            false,
            true,
            false,
        )
    }

    fn new_write_job(id: i32, download_dir: PathBuf, name: &str) -> ResultType<TransferJob> {
        let job = TransferJob::new_write(
            id,
            JobType::Generic,
            "/fake/remote".to_string(),
            DataSource::FilePath(download_dir),
            0,
            false,
            true,
            false,
        )
        .with_files(vec![new_file_entry(name)])?;
        Ok(job)
    }

    /// A download writes over a file only after a yes for that file.
    #[tokio::test]
    async fn a_download_replaces_a_file_only_after_a_yes() {
        use file_transfer_send_confirm_request::Union;
        let dir = TestTempDir::new("nd_replace");
        std::fs::create_dir_all(&dir.path).unwrap();
        for name in ["a", "b"] {
            std::fs::write(dir.join(name), "mine").unwrap();
        }
        let mut job = TransferJob::new_write(
            1,
            JobType::Generic,
            String::new(),
            DataSource::FilePath(dir.path.clone()),
            0,
            false,
            true,
            true,
        )
        .with_files(["a", "b", "new"].map(new_file_entry).to_vec())
        .unwrap();
        let block = |file_num| FileTransferBlock {
            id: 1,
            file_num,
            data: b"theirs".to_vec().into(),
            ..Default::default()
        };
        let answer = |file_num, union| FileTransferSendConfirmRequest {
            id: 1,
            file_num,
            union: Some(union),
            ..Default::default()
        };
        assert!(job.write(block(0)).await.is_err(), "nobody was asked");
        job.confirm(&answer(0, Union::Skip(true))).await;
        assert!(job.write(block(0)).await.is_err(), "the answer was no");
        job.confirm(&answer(0, Union::OffsetBlk(0))).await;
        job.write(block(0)).await.unwrap();
        assert!(job.write(block(1)).await.is_err(), "the yes was for another file");
        job.write(block(2)).await.unwrap();
        job.modify_time();
        let content = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
        assert_eq!(content("a"), "theirs");
        assert_eq!(content("b"), "mine");
        assert_eq!(content("new"), "theirs");
    }

    // #524: an upload whose final rename can't be done (the target is in use)
    // must not leave its temporary .download behind; the original stays.
    #[tokio::test]
    async fn a_finish_whose_rename_fails_drops_the_download_and_keeps_the_target() {
        use file_transfer_send_confirm_request::Union;
        let dir = TestTempDir::new("nd_download_leftover");
        std::fs::create_dir_all(&dir.path).unwrap();
        // The target name is an existing directory, so renaming the file onto
        // it fails on every platform (stands in for a file locked on Windows).
        std::fs::create_dir(dir.join("locked")).unwrap();
        std::fs::write(dir.join("locked").join("keep"), "mine").unwrap();
        let mut job = TransferJob::new_write(
            1,
            JobType::Generic,
            String::new(),
            DataSource::FilePath(dir.path.clone()),
            0,
            false,
            true,
            true,
        )
        .with_files(vec![new_file_entry("locked")])
        .unwrap();
        let block = FileTransferBlock {
            id: 1,
            file_num: 0,
            data: b"theirs".to_vec().into(),
            ..Default::default()
        };
        job.confirm(&FileTransferSendConfirmRequest {
            id: 1,
            file_num: 0,
            union: Some(Union::OffsetBlk(0)),
            ..Default::default()
        })
        .await;
        job.write(block).await.unwrap();
        let download = format!("{}.download", get_string(&dir.join("locked")));
        assert!(
            std::path::Path::new(&download).exists(),
            "the .download is there before the finish"
        );
        assert!(
            job.finish_upload_file().is_err(),
            "renaming onto a directory fails"
        );
        assert!(
            !std::path::Path::new(&download).exists(),
            "the .download must be gone after a failed finish"
        );
        assert!(
            dir.join("locked").is_dir() && dir.join("locked").join("keep").exists(),
            "the target stays as it was"
        );
    }

    /// The person hears of a file that couldn't take its name, also when the
    /// files after it arrived.
    #[tokio::test]
    async fn a_file_that_cant_take_its_name_is_the_error_of_the_job() {
        let dir = TestTempDir::new("nd_save_error");
        std::fs::create_dir_all(dir.join("taken")).unwrap();
        let mut job = new_write_job(1, dir.path.clone(), "taken")
            .unwrap()
            .with_files(["taken", "after"].map(new_file_entry).to_vec())
            .unwrap();
        for file_num in 0..2 {
            job.write(FileTransferBlock {
                id: 1,
                file_num,
                data: b"theirs".to_vec().into(),
                ..Default::default()
            })
            .await
            .unwrap();
        }
        job.modify_time();
        assert_eq!(std::fs::read_to_string(dir.join("after")).unwrap(), "theirs");
        let err = job.job_error().expect("the job failed for one file");
        assert!(err.contains("taken"), "{}", err);
        assert!(job.finish_upload_file().is_err());
    }

    fn assert_err_contains(err: anyhow::Error, expected: &str) {
        assert!(
            err.to_string().contains(expected),
            "expected error containing '{}', got: {}",
            expected,
            err
        );
    }

    #[cfg(unix)]
    #[test]
    fn transfer_preserves_folder_containing_only_a_hidden_link() {
        let root = TestTempDir::new("rustdesk_hidden_link");
        let folder = root.join("folder");
        std::fs::create_dir_all(&folder).unwrap();
        std::os::unix::fs::symlink("missing", folder.join(".link")).unwrap();

        let dirs = get_empty_dirs_recursive(&get_string(&root.path), true).unwrap();
        assert_eq!(dirs.len(), 1);
        assert_eq!(dirs[0].path, get_string(&folder));
        assert!(dirs[0].entries.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn transfer_skips_sockets_and_fifos() {
        let root = TestTempDir::new("rd_special");
        std::fs::create_dir_all(&root.path).unwrap();
        std::fs::write(root.join("file"), b"data").unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(root.join(".socket")).unwrap();
        let fifo = std::ffi::CString::new(get_string(&root.join(".fifo"))).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        let source = DataSource::FilePath(root.path.clone());
        let job = TransferJob::new_read(
            1,
            JobType::Generic,
            String::new(),
            source,
            0,
            true,
            false,
            false,
        )
        .unwrap();
        let names: Vec<_> = job.files().iter().map(|file| file.name.as_str()).collect();
        assert_eq!(names, ["file"]);
    }

    #[cfg(unix)]
    #[test]
    fn deleting_a_folder_removes_its_sockets_and_fifos() {
        let root = TestTempDir::new("rd_sdel");
        let dir = root.join("p");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("file"), b"data").unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(dir.join(".socket")).unwrap();
        let fifo = std::ffi::CString::new(get_string(&dir.join(".fifo"))).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        // The controller's folder delete: list every file, remove each, then the folders.
        for file in get_recursive_files(&get_string(&dir), true).unwrap() {
            remove_file(&get_string(&dir.join(&file.name))).unwrap();
        }
        remove_all_empty_dir(&dir).unwrap();
        assert!(!dir.exists());
    }

    #[tokio::test]
    async fn upload_receiver_leaves_a_file_it_did_not_write() {
        // The sender skipped "b" (the user kept it, or it could not be opened) and sent "c".
        // The "b.download" is left from an earlier transfer.
        let root = TestTempDir::new("rd_recv_skip");
        std::fs::create_dir_all(&root.path).unwrap();
        std::fs::write(root.join("b"), "kept").unwrap();
        std::fs::write(root.join("b.download"), "partial").unwrap();
        let kept_mtime = std::fs::metadata(root.join("b")).unwrap().modified().unwrap();
        let mut job = TransferJob::new_write(
            1,
            JobType::Generic,
            String::new(),
            DataSource::FilePath(root.path.clone()),
            0,
            false,
            false,
            true,
        );
        job.set_files(
            ["b", "c"]
                .iter()
                .map(|name| FileEntry {
                    name: name.to_string(),
                    modified_time: 1_000_000_000,
                    ..Default::default()
                })
                .collect(),
        )
        .unwrap();
        job.write(FileTransferBlock {
            id: 1,
            file_num: 1,
            data: b"c".to_vec().into(),
            ..Default::default()
        })
        .await
        .unwrap();
        job.modify_time();

        assert_eq!(std::fs::read_to_string(root.join("b")).unwrap(), "kept");
        let mtime = std::fs::metadata(root.join("b")).unwrap().modified().unwrap();
        assert_eq!(mtime, kept_mtime);
    }

    #[tokio::test]
    async fn folder_read_skips_a_file_it_cannot_open() {
        let root = TestTempDir::new("rd_unreadable");
        std::fs::create_dir_all(&root.path).unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(root.join(name), name).unwrap();
        }
        let source = DataSource::FilePath(root.path.clone());
        let mut job = TransferJob::new_read(
            1,
            JobType::Generic,
            String::new(),
            source,
            0,
            true,
            false,
            false,
        )
        .unwrap();
        std::fs::remove_file(root.join("b")).unwrap();

        let mut skipped = Vec::new();
        let mut read = Vec::new();
        loop {
            for (file_num, _) in job.skip_unreadable_files().await {
                skipped.push(job.files()[file_num as usize].name.clone());
            }
            match job.read().await.unwrap() {
                Some(block) if !block.data.is_empty() => {
                    read.push(job.files()[block.file_num as usize].name.clone());
                }
                Some(_) => {}
                None => break,
            }
        }
        read.sort();
        assert_eq!(skipped, ["b"]);
        assert_eq!(read, ["a", "c"]);
    }

    #[tokio::test]
    async fn data_protection_skips_blocked_files_and_reads_the_rest() {
        // Data protection (#1464): a folder sent out, with a nested subfolder —
        // two .exe (blocked) and two .txt (allowed). The read job must skip the
        // blocked files with the notice, never open them, and read the rest. This
        // is the real read-job path the gate feeds (process_new_read_job), the
        // test that catches "the files inside a folder went through".
        let root = TestTempDir::new("rd_dlp_blocked");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("setup.exe"), "MZ").unwrap();
        std::fs::write(root.join("notes.txt"), "ok").unwrap();
        std::fs::write(root.join("sub/deep.exe"), "MZ").unwrap();
        std::fs::write(root.join("sub/deep.txt"), "ok").unwrap();
        let mut job = TransferJob::new_read(
            1,
            JobType::Generic,
            String::new(),
            DataSource::FilePath(root.path.clone()),
            0,
            true,
            false,
            false,
        )
        .unwrap();
        // Mark the .exe entries blocked, by their index in the job's own listing.
        let blocked: std::collections::HashSet<i32> = job
            .files()
            .iter()
            .enumerate()
            .filter(|(_, f)| f.name.ends_with(".exe"))
            .map(|(i, _)| i as i32)
            .collect();
        assert_eq!(blocked.len(), 2, "two .exe files in the folder");
        let notice = "This file is blocked by your organisation's data protection policy.";
        job.set_dlp_blocked(blocked, notice.to_string());

        let mut skipped = Vec::new();
        let mut read = Vec::new();
        loop {
            for (file_num, note) in job.skip_unreadable_files().await {
                skipped.push((job.files()[file_num as usize].name.clone(), note));
            }
            match job.read().await.unwrap() {
                Some(block) if !block.data.is_empty() => {
                    read.push(job.files()[block.file_num as usize].name.clone());
                }
                Some(_) => {}
                None => break,
            }
        }
        // Both .exe were skipped with the notice (the person sees how many).
        assert_eq!(skipped.len(), 2, "both blocked files reported: {skipped:?}");
        assert!(skipped.iter().all(|(_, note)| note == notice));
        assert!(skipped.iter().any(|(n, _)| n.ends_with("setup.exe")));
        assert!(skipped.iter().any(|(n, _)| n.ends_with("deep.exe")));
        // The .txt neighbours were read; not a byte of any .exe was read.
        read.sort();
        assert!(read.iter().any(|n| n.ends_with("notes.txt")));
        assert!(read.iter().any(|n| n.ends_with("deep.txt")));
        assert!(read.iter().all(|n| !n.ends_with(".exe")), "a blocked file was read: {read:?}");
    }

    #[test]
    fn path_traversal_e2e_write_rejects_relative_escape() {
        let tmp_root = TestTempDir::new("rustdesk_e2e_relative");
        let downloads = tmp_root.join("downloads");
        std::fs::create_dir_all(&downloads).expect("create downloads dir");

        let err = new_write_job(1, downloads, "../traversal_proof.txt")
            .expect_err("relative path traversal must be rejected");
        assert_err_contains(err, "path traversal");
        assert!(!tmp_root.join("traversal_proof.txt").exists());
    }

    #[test]
    fn path_traversal_e2e_write_rejects_absolute_path() {
        let tmp_root = TestTempDir::new("rustdesk_e2e_absolute");
        let downloads = tmp_root.join("downloads");
        let absolute_target = tmp_root.join("fake_ssh").join("authorized_keys");
        std::fs::create_dir_all(&downloads).expect("create downloads dir");

        let err = new_write_job(2, downloads, &absolute_target.to_string_lossy())
            .expect_err("absolute path must be rejected");
        assert_err_contains(err, "absolute path");
        assert!(!absolute_target.exists());
    }

    #[test]
    #[cfg_attr(windows, ignore = "requires symlink privilege to create test symlink")]
    fn path_traversal_e2e_write_rejects_symlink_escape() {
        let tmp_root = TestTempDir::new("rustdesk_e2e_symlink");
        let downloads = tmp_root.join("downloads");
        let outside = tmp_root.join("outside");
        let escaped_target = outside.join("escape.txt");
        std::fs::create_dir_all(&downloads).expect("create downloads dir");
        std::fs::create_dir_all(&outside).expect("create outside dir");

        let symlink_path = downloads.join("link");
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(&outside, &symlink_path).expect("create symlink for test");
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::symlink_dir;
            symlink_dir(&outside, &symlink_path).expect("create directory symlink for test");
        }

        let err = new_write_job(3, downloads, "link/escape.txt")
            .expect_err("symlink traversal must be rejected");
        assert_err_contains(err, "symlink");
        assert!(!escaped_target.exists());
    }

    #[test]
    fn set_files_allows_single_empty_name_for_single_file_transfer() {
        let mut job = new_validation_job(101);
        assert!(job.set_files(vec![new_file_entry("")]).is_ok());
    }

    #[test]
    fn set_files_rejects_empty_name_in_multi_file_transfer() {
        let mut job = new_validation_job(102);
        let err = job
            .set_files(vec![new_file_entry(""), new_file_entry("ok.txt")])
            .expect_err("empty name in multi-file transfer must be rejected");
        assert_err_contains(err, "empty file name");
    }

    #[test]
    fn set_files_rejects_null_byte_name() {
        let mut job = new_validation_job(103);
        let err = job
            .set_files(vec![new_file_entry("bad\0name.txt")])
            .expect_err("null byte in file name must be rejected");
        assert_err_contains(err, "null bytes");
    }

    #[test]
    fn set_files_rejects_mixed_entries_when_one_is_traversal() {
        let mut job = new_validation_job(104);
        let err = job
            .set_files(vec![
                new_file_entry("safe/file.txt"),
                new_file_entry("../../escape.txt"),
            ])
            .expect_err("any traversal entry must reject the full file list");
        assert_err_contains(err, "path traversal");
    }

    #[cfg(windows)]
    #[test]
    fn set_files_rejects_unc_absolute_path() {
        let mut job = new_validation_job(105);
        let err = job
            .set_files(vec![new_file_entry("\\\\server\\share\\payload.txt")])
            .expect_err("UNC absolute path must be rejected");
        assert_err_contains(err, "absolute path");
    }

    #[cfg(not(windows))]
    #[test]
    fn set_files_allows_backslash_prefixed_name_on_unix() {
        let mut job = new_validation_job(105);
        assert!(job
            .set_files(vec![new_file_entry("\\\\server\\share\\payload.txt")])
            .is_ok());
    }

    #[test]
    fn remove_file_rejects_empty_path() {
        let err = remove_file("").expect_err("empty file path must be rejected");
        assert_err_contains(err, "cannot be empty");
    }

    #[test]
    fn remove_file_rejects_null_byte_path() {
        let err = remove_file("bad\0path").expect_err("null byte path must be rejected");
        assert_err_contains(err, "null bytes");
    }

    #[test]
    fn create_dir_rejects_empty_path() {
        let err = create_dir("").expect_err("empty directory path must be rejected");
        assert_err_contains(err, "cannot be empty");
    }

    #[test]
    fn create_dir_rejects_null_byte_path() {
        let err = create_dir("bad\0path").expect_err("null byte path must be rejected");
        assert_err_contains(err, "null bytes");
    }

    #[test]
    fn rename_file_rejects_invalid_new_name() {
        let tmp_root = TestTempDir::new("rustdesk_rename_invalid");
        let src = tmp_root.join("source.txt");
        std::fs::create_dir_all(&tmp_root.path).expect("create temp dir");
        std::fs::write(&src, b"content").expect("create source file");

        let src_str = src.to_string_lossy().to_string();

        let err_empty =
            rename_file(&src_str, "").expect_err("empty new file name must be rejected");
        assert_err_contains(err_empty, "cannot be empty");

        let err_traversal = rename_file(&src_str, "../escape.txt")
            .expect_err("traversal new file name must be rejected");
        assert_err_contains(err_traversal, "path traversal");

        let err_null = rename_file(&src_str, "bad\0name.txt")
            .expect_err("null byte in new file name must be rejected");
        assert_err_contains(err_null, "null bytes");

        #[cfg(windows)]
        {
            let err_abs = rename_file(&src_str, "C:\\Windows\\Temp\\payload.txt")
                .expect_err("absolute new file name must be rejected");
            assert_err_contains(err_abs, "absolute path");
        }
        #[cfg(not(windows))]
        {
            let err_abs = rename_file(&src_str, "/tmp/payload.txt")
                .expect_err("absolute new file name must be rejected");
            assert_err_contains(err_abs, "absolute path");
        }
    }

    #[test]
    fn rename_file_accepts_valid_new_name() {
        let tmp_root = TestTempDir::new("rustdesk_rename_ok");
        let src = tmp_root.join("rename_src.txt");
        let dst = tmp_root.join("renamed.txt");
        std::fs::create_dir_all(&tmp_root.path).expect("create temp dir");
        std::fs::write(&src, b"content").expect("create source file");

        let src_str = src.to_string_lossy().to_string();
        rename_file(&src_str, "renamed.txt").expect("rename should succeed");

        assert!(!src.exists());
        assert!(dst.exists());
    }

    #[cfg(windows)]
    #[test]
    fn set_files_rejects_windows_drive_absolute_path() {
        let mut job = new_validation_job(106);
        let err = job
            .set_files(vec![new_file_entry("C:\\Windows\\Temp\\payload.txt")])
            .expect_err("drive-letter absolute path must be rejected");
        assert_err_contains(err, "absolute path");
    }

    #[cfg(windows)]
    #[test]
    fn set_files_rejects_windows_verbatim_drive_absolute_path() {
        let mut job = new_validation_job(1061);
        let err = job
            .set_files(vec![new_file_entry(r"\\?\C:\Windows\Temp\x.txt")])
            .expect_err("verbatim drive absolute path must be rejected");
        assert_err_contains(err, "absolute path");
    }

    // After the listing, a file of job 1 is replaced by a directory, which opens on unix and
    // fails to read, and the first files of jobs 2 and 3 are removed, so they fail to open.
    #[cfg(unix)]
    #[tokio::test]
    async fn failed_file_does_not_hold_up_later_jobs() {
        let root = TestTempDir::new("rd_read_error");
        let mut jobs = Vec::new();
        for (id, dir) in [(1, "one"), (2, "two"), (3, "three"), (4, "four")] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
            for name in ["a", "b", "c"] {
                std::fs::write(root.join(dir).join(name), name).unwrap();
            }
            let source = DataSource::FilePath(root.join(dir));
            let job = TransferJob::new_read(
                id,
                JobType::Generic,
                String::new(),
                source,
                0,
                true,
                false,
                true,
            )
            .unwrap();
            jobs.push(job);
        }
        let unreadable = root.join("one").join(&jobs[0].files()[1].name);
        std::fs::remove_file(&unreadable).unwrap();
        std::fs::create_dir(&unreadable).unwrap();
        std::fs::remove_file(root.join("two").join(&jobs[1].files()[0].name)).unwrap();
        std::fs::remove_file(root.join("three").join(&jobs[2].files()[0].name)).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, server_peer) = listener.accept().await.unwrap();
        let mut host =
            crate::Stream::Tcp(crate::tcp::FramedStream::from(server, server_peer));
        let mut peer = crate::Stream::Tcp(crate::tcp::FramedStream::from(client, addr));
        let mut ended = Vec::new();
        for _ in 0..50 {
            handle_read_jobs(&mut jobs, &mut host).await.unwrap();
            while let Some(Ok(bytes)) = peer.next_timeout(5).await {
                let msg =
                    <Message as crate::protobuf::Message>::parse_from_bytes(&bytes).unwrap();
                let Some(message::Union::FileResponse(response)) = msg.union else {
                    continue;
                };
                match response.union {
                    // Like the controller, which drops a job on its first error.
                    Some(file_response::Union::Digest(d))
                        if !ended.iter().any(|(id, _)| *id == d.id) =>
                    {
                        if let Some(job) = jobs.iter_mut().find(|job| job.id() == d.id) {
                            job.confirm(&FileTransferSendConfirmRequest {
                                id: d.id,
                                file_num: d.file_num,
                                union: Some(file_transfer_send_confirm_request::Union::OffsetBlk(
                                    0,
                                )),
                                ..Default::default()
                            })
                            .await;
                        }
                    }
                    Some(file_response::Union::Error(e)) => ended.push((e.id, "failed")),
                    Some(file_response::Union::Done(d)) => ended.push((d.id, "done")),
                    _ => {}
                }
            }
        }
        assert_eq!(
            ended,
            [(2, "failed"), (3, "failed"), (1, "failed"), (4, "done")]
        );
    }
}
