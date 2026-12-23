//! Compares the contents both sides of a transfer hold, before a file
//! counts as identical and before a transfer resumes. The size and the
//! whole-second time of a file can stay the same while its bytes change.
//!
//! The side that writes the file asks for the hash of the first bytes the
//! other side reads ([`TransferJob::check_write`]) and hashes its own copy
//! meanwhile. Only a reader that says so in its digest
//! (`FileTransferDigest.nd_content_hash`) is asked; with every other app the
//! size and the time decide, as before.

use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Weak,
    },
};

use futures::future::BoxFuture;
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;

use super::{is_write_need_confirmation, DataSource, DigestCheckResult, JobType, TransferJob};
use crate::{log, message_proto::*, ResultType};

const HASH_BUFFER: usize = 1024 * 1024;

/// What a job keeps for its content checks.
#[derive(Debug, Default)]
pub(super) struct ContentCheck {
    /// Hashing stops when the job, and this with it, is gone.
    alive: Arc<()>,
    /// The reading side answers one request at a time.
    answering: Arc<AtomicBool>,
    /// The hash the writing side waits for.
    awaited: Option<Awaited>,
}

#[derive(Debug)]
struct Awaited {
    file_num: i32,
    size: u64,
    tx: oneshot::Sender<Vec<u8>>,
}

/// The answer of [`TransferJob::check_write`].
pub enum WriteCheck {
    /// Nothing to compare, or an app that can't: the result stands.
    Known(DigestCheckResult),
    /// `request` goes to the other side. `result` is the outcome once both
    /// hashes are there, or `None` when the job ended before.
    Ask {
        request: Message,
        result: BoxFuture<'static, Option<ResultType<DigestCheckResult>>>,
    },
}

/// SHA-256 of the first `size` bytes of the file. An error when the file is
/// shorter, and when the job behind `alive` ended.
fn hash_prefix(path: &Path, size: u64, alive: &Weak<()>) -> std::io::Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUFFER];
    let mut left = size;
    while left > 0 {
        if alive.strong_count() == 0 {
            return Err(std::io::ErrorKind::ConnectionAborted.into());
        }
        let want = left.min(HASH_BUFFER as u64) as usize;
        file.read_exact(&mut buf[..want])?;
        hasher.update(&buf[..want]);
        left -= want as u64;
    }
    Ok(hasher.finalize().to_vec())
}

/// [`hash_prefix`] off the async threads. `None` when it failed, which never
/// equals a hash.
async fn hash_in_background(path: PathBuf, size: u64, alive: Weak<()>) -> Option<Vec<u8>> {
    let hash = tokio::task::spawn_blocking(move || {
        hash_prefix(&path, size, &alive)
            .map_err(|e| log::warn!("Failed to hash {} bytes of {:?}: {}", size, path, e))
            .ok()
    });
    hash.await.ok().flatten()
}

fn new_content_hash(r: &FileTransferHashRequest, sha256: Vec<u8>) -> Message {
    let mut resp = FileResponse::new();
    resp.set_nd_content_hash(FileTransferHash {
        id: r.id,
        file_num: r.file_num,
        size: r.size,
        sha256: sha256.into(),
        ..Default::default()
    });
    let mut msg = Message::new();
    msg.set_file_response(resp);
    msg
}

impl TransferJob {
    /// Whether the digest of the current file offers its content hash. An
    /// answer to every file that is already decided makes hashing pointless.
    pub fn offers_content_hash(&self) -> bool {
        self.is_resume || self.default_overwrite_strategy.is_none()
    }

    /// The writing side: [`is_write_need_confirmation`], with the contents
    /// compared when the size and the time say the file at `path`, or its
    /// partial download, is the one `digest` describes.
    pub fn check_write(
        &mut self,
        is_resume: bool,
        path: &str,
        digest: &FileTransferDigest,
    ) -> ResultType<WriteCheck> {
        self.content_check.awaited = None;
        let found = is_write_need_confirmation(is_resume, path, digest)?;
        let known = match &found {
            DigestCheckResult::NeedConfirm(d) if digest.nd_content_hash && d.is_identical => d,
            _ => return Ok(WriteCheck::Known(found)),
        };
        let resumes = known.transferred_size > 0;
        let (local, size) = if resumes {
            (format!("{path}.download"), known.transferred_size)
        } else {
            (path.to_owned(), known.file_size)
        };
        if size == 0 || (!resumes && self.default_overwrite_strategy.is_some()) {
            return Ok(WriteCheck::Known(found));
        }

        let mut action = FileAction::new();
        action.set_nd_content_hash(FileTransferHashRequest {
            id: digest.id,
            file_num: digest.file_num,
            size,
            ..Default::default()
        });
        let mut request = Message::new();
        request.set_file_action(action);

        let (tx, rx) = oneshot::channel();
        self.content_check.awaited = Some(Awaited {
            file_num: digest.file_num,
            size,
            tx,
        });
        let ours = hash_in_background(
            PathBuf::from(local),
            size,
            Arc::downgrade(&self.content_check.alive),
        );
        let (path, digest) = (path.to_owned(), digest.clone());
        let result = async move {
            let (ours, theirs) = futures::join!(ours, rx);
            let theirs = theirs.ok()?;
            if ours.map_or(false, |ours| ours == theirs) {
                return Some(Ok(found));
            }
            log::info!(
                "id: {}, file_num: {}, the first {} bytes differ from the other side's",
                digest.id,
                digest.file_num,
                size
            );
            // A partial download that doesn't match leaves the question
            // whether there is a file to replace. That one wasn't compared.
            let other = if resumes {
                is_write_need_confirmation(false, &path, &digest)
            } else {
                Ok(found)
            };
            Some(other.map(|r| match r {
                DigestCheckResult::NeedConfirm(mut d) => {
                    d.is_identical = false;
                    d.transferred_size = 0;
                    DigestCheckResult::NeedConfirm(d)
                }
                r => r,
            }))
        };
        Ok(WriteCheck::Ask {
            request,
            result: Box::pin(result),
        })
    }

    /// The writing side: the other side's hash arrived.
    pub fn set_content_hash(&mut self, hash: FileTransferHash) {
        let awaited = self.content_check.awaited.take();
        match awaited {
            Some(a) if a.file_num == hash.file_num && a.size == hash.size => {
                a.tx.send(hash.sha256.to_vec()).ok();
            }
            awaited => self.content_check.awaited = awaited,
        }
    }

    /// The reading side: the answer to a request. It carries no hash when the
    /// request doesn't fit the file that waits for its confirmation, or while
    /// another one is being answered, so the other side never waits in vain.
    pub fn answer_content_hash(
        &self,
        r: &FileTransferHashRequest,
    ) -> BoxFuture<'static, Message> {
        let path = match (&self.data_source, self.files.get(self.file_num as usize)) {
            (DataSource::FilePath(p), Some(file))
                if self.r#type == JobType::Generic
                    && r.file_num == self.file_num
                    && self.file_is_waiting
                    && !self.file_confirmed =>
            {
                Self::join(p, &file.name)
            }
            _ => return Box::pin(futures::future::ready(new_content_hash(r, Vec::new()))),
        };
        let answering = self.content_check.answering.clone();
        if answering.swap(true, Ordering::SeqCst) {
            return Box::pin(futures::future::ready(new_content_hash(r, Vec::new())));
        }
        let hash = hash_in_background(path, r.size, Arc::downgrade(&self.content_check.alive));
        let r = r.clone();
        Box::pin(async move {
            let sha256 = hash.await.unwrap_or_default();
            answering.store(false, Ordering::SeqCst);
            new_content_hash(&r, sha256)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::FileDigest;
    use super::*;
    use serde_json::json;

    const TIME: i64 = 1_700_000_000;

    struct Dirs(PathBuf);

    impl Dirs {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("nd_content_{name}_{}", std::process::id()));
            std::fs::remove_dir_all(&root).ok();
            std::fs::create_dir_all(root.join("from")).unwrap();
            std::fs::create_dir_all(root.join("to")).unwrap();
            Self(root)
        }

        fn write(&self, name: &str, data: &[u8]) -> String {
            let path = self.0.join(name);
            std::fs::write(&path, data).unwrap();
            filetime::set_file_mtime(&path, filetime::FileTime::from_unix_time(TIME, 0)).unwrap();
            path.to_string_lossy().to_string()
        }

        fn path(&self, name: &str) -> String {
            self.0.join(name).to_string_lossy().to_string()
        }

        fn partial(&self, data: &[u8], size: usize) {
            self.write("to/a.txt.download", data);
            let digest = FileDigest {
                size: size as _,
                modified: TIME as _,
            };
            self.write("to/a.txt.digest", json!(digest).to_string().as_bytes());
        }

        /// The job that reads from/a.txt and waits for a confirmation, the
        /// one that writes to/a.txt, and the digest between them.
        async fn jobs(&self, resume: bool) -> (TransferJob, TransferJob, FileTransferDigest) {
            let mut reader = TransferJob::new_read(
                1,
                JobType::Generic,
                String::new(),
                DataSource::FilePath(self.0.join("from/a.txt")),
                0,
                false,
                false,
                true,
            )
            .unwrap();
            reader.is_resume = resume;
            let (last_modified, file_size) =
                reader.init_data_stream_for_cm().await.unwrap().unwrap();
            let mut writer = TransferJob::new_write(
                1,
                JobType::Generic,
                String::new(),
                DataSource::FilePath(self.0.join("to/a.txt")),
                0,
                false,
                false,
                true,
            )
            .with_files(vec![FileEntry {
                modified_time: last_modified,
                size: file_size,
                ..Default::default()
            }])
            .unwrap();
            writer.is_resume = resume;
            writer.set_digest(file_size, last_modified);
            let digest = FileTransferDigest {
                id: 1,
                last_modified,
                file_size,
                is_resume: resume,
                nd_content_hash: reader.offers_content_hash(),
                ..Default::default()
            };
            (reader, writer, digest)
        }
    }

    impl Drop for Dirs {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    /// Runs the check between two jobs: the reader answers the request.
    async fn check(
        reader: &TransferJob,
        writer: &mut TransferJob,
        path: &str,
        digest: &FileTransferDigest,
    ) -> DigestCheckResult {
        let (request, result) = match writer.check_write(digest.is_resume, path, digest).unwrap() {
            WriteCheck::Ask { request, result } => (request, result),
            WriteCheck::Known(_) => panic!("the contents were not compared"),
        };
        let answer = reader
            .answer_content_hash(request.file_action().nd_content_hash())
            .await;
        writer.set_content_hash(answer.file_response().nd_content_hash().clone());
        result.await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn only_equal_contents_count_as_identical() {
        for (theirs, identical) in [(&b"content"[..], true), (&b"CONTENT"[..], false)] {
            let dirs = Dirs::new(&format!("identical_{identical}"));
            dirs.write("from/a.txt", b"content");
            let path = dirs.write("to/a.txt", theirs);
            let (reader, mut writer, digest) = dirs.jobs(false).await;
            let r = check(&reader, &mut writer, &path, &digest).await;
            assert!(
                matches!(&r, DigestCheckResult::NeedConfirm(d) if d.is_identical == identical),
                "{identical}"
            );
        }
    }

    #[tokio::test]
    async fn a_transfer_resumes_only_after_the_bytes_the_other_side_has_too() {
        let dirs = Dirs::new("resume");
        dirs.write("from/a.txt", b"new content");
        let path = dirs.path("to/a.txt");

        dirs.partial(b"new ", 11);
        let (reader, mut writer, digest) = dirs.jobs(true).await;
        let r = check(&reader, &mut writer, &path, &digest).await;
        assert!(
            matches!(r, DigestCheckResult::NeedConfirm(d) if d.is_identical && d.transferred_size == 4)
        );

        // The first bytes are those of an older file with the same size and time
        dirs.partial(b"old ", 11);
        let (reader, mut writer, digest) = dirs.jobs(true).await;
        let r = check(&reader, &mut writer, &path, &digest).await;
        assert!(matches!(r, DigestCheckResult::NoSuchFile));

        // A file that is there stays until it is replaced as a whole
        dirs.write("to/a.txt", b"their own file");
        let r = check(&reader, &mut writer, &path, &digest).await;
        assert!(
            matches!(r, DigestCheckResult::NeedConfirm(d) if !d.is_identical && d.transferred_size == 0)
        );
        writer
            .confirm(&FileTransferSendConfirmRequest {
                id: 1,
                union: Some(file_transfer_send_confirm_request::Union::OffsetBlk(0)),
                ..Default::default()
            })
            .await;
        writer
            .write(FileTransferBlock {
                id: 1,
                data: b"new ".to_vec().into(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"their own file");
    }

    #[tokio::test]
    async fn an_app_without_content_hashes_is_not_asked() {
        let dirs = Dirs::new("older_app");
        dirs.write("from/a.txt", b"content");
        let path = dirs.write("to/a.txt", b"CONTENT");
        let (_reader, mut writer, mut digest) = dirs.jobs(false).await;
        digest.nd_content_hash = false;
        assert!(matches!(
            writer.check_write(false, &path, &digest).unwrap(),
            WriteCheck::Known(DigestCheckResult::NeedConfirm(d)) if d.is_identical
        ));
    }

    #[tokio::test]
    async fn a_request_that_does_not_fit_gets_no_hash() {
        let dirs = Dirs::new("refused");
        dirs.write("from/a.txt", b"content");
        let (mut reader, writer, _) = dirs.jobs(false).await;
        let request = |file_num, size| FileTransferHashRequest {
            id: 1,
            file_num,
            size,
            ..Default::default()
        };
        async fn hash(job: &TransferJob, r: FileTransferHashRequest) -> usize {
            let answer = job.answer_content_hash(&r).await;
            answer.file_response().nd_content_hash().sha256.len()
        }
        assert_eq!(hash(&reader, request(0, 7)).await, 32);
        assert_eq!(hash(&reader, request(0, 8)).await, 0, "longer than the file");
        assert_eq!(hash(&reader, request(1, 7)).await, 0, "another file");
        assert_eq!(hash(&writer, request(0, 7)).await, 0, "a job that writes");
        reader.set_file_confirmed(true);
        assert_eq!(hash(&reader, request(0, 7)).await, 0, "already confirmed");
    }

    #[tokio::test]
    async fn a_check_ends_with_its_job() {
        let dirs = Dirs::new("cancelled");
        dirs.write("from/a.txt", b"content");
        let path = dirs.write("to/a.txt", b"content");
        let (_reader, mut writer, digest) = dirs.jobs(false).await;
        let result = match writer.check_write(false, &path, &digest).unwrap() {
            WriteCheck::Ask { result, .. } => result,
            WriteCheck::Known(_) => panic!("the contents were not compared"),
        };
        drop(writer);
        assert!(result.await.is_none());
    }
}
