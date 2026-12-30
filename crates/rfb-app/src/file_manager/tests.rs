use std::collections::BTreeMap;
use std::fs;
use std::time::{Duration, Instant};

use rfb_client::QueueReceiver;
use rfb_core::ServerMessage;
use rfb_core::file_transfer::encode_win32_find_data;
use rfb_server::ServerFileTransfer;

use super::transfers::MAX_QUEUED_INPUTS;
use super::*;
use crate::disk::UPLOAD_CHUNK_BYTES;
use crate::i18n::Locale;

type Receiver = QueueReceiver<SessionInput>;
type Sender = QueueSender<SessionInput>;

/// A folder that is deleted at the end of the test.
struct TempFolder(PathBuf);

impl TempFolder {
    fn new(name: &str) -> std::io::Result<Self> {
        let path = std::env::temp_dir().join(format!("rustvnc-fm-{}-{name}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Repeats `step` until it returns a value, as the window does while the disk works.
fn wait_for<T>(mut step: impl FnMut() -> Option<T>) -> T {
    let limit = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(value) = step() {
            return value;
        }
        assert!(Instant::now() < limit, "the transfer does not continue");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn entry(name: &str, is_dir: bool) -> RemoteFileEntry {
    RemoteFileEntry {
        name: name.to_owned(),
        is_dir,
        size: 3,
        modified_unix: 0,
    }
}

fn manager(local_dir: &Path) -> FileManagerState {
    let mut files = FileManagerState {
        remote_supported: true,
        remote_listed: true,
        local_dir: local_dir.to_path_buf(),
        ..FileManagerState::default()
    };
    files.transfers.locale = Locale::En;
    files
}

fn status(files: &FileManagerState, index: usize) -> &TransferStatus {
    &files.transfers.items[index].status
}

/// The file manager connected to the file transfer of our own server.
struct Connected {
    files: FileManagerState,
    server: ServerFileTransfer,
    tx: Sender,
    rx: Receiver,
}

impl Connected {
    fn new(local: &Path, remote: &Path) -> Self {
        let (tx, rx) = rfb_client::queue();
        Self {
            files: manager(local),
            server: ServerFileTransfer::new(1, Some(remote.to_path_buf())),
            tx,
            rx,
        }
    }

    fn answer(&mut self, message: ServerMessage) {
        let ServerMessage::FileTransfer {
            op,
            param,
            size,
            payload,
        } = message
        else {
            return;
        };
        self.files.on_server_packet(op, param, size, &payload);
    }

    /// One round trip. The server handles one packet, then sends one part of a download.
    fn step(&mut self) {
        self.files.poll(&self.tx);
        if let Ok(SessionInput::SendFileTransfer {
            op,
            param,
            size,
            payload,
        }) = self.rx.try_recv()
        {
            for reply in self.server.handle_message(op, param, size, &payload) {
                self.answer(reply);
            }
        }
        if let Some(message) = self.server.next_download_message() {
            self.answer(message);
        }
    }

    fn finish(&mut self) {
        wait_for(|| {
            self.step();
            let done = self
                .files
                .transfers
                .items
                .iter()
                .all(|i| !i.is_unfinished());
            (done && self.tx.waiting() == 0).then_some(())
        });
    }
}

/// Every file with its content; folders end in `/`.
fn content(root: &Path) -> std::io::Result<BTreeMap<String, Vec<u8>>> {
    let mut found = BTreeMap::new();
    let mut open = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = open.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if entry.file_type()?.is_dir() {
                found.insert(format!("{name}/"), Vec::new());
                open.push((entry.path(), format!("{name}/")));
            } else {
                found.insert(name, fs::read(entry.path())?);
            }
        }
    }
    Ok(found)
}

#[test]
fn folders_arrive_complete_in_both_directions() -> std::io::Result<()> {
    let temp = TempFolder::new("folders")?;
    let (local, remote) = (temp.0.join("local"), temp.0.join("remote"));
    let source = local.join("Proje ğüş");
    fs::create_dir_all(source.join("derin/boş"))?;
    fs::create_dir_all(source.join("derin/resimler"))?;
    fs::create_dir_all(&remote)?;
    fs::write(source.join("not.txt"), "merhaba")?;
    fs::write(source.join("boş.txt"), "")?;
    fs::write(source.join("derin/İki.bin"), vec![7; 150_000])?;
    fs::write(source.join("derin/resimler/a.png"), [1, 2, 3])?;
    let expected = content(&source)?;
    assert_eq!(expected.len(), 7);

    let mut session = Connected::new(&local, &remote);
    assert_eq!(session.files.enqueue_upload(&source), Ok(()));
    session.finish();
    assert_eq!(*status(&session.files, 0), TransferStatus::Completed);
    let item = &session.files.transfers.items[0];
    assert_eq!((item.bytes_done, item.total_bytes), (150_010, 150_010));
    let all = FolderProgress {
        scanned: true,
        files_done: 4,
        files_total: 4,
    };
    assert_eq!(item.folder, Some(all));
    assert_eq!(content(&remote.join("Proje ğüş"))?, expected);
    // The list of remote files is read again.
    wait_for(|| {
        session.step();
        (session.files.remote_entries.len() == 1).then_some(())
    });

    // Sending it again asks first, then replaces the files.
    fs::write(source.join("not.txt"), "yeni")?;
    assert_eq!(session.files.enqueue_upload(&source), Ok(()));
    assert_eq!(session.files.transfers.items.len(), 1);
    assert_eq!(session.files.answer_overwrite(true), Ok(()));
    session.finish();
    assert_eq!(*status(&session.files, 1), TransferStatus::Completed);
    assert_eq!(fs::read(remote.join("Proje ğüş/not.txt"))?, b"yeni");

    let target = temp.0.join("target");
    fs::create_dir_all(&target)?;
    session.files.local_dir.clone_from(&target);
    let folder = entry("Proje ğüş", true);
    assert_eq!(session.files.enqueue_download(&folder), Ok(()));
    session.finish();
    assert_eq!(*status(&session.files, 2), TransferStatus::Completed);
    assert_eq!(session.files.transfers.items[2].folder, Some(all));
    assert_eq!(content(&target.join("Proje ğüş"))?, content(&source)?);
    Ok(())
}

#[test]
fn a_failed_file_does_not_stop_the_folder() -> std::io::Result<()> {
    let temp = TempFolder::new("partial")?;
    let (local, remote) = (temp.0.join("local"), temp.0.join("remote"));
    fs::create_dir_all(local.join("set"))?;
    // The server cannot replace a folder with a file.
    fs::create_dir_all(remote.join("set/a.txt"))?;
    fs::write(local.join("set/a.txt"), "a")?;
    fs::write(local.join("set/b.txt"), "b")?;
    let mut session = Connected::new(&local, &remote);
    assert_eq!(session.files.enqueue_upload(&local.join("set")), Ok(()));
    session.finish();
    match status(&session.files, 0) {
        TransferStatus::Failed(message) => assert!(message.contains("\na.txt: "), "{message}"),
        other => panic!("unexpected status {other:?}"),
    }
    assert_eq!(fs::read(remote.join("set/b.txt"))?, b"b");
    Ok(())
}

#[test]
fn cancelling_leaves_the_other_transfers_alone() -> std::io::Result<()> {
    let temp = TempFolder::new("cancel")?;
    let (local, remote) = (temp.0.join("local"), temp.0.join("remote"));
    fs::create_dir_all(&local)?;
    fs::create_dir_all(&remote)?;
    let big = vec![5; UPLOAD_CHUNK_BYTES * 12];
    fs::write(remote.join("big"), &big)?;
    fs::write(remote.join("small"), "small")?;
    fs::write(local.join("up"), &big)?;
    fs::write(local.join("last"), "last")?;

    // Cancelled after a different number of steps each time, also before the first answer.
    for steps in 0..14 {
        for name in ["big", "small"] {
            let _ = fs::remove_file(local.join(name));
        }
        for name in ["up", "last"] {
            let _ = fs::remove_file(remote.join(name));
        }
        let mut session = Connected::new(&local, &remote);
        let files = &mut session.files;
        assert_eq!(files.enqueue_download(&entry("big", false)), Ok(()));
        assert_eq!(files.enqueue_download(&entry("small", false)), Ok(()));
        assert_eq!(files.enqueue_upload(&local.join("up")), Ok(()));
        assert_eq!(files.enqueue_upload(&local.join("last")), Ok(()));
        for _ in 0..steps {
            session.step();
        }
        session.files.transfers.cancel(1);
        wait_for(|| {
            session.step();
            (session.files.transfers.items[1].status == TransferStatus::Completed).then_some(())
        });
        for _ in 0..steps {
            session.step();
        }
        session.files.transfers.cancel(3);
        session.finish();
        if *status(&session.files, 0) == TransferStatus::Completed {
            assert!(steps >= 13, "everything had arrived");
            assert_eq!(fs::read(local.join("big"))?, big);
        } else {
            assert_eq!(*status(&session.files, 0), TransferStatus::Cancelled);
            assert!(!local.join("big").exists());
        }
        assert_eq!(*status(&session.files, 2), TransferStatus::Cancelled);
        assert_eq!(*status(&session.files, 3), TransferStatus::Completed);
        assert_eq!(fs::read(local.join("small"))?, b"small", "after {steps}");
        assert_eq!(fs::read(remote.join("last"))?, b"last", "after {steps}");
        assert!(!remote.join("up").exists());
    }

    // Cancelling a waiting transfer does not touch the running one.
    for name in ["big", "small"] {
        let _ = fs::remove_file(local.join(name));
    }
    let mut session = Connected::new(&local, &remote);
    let files = &mut session.files;
    assert_eq!(files.enqueue_download(&entry("big", false)), Ok(()));
    assert_eq!(files.enqueue_download(&entry("small", false)), Ok(()));
    session.step();
    session.files.transfers.cancel(2);
    session.finish();
    assert_eq!(*status(&session.files, 0), TransferStatus::Completed);
    assert_eq!(fs::read(local.join("big"))?, big);
    Ok(())
}

#[test]
fn names_from_the_server_stay_in_the_folder() -> std::io::Result<()> {
    let temp = TempFolder::new("names")?;
    let mut files = manager(&temp.0);
    assert!(
        files
            .enqueue_download(&entry("../outside.txt", false))
            .is_err()
    );
    assert!(files.transfers.items.is_empty());

    let (tx, mut rx) = rfb_client::queue();
    assert_eq!(files.enqueue_download(&entry("set", true)), Ok(()));
    files.poll(&tx);
    assert!(rx.try_recv().is_ok());
    for (name, is_dir) in [
        ("..", true),
        (".", true),
        ("../evil", true),
        ("a/../../evil", false),
        ("ok.txt", false),
    ] {
        let data = encode_win32_find_data(&entry(name, is_dir));
        files.on_server_packet(FileTransferOp::DirPacket, ft_param::A_DIRECTORY, 0, &data);
    }
    files.on_server_packet(FileTransferOp::DirPacket, ft_param::A_DIRECTORY, 0, &[]);
    // Only the good file is requested.
    let request = wait_for(|| {
        files.poll(&tx);
        rx.try_recv().ok()
    });
    match request {
        SessionInput::SendFileTransfer {
            op: FileTransferOp::FileTransferRequest,
            payload,
            ..
        } => assert_eq!(payload, b"/set/ok.txt"),
        other => panic!("unexpected packet {other:?}"),
    }
    files.on_server_packet(FileTransferOp::FileHeader, 0, 1, b"/set/ok.txt");
    files.on_server_packet(FileTransferOp::FilePacket, 0, 0, b"x");
    files.on_server_packet(FileTransferOp::EndOfFile, 0, 0, &[]);
    wait_for(|| {
        files.poll(&tx);
        (!files.transfers.items[0].is_unfinished()).then_some(())
    });
    assert!(matches!(status(&files, 0), TransferStatus::Failed(m) if m.starts_with("2 items")));
    let names: Vec<_> = content(&temp.0)?.into_keys().collect();
    assert_eq!(names, ["set/", "set/ok.txt"]);
    Ok(())
}

#[test]
fn downloads_ask_first_and_keep_the_old_file_until_they_are_complete() -> std::io::Result<()> {
    let temp = TempFolder::new("overwrite")?;
    let target = temp.0.join("a.txt");
    fs::write(&target, "old")?;
    let mut files = manager(&temp.0);
    let (tx, _rx) = rfb_client::queue();

    assert_eq!(files.enqueue_download(&entry("a.txt", false)), Ok(()));
    assert!(files.transfers.items.is_empty());
    assert_eq!(files.answer_overwrite(false), Ok(()));
    assert!(files.pending_overwrites.is_empty() && files.transfers.items.is_empty());

    for (sent, expected) in [("ne", "old"), ("new!", "old"), ("new", "new")] {
        assert_eq!(files.enqueue_download(&entry("a.txt", false)), Ok(()));
        // Opening another folder must not redirect the confirmed download.
        files.local_dir = temp.0.join("elsewhere");
        files.remote_dir = "/elsewhere".to_owned();
        assert_eq!(files.answer_overwrite(true), Ok(()));
        files.local_dir.clone_from(&temp.0);
        files.remote_dir = "/".to_owned();
        let (tx, mut rx) = rfb_client::queue();
        files.poll(&tx);
        assert!(matches!(
            rx.try_recv(),
            Ok(SessionInput::SendFileTransfer { payload, .. }) if payload == b"/a.txt"
        ));
        files.on_server_packet(FileTransferOp::FileHeader, 0, 3, b"/a.txt");
        files.on_server_packet(FileTransferOp::FilePacket, 0, 0, sent.as_bytes());
        files.on_server_packet(FileTransferOp::EndOfFile, 0, 0, &[]);
        wait_for(|| {
            files.poll(&tx);
            let last = files.transfers.items.last()?;
            (!last.is_unfinished()).then_some(())
        });
        assert_eq!(fs::read_to_string(&target)?, expected);
    }
    assert_eq!(files.transfers.items[2].status, TransferStatus::Completed);
    // The local list is read again, and no temporary file is left.
    wait_for(|| {
        files.poll(&tx);
        let names: Vec<_> = files
            .local_entries
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        (names == ["a.txt"]).then_some(())
    });
    Ok(())
}

#[test]
fn dir_packets_accumulate_until_empty_marker() {
    let mut files = manager(Path::new("."));
    files.open_remote("/a".to_owned());
    let list = |files: &mut FileManagerState, name: &str, is_dir| {
        let data = encode_win32_find_data(&entry(name, is_dir));
        files.on_server_packet(FileTransferOp::DirPacket, ft_param::A_DIRECTORY, 0, &data);
    };
    list(&mut files, "z.txt", false);
    list(&mut files, "docs", true);
    assert!(
        files.remote_entries.is_empty(),
        "wait for end-of-dir marker"
    );
    // The user opens another folder before the first list is complete.
    files.open_remote("/b".to_owned());
    let end = |files: &mut FileManagerState, size| {
        files.on_server_packet(FileTransferOp::DirPacket, ft_param::A_DIRECTORY, size, &[]);
    };
    end(&mut files, 0);
    assert_eq!(files.remote_entries.len(), 0);
    list(&mut files, "y", false);
    list(&mut files, "x", true);
    end(&mut files, FT_ERROR_SIZE);
    let names: Vec<_> = files
        .remote_entries
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(names, ["x", "y"]);
    assert!(files.status_message.is_some(), "the list is incomplete");
}

#[test]
fn uploads_leave_queue_room_for_user_input() -> std::io::Result<()> {
    let temp = TempFolder::new("room")?;
    let path = temp.0.join("room.bin");
    fs::write(&path, vec![1; UPLOAD_CHUNK_BYTES * 20])?;
    let mut files = manager(&temp.0);
    assert_eq!(files.enqueue_upload(&path), Ok(()));
    let (tx, mut rx) = rfb_client::queue();
    files.poll(&tx);
    assert!(rx.try_recv().is_ok()); // the offer
    assert!(!files.is_busy(), "nothing to do until the server answers");
    files.on_server_packet(FileTransferOp::FileAcceptHeader, 0, 0, &[]);
    wait_for(|| {
        files.poll(&tx);
        (tx.waiting() >= MAX_QUEUED_INPUTS).then_some(())
    });
    for _ in 0..10 {
        files.poll(&tx);
    }
    assert_eq!(tx.waiting(), MAX_QUEUED_INPUTS);
    assert!(files.is_busy());

    files.fail_unfinished("closed");
    assert_eq!(
        *status(&files, 0),
        TransferStatus::Failed("closed".to_owned())
    );
    Ok(())
}

#[test]
fn changed_or_rejected_uploads_are_not_reported_as_done() -> std::io::Result<()> {
    let temp = TempFolder::new("changed")?;
    let path = temp.0.join("changed.bin");
    // The file shrinks (0 bytes) or grows (more than announced) after it was queued.
    for new_len in [0, UPLOAD_CHUNK_BYTES + 5] {
        fs::write(&path, [1; 100])?;
        let mut files = manager(&temp.0);
        assert_eq!(files.enqueue_upload(&path), Ok(()));
        let (tx, mut rx) = rfb_client::queue();
        files.poll(&tx);
        fs::write(&path, vec![2; new_len])?;
        files.on_server_packet(FileTransferOp::FileAcceptHeader, 0, 0, &[]);
        wait_for(|| {
            files.poll(&tx);
            matches!(status(&files, 0), TransferStatus::Failed(_)).then_some(())
        });
        let mut saw_abort = false;
        while let Ok(SessionInput::SendFileTransfer { op, .. }) = rx.try_recv() {
            saw_abort |= op == FileTransferOp::AbortFileTransfer;
            assert_ne!(op, FileTransferOp::EndOfFile);
        }
        assert!(saw_abort);
    }

    // An empty file is a valid upload, and the server may still refuse it.
    fs::write(&path, [])?;
    let mut files = manager(&temp.0);
    assert_eq!(files.enqueue_upload(&path), Ok(()));
    let (tx, _rx) = rfb_client::queue();
    files.poll(&tx);
    let refused = FileTransferOp::FileAcceptHeader;
    files.on_server_packet(refused, 0, FT_ERROR_SIZE, b"denied");
    assert_eq!(
        *status(&files, 0),
        TransferStatus::Failed("denied".to_owned())
    );
    Ok(())
}

#[test]
fn dropped_files_wait_for_the_remote_list() -> std::io::Result<()> {
    let temp = TempFolder::new("drop")?;
    let (local, remote) = (temp.0.join("local"), temp.0.join("remote"));
    fs::create_dir_all(&local)?;
    fs::create_dir_all(&remote)?;
    fs::write(local.join("same"), "new")?;
    fs::write(local.join("other"), "other")?;
    fs::write(remote.join("same"), "old")?;
    let mut session = Connected::new(&local, &remote);
    session.files.remote_listed = false;
    for name in ["same", "other"] {
        assert_eq!(session.files.enqueue_upload(&local.join(name)), Ok(()));
    }
    wait_for(|| {
        session.step();
        remote.join("other").exists().then_some(())
    });
    assert_eq!(session.files.pending_overwrites.len(), 1);
    assert_eq!(fs::read(remote.join("same"))?, b"old");
    Ok(())
}
