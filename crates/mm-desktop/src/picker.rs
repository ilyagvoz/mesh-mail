//! The system's file dialogs: choosing files to attach, and choosing where
//! to save a received one.
//!
//! The app reaches them only through [`FilePicker`], so the headless tests
//! stand in their own answers and never open a window. [`SystemPicker`] is
//! the real one, built on `rfd`: the native dialog on Windows and macOS; on
//! Linux and the BSDs the XDG Desktop Portal (which shows the GNOME or KDE
//! dialog, under X11 and Wayland alike), or `zenity` where no portal runs.
//! It loads `libdbus` at run time, so building needs no system libraries.
//! Where neither a portal nor `zenity` is there, a dialog comes back empty,
//! as if cancelled; typing a path and saving to Downloads still work.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

/// A dialog's answer, on its way.
pub type Pick<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Opens the system's file dialogs.
pub trait FilePicker: Send + Sync {
    /// Lets the user choose files to attach. Empty when they cancel.
    fn open_files(&self) -> Pick<Vec<PathBuf>>;

    /// Lets the user choose where to save a file called `name`. `None`
    /// when they cancel. The system's dialog asks before replacing a file
    /// (zenity is told to; the others do so by default).
    fn save_file(&self, name: &str) -> Pick<Option<PathBuf>>;
}

/// The operating system's own dialogs.
///
/// Each dialog starts in the call itself, on the calling thread (the app's
/// main thread, in `update`), and only its answer is awaited elsewhere:
/// macOS builds its panels from the main thread only.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemPicker;

impl FilePicker for SystemPicker {
    fn open_files(&self) -> Pick<Vec<PathBuf>> {
        let mut dialog = rfd::AsyncFileDialog::new().set_title("Attach files");
        if let Some(home) = home_dir() {
            dialog = dialog.set_directory(home);
        }
        let pick = dialog.pick_files();
        Box::pin(async move {
            pick.await
                .unwrap_or_default()
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect()
        })
    }

    fn save_file(&self, name: &str) -> Pick<Option<PathBuf>> {
        let mut dialog = rfd::AsyncFileDialog::new()
            .set_title("Save attachment")
            .set_file_name(name);
        let downloads = downloads_dir();
        if downloads.is_dir() {
            dialog = dialog.set_directory(downloads);
        }
        let save = dialog.save_file();
        Box::pin(async move { save.await.map(|f| f.path().to_path_buf()) })
    }
}

/// The user's home folder, if the system says where it is.
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// The user's Downloads folder (or `./Downloads` with no home folder).
pub(crate) fn downloads_dir() -> PathBuf {
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Downloads")
}
