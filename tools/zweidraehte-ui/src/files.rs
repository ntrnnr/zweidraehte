//! The file dialogs of the system.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;

use eframe::egui::Context;
use rfd::FileHandle;

/// A file dialog while it is open. It runs beside the window, which goes on
/// drawing. `T` is what the file is for.
pub struct FilePicker<T> {
    open: Option<(T, Receiver<Option<PathBuf>>)>,
}

impl<T> Default for FilePicker<T> {
    fn default() -> Self {
        Self { open: None }
    }
}

impl<T> FilePicker<T> {
    /// Wait for the answer of `dialog`, unless another one is open already.
    ///
    /// A dialog has to be made on the thread of the window on some systems, but
    /// may be waited for on another one.
    pub fn show(
        &mut self,
        context: &Context,
        purpose: T,
        dialog: impl Future<Output = Option<FileHandle>> + Send + 'static,
    ) {
        if self.open.is_some() {
            return;
        }

        let (sender, receiver) = channel();
        let context = context.clone();
        thread::spawn(move || {
            let file = pollster::block_on(dialog).map(|file| file.path().to_path_buf());

            // Without a receiver the window is gone, and nobody asks.
            let _ = sender.send(file);
            context.request_repaint();
        });

        self.open = Some((purpose, receiver));
    }

    /// The file, once the user has chosen one.
    pub fn take(&mut self) -> Option<(T, PathBuf)> {
        let answer = match self.open.as_ref()?.1.try_recv() {
            Err(TryRecvError::Empty) => return None,
            Ok(answer) => answer,
            // The dialog could not be shown.
            Err(TryRecvError::Disconnected) => None,
        };
        let (purpose, _) = self.open.take()?;

        answer.map(|file| (purpose, file))
    }
}
