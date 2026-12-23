//! The pictures of the shown product, as this terminal can draw them.

use std::collections::HashMap;
use std::io::Cursor;

use image::{DynamicImage, ImageFormat, ImageReader};
use ratatui_image::picker::Picker;
use ratatui_image::protocol::StatefulProtocol;
use zweidraehte_editor::ProductEditor;
use zweidraehte_editor::product::Picture;

pub(super) struct Pictures {
    /// Belongs to the terminal, and stays when another product is shown.
    picker: Picker,
    /// Each decoded picture with its size in pixels, by the ID the product
    /// refers to it with.
    cache: HashMap<String, (StatefulProtocol, (u32, u32))>,
}

impl Default for Pictures {
    fn default() -> Self {
        Self { picker: Picker::halfblocks(), cache: HashMap::new() }
    }
}

/// Decode by what the file holds, or else by what its name says.
fn decode(picture: &Picture) -> Option<DynamicImage> {
    let reader = ImageReader::new(Cursor::new(&picture.bytes)).with_guessed_format().ok()?;
    let format = reader.format().or_else(|| ImageFormat::from_path(&picture.file_name).ok())?;

    image::load_from_memory_with_format(&picture.bytes, format).ok()
}

impl Pictures {
    /// Detect the terminal's image protocol after terminal setup and before
    /// the event loop reads from it.
    pub(super) fn initialize_picker(&mut self) {
        // A timed-out ratatui-image query leaves its stdin worker blocked.
        // tmux and screen can swallow the response, after which that worker
        // consumes the application's key events.
        // See https://github.com/ratatui/ratatui-image/issues/87.
        self.picker = if terminal_multiplexer_active() {
            Picker::halfblocks()
        } else {
            Picker::from_query_stdio().unwrap_or_else(|_| Picker::halfblocks())
        };
        self.cache.clear();
    }

    /// Another product is shown, whose IDs may be the same.
    pub(super) fn clear(&mut self) {
        self.cache.clear();
    }

    pub(super) fn load(&mut self, product: &ProductEditor, ref_id: &str) -> Option<&mut StatefulProtocol> {
        self.entry(product, ref_id).map(|(protocol, _)| protocol)
    }

    fn entry(&mut self, product: &ProductEditor, ref_id: &str) -> Option<&mut (StatefulProtocol, (u32, u32))> {
        if !self.cache.contains_key(ref_id) {
            let image = decode(&product.picture(ref_id)?)?;
            let size = (image.width(), image.height());

            self.cache.insert(ref_id.to_owned(), (self.picker.new_resize_protocol(image), size));
        }

        self.cache.get_mut(ref_id)
    }

    /// The image's display extent in terminal cells, downscaled to fit
    /// `max_cols` columns (aspect preserved).
    ///
    /// The extent is computed against a fixed logical cell of 8×16 px —
    /// the classic 96-dpi terminal cell — rather than the terminal's
    /// actual font size. Pictures are sized in logical pixels, so their
    /// size tracks the text around them; using device pixels instead
    /// made images shrink to half on a HiDPI terminal. The renderer
    /// pairs this with `Resize::Scale`, which fills the resulting area
    /// on any backend.
    pub(super) fn cell_size(&mut self, product: &ProductEditor, ref_id: &str, max_cols: u16) -> Option<(u16, u16)> {
        const CELL_W: f64 = 8.0;
        const CELL_H: f64 = 16.0;

        let (_, (img_w, img_h)) = *self.entry(product, ref_id)?;
        if img_w == 0 || img_h == 0 || max_cols == 0 {
            return None;
        }

        let max_px = f64::from(max_cols) * CELL_W;
        let scale = (max_px / f64::from(img_w)).min(1.0);
        let cols = (f64::from(img_w) * scale / CELL_W).ceil().max(1.0) as u16;
        let rows = (f64::from(img_h) * scale / CELL_H).ceil().max(1.0) as u16;
        Some((cols, rows))
    }
}

fn terminal_multiplexer_active() -> bool {
    std::env::var_os("TMUX").is_some() || std::env::var_os("STY").is_some()
}
