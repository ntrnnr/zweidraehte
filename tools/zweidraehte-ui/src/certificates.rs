//! The certificates of the devices: a list of all in the project, and the
//! dialog that adds some from their labels.
//!
//! A label has the serial number of its device, so a certificate can be added
//! before anyone knows which device of the project it will be. The text comes
//! from the keyboard, which is also what a handheld scanner is, or from the QR
//! codes in image files and in a pasted image.
// TODO: read the codes with a camera.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;

use eframe::egui::{ColorImage, Context, Event, Frame, Key, Label, RichText, ScrollArea, Spinner, Ui, ViewportCommand};
use image::imageops::{FilterType, resize};
use image::{GrayImage, ImageReader, Luma};
use rqrr::PreparedImage;
use zweidraehte_editor::Session;
use zweidraehte_editor::error_message;
use zweidraehte_editor::keys::{EditableKey, ProjectCertificate};
use zweidraehte_project::{AuthoredProject, ProjectDeviceId, format_serial, parse_fdsk};

use crate::columns::Column;
use crate::contents::{Content, Tab, individual_address_cell, name_or};
use crate::dialog::{self, Choice, Heading, field};
use crate::icons;
use crate::language::texts;
use crate::navigation::Item;
use crate::table::{Cell, Row, Table};
use crate::theme::Palette;
use crate::widgets::icon_button;

/// The kinds of image files that can be read.
pub const IMAGE_FILES: [&str; 6] = ["png", "jpg", "jpeg", "webp", "bmp", "gif"];

/// How high the list in the dialog gets before it scrolls.
const LIST_HEIGHT: f32 = 240.0;

// ================================================================================
// The list
// ================================================================================

/// All certificates of the project. `None` where they cannot be read, which
/// the properties of the project say with the reason.
pub fn tab(session: &Session) -> Option<Tab> {
    let project = session.editor().project();
    let columns = vec![
        Column::of_icons(),
        Column::new("serial_number", texts().serial_number, 140.0),
        Column::new("address", texts().address, 80.0),
        Column::new("device", texts().device, 280.0),
    ];

    let rows = session.editor().certificates().ok()?.into_iter().map(|certificate| {
        let device = certificate.device.as_ref().and_then(|id| project.devices.get(id));
        let serial = certificate.serial.map(|serial| format_serial(&serial)).unwrap_or_default();

        Row {
            key: Item::Certificate(certificate.key).into(),
            cells: vec![
                Cell::icon(Some(icons::CERTIFICATE)),
                Cell::text(serial),
                device.map_or(Cell::text(""), |device| individual_address_cell(device.address)),
                Cell::text(device.map_or(texts().no_device_yet, |device| name_or(&device.labels, device.id.as_str()))),
            ],
        }
    });

    Some(Tab {
        title: texts().certificates,
        icon: icons::CERTIFICATE,
        content: Content::Table(Box::new(Table::new("certificates", columns, rows.collect()).sorted_by(1))),
    })
}

/// The device that the certificate stored as `key` is for.
pub fn device_of<'a>(project: &'a AuthoredProject, key: &'a EditableKey) -> Option<&'a ProjectDeviceId> {
    match key {
        EditableKey::DeviceFdsk(id) => Some(id),
        EditableKey::Certificate(serial) => device_with(project, *serial),
        _ => None,
    }
}

/// The serial number that the certificate stored as `key` is for.
pub fn serial_of(project: &AuthoredProject, key: &EditableKey) -> Option<[u8; 6]> {
    match key {
        EditableKey::Certificate(serial) => Some(*serial),
        _ => project.devices.get(device_of(project, key)?)?.serial,
    }
}

fn device_with(project: &AuthoredProject, serial: [u8; 6]) -> Option<&ProjectDeviceId> {
    project.devices.values().find(|device| device.serial == Some(serial)).map(|device| &device.id)
}

/// What the certificate is called: after its device, or by the serial number.
pub fn name(project: &AuthoredProject, key: &EditableKey) -> String {
    let device = device_of(project, key).and_then(|id| project.devices.get(id));

    match (device, key) {
        (Some(device), _) => format!("{} {}", device.address, name_or(&device.labels, device.id.as_str())),
        (None, EditableKey::Certificate(serial)) => format_serial(serial),
        (None, _) => String::new(),
    }
}

// ================================================================================
// Reading QR codes
// ================================================================================

/// The texts of the QR codes in `image`.
///
/// A photo has more pixels than its codes need, and with them the noise that
/// hides a code from the search. So smaller versions are searched as well, as
/// not every code of a photo with several is found at the same size.
fn codes_in(image: &GrayImage) -> Vec<String> {
    let mut texts: Vec<String> = Vec::new();

    for divisor in [1, 2, 4] {
        let (width, height) = (image.width() / divisor, image.height() / divisor);
        // The smallest code has 21 modules, with 4 around it on each side.
        if width.min(height) < 29 {
            break;
        }

        let smaller = (divisor > 1).then(|| resize(image, width, height, FilterType::Triangle));
        let image = smaller.as_ref().unwrap_or(image);
        let mut prepared = PreparedImage::prepare_from_greyscale(width as usize, height as usize, |x, y| {
            image.get_pixel(x as u32, y as u32).0[0]
        });

        for (_, text) in prepared.detect_grids().iter().filter_map(|grid| grid.decode().ok()) {
            if !texts.contains(&text) {
                texts.push(text);
            }
        }
    }

    texts
}

/// How bright a pixel is on white paper, which is what a transparent image is
/// meant for.
fn brightness(red: u8, green: u8, blue: u8, alpha: u8) -> Luma<u8> {
    let colour = (299 * u32::from(red) + 587 * u32::from(green) + 114 * u32::from(blue)) / 1000;
    let alpha = u32::from(alpha);

    Luma([((colour * alpha + 255 * (255 - alpha)) / 255) as u8])
}

/// Where an image comes from.
enum Source {
    File(PathBuf),
    Pasted(Arc<ColorImage>),
}

impl Source {
    fn name(&self) -> String {
        match self {
            Self::File(path) => path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned(),
            Self::Pasted(_) => texts().pasted_image.to_owned(),
        }
    }

    /// The text of every certificate in the image. Other codes, such as the
    /// link to a manual, are left out.
    fn read(&self) -> Result<Vec<String>, String> {
        let image = match self {
            Self::File(path) => {
                let reader = ImageReader::open(path).and_then(ImageReader::with_guessed_format);
                let decoded = reader.map_err(|error| error.to_string())?.decode().map_err(|error| error.to_string())?;
                let pixels = decoded.to_rgba8();

                GrayImage::from_fn(pixels.width(), pixels.height(), |x, y| {
                    let [red, green, blue, alpha] = pixels.get_pixel(x, y).0;
                    brightness(red, green, blue, alpha)
                })
            }
            Self::Pasted(image) => {
                let [width, height] = image.resolution().map(|size| size as u32);

                GrayImage::from_fn(width, height, |x, y| {
                    let [red, green, blue, alpha] = image[(x as usize, y as usize)].to_srgba_unmultiplied();
                    brightness(red, green, blue, alpha)
                })
            }
        };

        Ok(codes_in(&image).into_iter().filter(|text| serial_on(text).is_some()).collect())
    }
}

/// The serial number on the label `text`. `None` where it is no label.
fn serial_on(text: &str) -> Option<[u8; 6]> {
    parse_fdsk(text).ok()?.serial
}

// ================================================================================
// Adding some
// ================================================================================

/// What the project already has for the serial number on a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    New,
    Known,
    /// Another certificate, so one of the two is not of this device.
    Differs,
}

struct Found {
    label: String,
    serial: [u8; 6],
    standing: Standing,
}

/// What was found in one image, or why it could not be read.
type Read = (String, Result<Vec<String>, String>);

/// The dialog that adds certificates.
pub struct CertificateForm {
    /// Those of the project when the dialog was opened.
    known: Vec<ProjectCertificate>,
    typed: String,
    found: Vec<Found>,
    /// What is wrong with the images, one line for each.
    problems: Vec<String>,
    /// Images are read on another thread: a photo takes a while.
    reading: Vec<Receiver<Read>>,
    wants_files: bool,
    wants_focus: bool,
}

impl CertificateForm {
    pub fn new(session: &Session) -> Result<Self, String> {
        Ok(Self {
            known: session.editor().certificates().map_err(|error| error_message(&error))?,
            typed: String::new(),
            found: Vec::new(),
            problems: Vec::new(),
            reading: Vec::new(),
            wants_files: false,
            wants_focus: true,
        })
    }

    /// Whether the user wants to choose image files, once.
    pub fn takes_files(&mut self) -> bool {
        std::mem::take(&mut self.wants_files)
    }

    pub fn read_files(&mut self, context: &Context, files: Vec<PathBuf>) {
        self.read(context, files.into_iter().map(Source::File).collect());
    }

    fn read(&mut self, context: &Context, sources: Vec<Source>) {
        self.problems.clear();
        let (sender, receiver) = channel();
        let context = context.clone();

        // The language is that of the thread of the window.
        let sources: Vec<_> = sources.into_iter().map(|source| (source.name(), source)).collect();

        thread::spawn(move || {
            for (name, source) in sources {
                // Without a receiver the dialog is closed, and nobody asks.
                if sender.send((name, source.read())).is_err() {
                    return;
                }
                context.request_repaint();
            }

            // The end of the thread is what says that all are read.
            drop(sender);
            context.request_repaint();
        });

        self.reading.push(receiver);
    }

    fn take_read(&mut self) {
        let mut read = Vec::new();
        self.reading.retain(|reading| {
            read.extend(reading.try_iter());
            // One that was sent since then is taken with the next picture.
            reading.try_recv().map(|image| read.push(image)) != Err(TryRecvError::Disconnected)
        });

        for (name, labels) in read {
            match labels {
                Ok(labels) if labels.is_empty() => self.problems.push((texts().no_certificate_in)(&name)),
                Ok(labels) => labels.iter().for_each(|label| _ = self.add(label)),
                Err(error) => self.problems.push((texts().cannot_read_image)(&name, &error)),
            }
        }
    }

    /// Put a label into the list, once. Returns whether it is one.
    fn add(&mut self, label: &str) -> bool {
        let Some((serial, scanned)) =
            parse_fdsk(label).ok().and_then(|certificate| Some((certificate.serial?, certificate)))
        else {
            return false;
        };
        let is_same = |label: &str| parse_fdsk(label).is_ok_and(|known| known.key() == scanned.key());

        let mut others = self.found.iter().filter(|found| found.serial == serial).peekable();
        let is_listed = others.peek().is_some();
        if others.any(|found| is_same(&found.label)) {
            return true;
        }

        let known = self.known.iter().find(|known| known.serial == Some(serial));
        let standing = match known {
            Some(known) if known.spelled.text.as_str().is_ok_and(is_same) => Standing::Known,
            Some(_) => Standing::Differs,
            // Two labels with the same serial number and other keys.
            None if is_listed => Standing::Differs,
            None => Standing::New,
        };
        self.found.push(Found { label: label.trim().to_owned(), serial, standing });

        true
    }

    /// Move what is typed into the list. A text with several labels, as from a
    /// table, is taken apart. What is no label stays.
    fn take_typed(&mut self) {
        let typed = std::mem::take(&mut self.typed);
        if self.add(&typed) {
            return;
        }

        let labels = typed.split([' ', '\t', '\n', ',', ';']).filter(|text| !text.is_empty());
        let rest: Vec<_> = labels.filter(|label| !self.add(label)).collect();
        self.typed = rest.join(" ");
    }

    fn labels(&self) -> impl Iterator<Item = &str> {
        self.found.iter().filter(|found| found.standing == Standing::New).map(|found| found.label.as_str())
    }

    /// Returns whether to add them, once that is decided.
    pub fn show(&mut self, ui: &Ui, session: &Session) -> Option<bool> {
        self.take_read();
        let pasted: Vec<_> = ui.input(|input| {
            let images = input.events.iter().filter_map(|event| match event {
                Event::PasteImage(image) => Some(Source::Pasted(image.clone())),
                _ => None,
            });
            images.collect()
        });
        if !pasted.is_empty() {
            self.read(ui.ctx(), pasted);
        }

        let heading =
            Heading { id: "certificates", icon: icons::KEY, title: texts().add_certificates, width: dialog::WIDTH };
        // Nothing that is typed or still being read is left out unnoticed.
        let is_typed = !self.typed.trim().is_empty();
        let has_some = if is_typed { serial_on(&self.typed).is_some() } else { self.labels().next().is_some() };
        let is_ready = self.reading.is_empty() && has_some;
        let choices = [Choice { text: texts().add, answer: true, is_enabled: is_ready }];
        let answer = dialog::show(ui, &heading, &choices, false, |ui| self.show_body(ui, session));

        // What is typed counts without Enter as well.
        if answer == Some(true) {
            self.take_typed();
        }
        answer
    }

    fn show_body(&mut self, ui: &mut Ui, session: &Session) {
        let palette = Palette::from_ui(ui);
        ui.label(texts().certificates_help);
        ui.add_space(6.0);

        let is_wrong = !self.typed.trim().is_empty() && serial_on(&self.typed).is_none();
        let problem = is_wrong.then_some(texts().certificate_label_rule);
        let input = field(ui, texts().certificate, &mut self.typed, texts().certificate_label_rule, problem);
        if std::mem::take(&mut self.wants_focus) {
            input.request_focus();
        }

        // Enter ends a label and not the dialog, as a scanner presses it after
        // each. It can come in the same moment as the label, so this looks at
        // it after the field did. What is pasted needs no Enter.
        let is_entered = input.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
        let is_pasted = ui.input(|input| input.events.iter().any(|event| matches!(event, Event::Paste(_))));
        if is_entered || is_pasted {
            self.take_typed();
            input.request_focus();
        }

        ui.horizontal(|ui| {
            ui.scope(|ui| {
                if ui.button(format!("{}  {}", icons::IMAGE, texts().from_images)).clicked() {
                    self.wants_files = true;
                }
                if ui.button(format!("{}  {}", icons::PASTE, texts().paste)).clicked() {
                    // A text goes to the field that has the focus.
                    input.request_focus();
                    ui.ctx().send_viewport_cmd(ViewportCommand::RequestPaste);
                }
            });
            if !self.reading.is_empty() {
                ui.add(Spinner::new());
            }
        });
        for problem in &self.problems {
            ui.colored_label(palette.warning, problem);
        }

        if !self.found.is_empty() {
            ui.add_space(6.0);
            self.show_found(ui, session);
        }
    }

    fn show_found(&mut self, ui: &mut Ui, session: &Session) {
        let palette = Palette::from_ui(ui);
        let project = session.editor().project();
        let mut removed = None;
        let frame = Frame::new().fill(palette.panel).stroke(palette.border_stroke()).corner_radius(3).inner_margin(8);

        frame.show(ui, |ui| {
            let list = ScrollArea::vertical().id_salt("found").max_height(LIST_HEIGHT);
            // The last one is what was just scanned.
            list.auto_shrink([false, true]).stick_to_bottom(true).show(ui, |ui| {
                for (index, found) in self.found.iter().enumerate() {
                    let serial = format_serial(&found.serial);
                    let device = name(project, &EditableKey::Certificate(found.serial));
                    let has_device = device_with(project, found.serial).is_some();
                    let (text, colour) = match found.standing {
                        Standing::New if has_device => (device.as_str(), palette.text),
                        Standing::New => (texts().no_device_yet, palette.text_weak),
                        Standing::Known => (texts().known_certificate, palette.text_weak),
                        Standing::Differs => (texts().differing_certificate, palette.error),
                    };

                    ui.horizontal(|ui| {
                        if icon_button(ui, true, icons::CLOSE, &(texts().remove_named)(&serial)).clicked() {
                            removed = Some(index);
                        }
                        ui.label(&serial);
                        ui.add(Label::new(RichText::new(text).color(colour)).truncate());
                    });
                }
            });
        });

        // One that differed from it is in order now.
        if let Some(index) = removed {
            self.found.remove(index);
            for found in std::mem::take(&mut self.found) {
                self.add(&found.label);
            }
        }
    }

    /// Store those that are new, and return what to tell of it. If that did
    /// not work, the dialog says why.
    pub fn store(&mut self, session: &mut Session) -> Option<String> {
        let count = self.labels().count();
        // The one that was typed is in the project already, as the list says.
        if count == 0 {
            return None;
        }

        match session.editor_mut().add_certificates(self.labels()) {
            Ok(()) => Some((texts().added_certificates)(count)),
            Err(error) => {
                self.problems = vec![error_message(&error)];
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use fdsk_label::qr_payload;
    use image::imageops::{blur, overlay, rotate90};
    use qrcode::{Color, QrCode};

    use super::*;

    const SERIAL: [u8; 6] = [0x00, 0xFA, 0x12, 0x34, 0x56, 0x78];

    fn code(text: &str, module: u32) -> GrayImage {
        let code = QrCode::new(text).expect("the text fits");
        let size = code.width() as u32 + 8;

        GrayImage::from_fn(size * module, size * module, |x, y| {
            let place = |at: u32| (at / module).checked_sub(4).map(|at| at as usize).filter(|at| *at < code.width());
            let is_dark = place(x).zip(place(y)).is_some_and(|place| code[place] == Color::Dark);
            Luma([if is_dark { 30 } else { 220 }])
        })
    }

    #[test]
    fn every_label_in_a_photo_is_read() {
        let labels: Vec<_> = (1..=3).map(|key| qr_payload(&SERIAL, &[key; 16])).collect();
        let mut photo = GrayImage::from_pixel(1600, 1200, Luma([140]));
        overlay(&mut photo, &code(&labels[0], 4), 60, 80);
        overlay(&mut photo, &rotate90(&code(&labels[1], 9)), 500, 300);
        overlay(&mut photo, &code(&labels[2], 6), 1100, 700);
        overlay(&mut photo, &code("https://example.com/manual", 5), 60, 800);

        let directory = tempfile::tempdir().expect("a temporary directory can be made");
        let path = directory.path().join("labels.png");
        blur(&photo, 1.2).save(&path).expect("the image is written");

        let mut read = Source::File(path).read().expect("the image is valid");
        read.sort();
        let mut expected = labels;
        expected.sort();
        assert_eq!(read, expected);
    }

    #[test]
    fn a_pasted_code_on_a_transparent_background_is_read() {
        let label = qr_payload(&SERIAL, &[7; 16]);
        let code = code(&label, 3);
        let size = [code.width() as usize, code.height() as usize];
        let pixels = code.pixels().flat_map(|pixel| [0, 0, 0, if pixel.0[0] < 100 { 255 } else { 0 }]);
        let image = ColorImage::from_rgba_unmultiplied(size, &pixels.collect::<Vec<_>>());

        assert_eq!(Source::Pasted(Arc::new(image)).read(), Ok(vec![label]));
    }

    #[test]
    fn a_file_that_is_no_image_says_so() {
        let directory = tempfile::tempdir().expect("a temporary directory can be made");
        let path = directory.path().join("labels.png");
        std::fs::write(&path, "no image").expect("a new file can be written");

        assert!(Source::File(path).read().is_err());
    }
}
