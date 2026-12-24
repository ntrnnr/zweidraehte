//! The list of device certificates, and the dialog that adds some.

use eframe::egui::{ColorImage, Event};
use fdsk_label::{label, qr_payload};
use image::{GrayImage, Luma, imageops};
use qrcode::{Color, QrCode};

use super::*;

const SERIALS: [[u8; 6]; 3] = [[0, 0xFA, 0, 0, 0, 1], [0, 0xFA, 0, 0, 0, 2], [0, 0xFA, 0, 0, 0, 3]];
const NAMES: [&str; 3] = ["00FA:00000001", "00FA:00000002", "00FA:00000003"];

fn text(index: usize) -> String {
    label(&SERIALS[index], &[index as u8 + 1; 16])
}

/// A photo of the label of a device.
fn code(index: usize) -> GrayImage {
    let code = QrCode::new(qr_payload(&SERIALS[index], &[index as u8 + 1; 16])).expect("the text fits");
    let size = code.width() + 8;
    let picture = GrayImage::from_fn(size as u32, size as u32, |x, y| {
        let inside = |at: u32| (at as usize).checked_sub(4).filter(|at| *at < code.width());
        let is_dark = inside(x).zip(inside(y)).is_some_and(|place| code[place] == Color::Dark);
        Luma([if is_dark { 0 } else { 255 }])
    });

    imageops::resize(&picture, size as u32 * 5, size as u32 * 5, imageops::FilterType::Nearest)
}

/// The dialog is open over a saved house, whose hall button has the first
/// serial number.
fn dialog(project: &Project) -> Harness<'static, App> {
    let mut harness = window(Theme::Light, Some(project));
    click_row(&mut harness, "1.1.9 Hall button Hall", Modifiers::NONE);
    enter_property(&mut harness, "Serial number", NAMES[0]);
    harness.key_press_modifiers(Modifiers::COMMAND, Key::S);
    harness.run();
    harness.get_by_role_and_label(Role::TreeItem, "house").click();
    harness.run();
    show_section(&mut harness, "Security");
    open_form(&mut harness);

    harness
}

fn open_form(harness: &mut Harness<'_, App>) {
    press(harness, &format!("{}  Add certificates", icons::CERTIFICATE_BUTTON));
}

/// What a scanner does, which types faster than a picture is drawn.
fn scan(harness: &mut Harness<'_, App>, text: &str) {
    harness.event(Event::Text(text.to_owned()));
    harness.key_press(Key::Enter);
    harness.run();
}

fn add(harness: &mut Harness<'_, App>) {
    harness.get_all_by_role_and_label(Role::Button, "Add").last().expect("the dialog has it").click();
    harness.run();
}

fn wait_for(harness: &mut Harness<'_, App>, text: &str) {
    let start = Instant::now();
    while !has_text(harness, text) {
        assert!(start.elapsed() < Duration::from_secs(20), "{text} does not come up");
        thread::sleep(Duration::from_millis(10));
        harness.step();
    }
}

fn known(harness: &mut Harness<'_, App>) -> Vec<[u8; 6]> {
    let certificates = harness.state_mut().editor_mut().certificates().expect("the keys read");
    certificates.into_iter().filter_map(|certificate| certificate.serial).collect()
}

#[test]
fn labels_are_scanned_one_after_the_other_and_stored_together() {
    let project = plain_house();
    let mut harness = dialog(&project);

    scan(&mut harness, &text(0));
    scan(&mut harness, &text(1));
    scan(&mut harness, &text(1));
    assert_eq!(harness.query_all_by_label(NAMES[1]).count(), 1, "one that is scanned twice is listed once");
    assert!(has_text(&harness, "1.1.9 Hall button"));
    assert!(has_text(&harness, "No matching device"));
    assert_eq!(known(&mut harness), [[0; 6]; 0], "nothing is stored before the button is pressed");

    // What is no label stays in the field, and holds the button back.
    scan(&mut harness, "nonsense");
    add(&mut harness);
    assert_eq!(known(&mut harness), [[0; 6]; 0]);
    harness.get_by_role_and_label(Role::TextInput, "Device certificate").focus();
    harness.run();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.key_press(Key::Backspace);
    harness.run();
    add(&mut harness);
    assert_eq!(known(&mut harness), SERIALS[..2]);
    assert!(has_text(&harness, "Added 2 certificates"));
}

#[test]
fn a_label_that_differs_from_a_known_one_is_not_stored() {
    let project = plain_house();
    let mut harness = dialog(&project);
    scan(&mut harness, &text(0));
    add(&mut harness);

    open_form(&mut harness);
    scan(&mut harness, &text(0));
    assert!(has_text(&harness, "Already in the project"));
    scan(&mut harness, &label(&SERIALS[0], &[9; 16]));
    assert!(has_text(&harness, "Differs from the stored certificate"));

    // Several from a table come at once.
    harness.event(Event::Paste(format!("{}\t{}", text(1), text(2))));
    harness.run();
    press(&mut harness, &format!("Delete: {}", NAMES[2]));
    add(&mut harness);
    assert_eq!(known(&mut harness), SERIALS[..2]);
}

#[test]
fn codes_are_read_from_files_and_from_a_pasted_image() {
    let project = plain_house();
    let directory = project.path.with_file_name("photos");
    fs::create_dir(&directory).expect("the directory is new");
    code(0).save(directory.join("label.png")).expect("the image is written");
    GrayImage::from_pixel(200, 200, Luma([90])).save(directory.join("wall.png")).expect("the image is written");

    let mut harness = dialog(&project);
    let files = ["label.png", "wall.png"].map(|name| directory.join(name));
    let context = harness.ctx.clone();
    harness.state_mut().workspace_mut().choose_certificate_images(&context, files.into());
    wait_for(&mut harness, "wall.png: no device certificate found");
    assert!(has_text(&harness, NAMES[0]));

    let code = code(1);
    let image = ColorImage::from_gray([code.width() as usize, code.height() as usize], code.as_raw());
    harness.event(Event::PasteImage(Arc::new(image)));
    wait_for(&mut harness, NAMES[1]);
    harness.run();
    add(&mut harness);
    assert_eq!(known(&mut harness), SERIALS[..2]);
}

#[test]
fn the_list_has_every_certificate_and_leads_to_its_device() {
    let project = plain_house();
    let mut harness = dialog(&project);
    scan(&mut harness, &text(0));
    scan(&mut harness, &text(1));
    add(&mut harness);
    show_section(&mut harness, "Device certificates");

    // The one without a device can be taken away, and leads nowhere.
    let without = format!("{} No matching device", NAMES[1]);
    double_click_row(&mut harness, &without);
    click_row(&mut harness, &without, Modifiers::NONE);
    show_section(&mut harness, "Security");
    press(&mut harness, "Delete: Device certificate");
    harness.get_all_by_role_and_label(Role::Button, "Delete").last().expect("the dialog has it").click();
    harness.run();
    assert_eq!(known(&mut harness), SERIALS[..1]);
    assert!(!has_text(&harness, "No matching device"));

    double_click_row(&mut harness, &format!("{} 1.1.9 Hall button", NAMES[0]));
    harness.run();
    assert!(is_selected(&harness, "1.1.9 Hall button"));
}

#[test]
fn a_click_on_the_node_that_is_shown_leads_back_from_a_row() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));
    let shows_project = |harness: &Harness<'_, App>| harness.query_by_label("Language").is_some();
    assert!(shows_project(&harness));

    click_row(&mut harness, "1.1.9 Hall button Hall", Modifiers::NONE);
    assert!(!shows_project(&harness));
    select(&mut harness, "house");
    assert!(shows_project(&harness));
}
