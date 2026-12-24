//! The languages of the window.
//!
//! Every text of the window is a field of [`Texts`], and each language fills
//! in all of them, so one that is not translated does not compile. A new
//! language is a file beside the others and a variant of [`Language`].
//!
//! TODO: What the crates below the window say, such as the reasons of errors
//! and the names of topology edits, is in English only.

use std::cell::Cell;

use serde::{Deserialize, Serialize};

mod english;
mod german;

/// Exhaustive by design: each language has texts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Language {
    English,
    German,
}

impl Language {
    pub const ALL: [Self; 2] = [Self::English, Self::German];

    /// The language's name in itself, which is what its speakers look for.
    pub const fn name(self) -> &'static str {
        match self {
            Self::English => "English",
            Self::German => "Deutsch",
        }
    }

    /// The language for a locale such as `de_AT`, and English for one there
    /// are no texts in.
    pub fn for_locale(locale: &str) -> Self {
        if locale.to_lowercase().starts_with("de") { Self::German } else { Self::English }
    }

    /// What products call the language, for a project that names none.
    pub const fn product_tag(self) -> &'static str {
        match self {
            Self::English => "en-US",
            Self::German => "de-DE",
        }
    }

    const fn texts(self) -> &'static Texts {
        match self {
            Self::English => &english::TEXTS,
            Self::German => &german::TEXTS,
        }
    }
}

// One thread draws the whole window. The language is a value of that thread
// and no argument of every function that draws a word. Tests, which run on
// threads of their own, can so use different ones side by side.
thread_local! {
    static CURRENT: Cell<Language> = const { Cell::new(Language::English) };
}

pub fn set_language(language: Language) {
    CURRENT.set(language);
}

pub fn language() -> Language {
    CURRENT.get()
}

/// The texts in the language chosen.
pub fn texts() -> &'static Texts {
    CURRENT.get().texts()
}

pub struct Texts {
    // Window
    pub projects: &'static str,
    pub open_project: &'static str,
    pub project_files: &'static str,
    pub no_projects_yet: &'static str,
    pub remove_from_list: &'static str,
    pub unsaved_edits: &'static str,
    pub dismiss: &'static str,
    pub close: &'static str,
    pub save: &'static str,
    pub do_not_save: &'static str,
    pub edits_are_lost: &'static str,
    pub cancel: &'static str,

    // Import of an ETS project
    pub import_ets_project: &'static str,
    pub ets_project_files: &'static str,
    pub project_folder: &'static str,
    pub project_folder_help: &'static str,
    pub choose_folder: &'static str,
    pub project_password: &'static str,
    pub project_password_help: &'static str,
    pub wrong_password: &'static str,
    pub project_is_there: &'static str,
    pub import_failed: &'static str,
    pub import_left_out: &'static str,
    pub copy_report: &'static str,
    pub import_problem: &'static str,
    pub import_device: &'static str,
    pub import_key: &'static str,
    pub import_inactive_link: &'static str,
    pub import_unknown_address: &'static str,
    pub import_parameter: &'static str,
    pub import_parameter_unknown: &'static str,
    pub import_parameter_no_instance: &'static str,
    pub import_parameter_no_value: &'static str,
    pub import_parameter_raw: &'static str,
    pub import_additional: &'static str,
    pub import_data_type: &'static str,
    pub import_range: &'static str,
    pub import_address: &'static str,
    pub import_segment: &'static str,
    pub import_medium: &'static str,
    pub import_domain: &'static str,
    pub import_no_ip_side: &'static str,
    pub import_ip_incomplete: &'static str,
    pub import_inactive_object: &'static str,
    pub import_function_point: &'static str,
    pub import_installation: &'static str,
    pub import_not_read: &'static str,

    // Export to ETS
    pub export_ets_project: &'static str,
    pub export_file: &'static str,
    pub export_replaces: &'static str,
    pub export_saves_first: &'static str,
    pub converter_key: &'static str,
    pub converter_key_help: &'static str,
    pub choose_key: &'static str,
    pub export_password: &'static str,
    pub export_password_help: &'static str,
    pub export_failed: &'static str,
    pub export_no_device: &'static str,
    pub export_left_out: &'static str,
    pub export_inactive_object: &'static str,
    pub export_inactive_value: &'static str,
    pub export_password_unknown: &'static str,
    pub export_file_skipped: &'static str,
    /// In the report of an import or an export.
    pub programming_unknown: &'static str,
    pub export_inactive_device: &'static str,
    pub export_routing: &'static str,
    pub export_max_apdu: &'static str,
    pub export_rf_multi: &'static str,
    pub export_external_sender: &'static str,
    pub export_other: &'static str,

    // Settings
    pub settings: &'static str,
    pub language: &'static str,
    pub language_help: &'static str,
    pub like_the_system: &'static str,
    pub appearance: &'static str,
    pub appearance_help: &'static str,
    pub theme: &'static str,
    pub light: &'static str,
    pub dark: &'static str,
    pub colour: &'static str,
    pub another_colour: &'static str,
    pub about: &'static str,
    pub about_help: &'static str,
    pub font_licenses: &'static str,

    // Connection
    pub automatic: &'static str,
    pub automatic_help: &'static str,
    pub interface_help: &'static str,
    pub search_interfaces: &'static str,
    pub search_again: &'static str,
    pub searching_interfaces: &'static str,
    pub search_ended: &'static str,

    // Toolbar and panes
    pub back: &'static str,
    pub forward: &'static str,
    pub undo: &'static str,
    pub redo: &'static str,
    pub split_view: &'static str,
    pub split_below: &'static str,
    pub split_beside: &'static str,
    pub close_this_pane: &'static str,
    pub keep_only_this_pane: &'static str,
    pub split_pane_below: &'static str,
    pub split_pane_beside: &'static str,
    pub close_pane: &'static str,
    pub properties: &'static str,
    pub comment: &'static str,
    pub information: &'static str,
    pub changed_outside: &'static str,
    pub read_again: &'static str,
    pub keep_edits: &'static str,
    pub was_read_again: &'static str,

    // Tables
    pub filter: &'static str,
    pub show_all_rows: &'static str,
    pub sort_ascending: &'static str,
    pub sort_descending: &'static str,
    pub reset_width: &'static str,
    pub fit_widths: &'static str,
    pub default_columns: &'static str,
    pub nothing_here: &'static str,
    pub no_row_matches: &'static str,
    pub nothing_to_show: &'static str,

    // Views and what is in them
    pub buildings: &'static str,
    pub topology: &'static str,
    pub group_addresses: &'static str,
    pub search_folders: &'static str,
    pub in_no_room: &'static str,
    pub in_no_line: &'static str,
    /// In place of an address that a device does not have.
    pub no_address_yet: &'static str,
    /// For the programming status of a device without an address.
    pub cannot_be_loaded: &'static str,
    pub linked_with_nothing: &'static str,
    pub needs_programming: &'static str,
    pub keys_are_lost: &'static str,
    pub replaces_keys: &'static str,
    pub new_keys_do_not_fit: &'static str,
    pub make_new_keys: &'static str,
    pub devices: &'static str,
    pub spaces: &'static str,
    pub lines: &'static str,
    pub segments: &'static str,
    pub linked_objects: &'static str,

    // Columns and properties
    pub address: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub room: &'static str,
    pub product: &'static str,
    pub manufacturer: &'static str,
    pub order_number: &'static str,
    pub serial_number: &'static str,
    pub found: &'static str,
    pub kind: &'static str,
    pub line: &'static str,
    pub medium: &'static str,
    pub segment: &'static str,
    pub coupler: &'static str,
    pub data_type: &'static str,
    pub objects: &'static str,
    pub object: &'static str,
    pub device: &'static str,
    pub role: &'static str,
    pub sending: &'static str,
    pub listening: &'static str,
    pub file: &'static str,
    pub shows: &'static str,
    pub shows_unlinked: &'static str,
    pub shows_outdated: &'static str,
    pub programming_status: &'static str,
    pub is_up_to_date: &'static str,
    /// Added to a status that only the imported file vouches for.
    pub says_ets: &'static str,
    pub not_calculated_yet: &'static str,
    pub last_loaded: &'static str,
    /// The address, the application, the parameters, the group communication
    /// and the medium of a device, as the columns of their status are called.
    pub loaded_parts: [&'static str; 5],
    /// The same, in a list.
    pub parts: [&'static str; 5],
    /// A date and time of day, for `chrono`.
    pub date_format: &'static str,
    pub identifier: &'static str,
    pub application: &'static str,
    pub mask_version: &'static str,
    pub collapse_properties: &'static str,
    pub expand_properties: &'static str,
    pub length: &'static str,
    pub security: &'static str,
    pub data_secure: &'static str,
    pub on: &'static str,
    pub off: &'static str,
    pub yes: &'static str,
    pub left_out: &'static str,
    pub catalog_item: &'static str,
    pub multicast_address: &'static str,
    pub domain_address: &'static str,
    pub as_in_product: &'static str,
    pub not_chosen: &'static str,
    pub not_known: &'static str,
    pub authentication: &'static str,
    pub authentication_confidentiality: &'static str,
    pub building: &'static str,
    pub building_part: &'static str,
    pub floor: &'static str,
    pub distribution_board: &'static str,
    pub stairway: &'static str,
    pub corridor: &'static str,
    pub space_area: &'static str,
    pub ground: &'static str,

    // Devices
    pub group_objects: &'static str,
    pub parameters: &'static str,
    pub loading_product: &'static str,
    pub product_not_loaded: &'static str,
    pub try_again: &'static str,
    pub function: &'static str,
    pub linked_with: &'static str,
    pub priority: &'static str,
    pub priority_low: &'static str,
    pub priority_high: &'static str,
    pub priority_urgent: &'static str,
    pub priority_system: &'static str,
    pub switched_off: &'static str,
    pub flags: &'static str,
    pub communication: &'static str,
    pub read: &'static str,
    pub write: &'static str,
    pub transmit: &'static str,
    pub update: &'static str,
    pub read_on_init: &'static str,
    pub addresses_hint: &'static str,
    pub reset_to_default: &'static str,
    pub highlight_changes: &'static str,
    pub highlight_help: &'static str,
    pub default_values: &'static str,
    pub has_changes: &'static str,
    pub no_pages: &'static str,
    pub device_settings: &'static str,
    pub flag_letters: [&'static str; 6],
    pub number: &'static str,

    // Adding and deleting
    pub add: &'static str,
    pub add_row: &'static str,
    pub remove_row: &'static str,
    pub count: &'static str,
    pub numbering: &'static str,
    pub fill_gaps: &'static str,
    pub append: &'static str,
    pub start_at: &'static str,
    pub too_few_numbers: &'static str,
    pub add_space: &'static str,
    pub add_area: &'static str,
    pub add_line: &'static str,
    pub add_main_group: &'static str,
    pub add_middle_group: &'static str,
    pub add_group_address: &'static str,
    pub delete: &'static str,
    /// What else goes with several devices, or segments and their couplers,
    /// which are listed below.
    pub delete_devices: &'static str,
    pub delete_segments: &'static str,
    pub changes_all_of_them: &'static str,
    pub different_values: &'static str,
    pub change: &'static str,
    /// What a new number of a line or an area does to the devices below.
    pub renumbers_devices: &'static str,
    pub has_devices: &'static str,
    pub is_segment_coupler: &'static str,
    pub is_gone: &'static str,

    // The catalog
    pub catalog: &'static str,
    pub products: &'static str,
    pub package: &'static str,
    pub registration: &'static str,
    pub certified: &'static str,
    pub registered: &'static str,
    pub not_registered: &'static str,
    pub ended: &'static str,
    pub no: &'static str,
    pub cannot_be_added: &'static str,
    pub no_application: &'static str,
    pub registration_ended: &'static str,
    pub import_products: &'static str,
    pub product_files: &'static str,
    pub open_project_first: &'static str,
    pub reading_catalog: &'static str,
    pub catalog_is_empty: &'static str,
    pub signatures_do_not_match: &'static str,
    pub add_devices: &'static str,
    pub add_segments: &'static str,
    pub choose_product: &'static str,
    pub search_product: &'static str,
    pub no_products: &'static str,
    pub no_couplers: &'static str,
    pub reading_product: &'static str,
    pub may_not_couple: &'static str,

    // Data types and dragging
    pub search_data_type: &'static str,
    pub of_linked_objects: &'static str,
    pub no_data_types: &'static str,
    pub is_linked: &'static str,
    pub object_switched_off: &'static str,
    pub data_type_does_not_fit: &'static str,
    pub device_not_open: &'static str,

    // Links and their protection
    pub unlink: &'static str,
    pub unlink_from_all: &'static str,
    /// The title of the question, the reason for what a link needs to be
    /// plain, and the button that agrees.
    pub stop_securing: &'static str,
    pub switches_nets_off: &'static str,
    pub go_on_unsecured: &'static str,
    pub currently: &'static str,

    // Finding parameters
    pub find_parameters: &'static str,
    pub nothing_found: &'static str,
    pub whole_tree: &'static str,

    // The expert mode
    pub expert_mode: &'static str,
    pub expert_help: &'static str,
    pub show_plans: &'static str,
    pub memory: &'static str,
    pub tables: &'static str,
    pub load_procedure: &'static str,
    pub planning: &'static str,
    pub plan_out_of_date: &'static str,
    pub no_plan: &'static str,
    pub full_download: &'static str,
    pub group_communication: &'static str,
    pub medium_configuration: &'static str,
    pub show_keys: &'static str,
    pub hidden_key: &'static str,
    pub show_in_memory: &'static str,
    pub choose_octet: &'static str,
    pub differences_are_underlined: &'static str,
    pub choose_step: &'static str,
    /// The requests of the tool to the device that carry a step out.
    pub bus_services: &'static str,
    /// The same as a column with their number.
    pub services: &'static str,
    pub nothing_sent: &'static str,
    pub step_left_out: &'static str,
    /// The planning of the services ended at a step before.
    pub services_not_known: &'static str,
    pub verified: &'static str,
    /// A time in which nothing is sent.
    pub waiting: &'static str,
    pub element_count: &'static str,
    pub not_written: &'static str,
    pub written_bits: &'static str,
    pub last_download: &'static str,
    pub address_table: &'static str,
    pub association_table: &'static str,
    pub object_table: &'static str,
    pub filter_table: &'static str,
    pub key_table: &'static str,
    pub peer_table: &'static str,
    pub object_security_table: &'static str,
    pub place: &'static str,
    pub bits: &'static str,
    pub octets: &'static str,
    pub connection: &'static str,
    pub sequence_number: &'static str,
    pub program_data: &'static str,
    pub pointer_at: &'static str,
    pub pointer_to: &'static str,
    pub own_address: &'static str,
    pub unused: &'static str,
    pub step: &'static str,
    pub operation: &'static str,
    pub effect: &'static str,
    pub applies_to: &'static str,
    pub attributes: &'static str,
    pub only_secured: &'static str,

    // Security and keys
    pub secured: &'static str,
    pub unsecured: &'static str,
    pub device_management: &'static str,
    pub tunnelling: &'static str,
    pub routing: &'static str,
    pub keys: &'static str,
    pub certificate: &'static str,
    pub tool_key: &'static str,
    pub access_key: &'static str,
    pub authentication_code: &'static str,
    pub management_password: &'static str,
    pub group_key: &'static str,
    pub backbone_key: &'static str,
    pub not_set: &'static str,
    pub key_of_project: &'static str,
    pub made_on_save: &'static str,
    pub made_on_download: &'static str,
    pub replace: &'static str,
    pub certificate_rule: &'static str,
    pub key_rule: &'static str,
    pub access_key_rule: &'static str,
    pub password_rule: &'static str,
    pub takes_serial: &'static str,
    pub replaces_certificate: &'static str,
    pub replaces_access_key: &'static str,
    pub replaces_password: &'static str,
    pub removes_certificate: &'static str,
    pub removes_access_key: &'static str,
    pub certificates: &'static str,
    pub add_certificates: &'static str,
    pub certificates_help: &'static str,
    pub certificate_label_rule: &'static str,
    pub from_images: &'static str,
    pub image_files: &'static str,
    pub pasted_image: &'static str,
    pub paste: &'static str,
    pub no_device_yet: &'static str,
    pub known_certificate: &'static str,
    pub differing_certificate: &'static str,
    pub keyring: &'static str,
    pub import: &'static str,
    pub export: &'static str,
    pub import_keyring: &'static str,
    pub export_keyring: &'static str,
    pub password: &'static str,
    pub export_help: &'static str,
    pub save_before_keyring: &'static str,
    pub stop_encrypting: &'static str,
    pub opens_services: &'static str,
    pub ip_secure_needs_data_secure: &'static str,
    pub line_routes_securely: &'static str,

    // KNX/IP, RF and couplers
    pub ip: &'static str,
    pub apply: &'static str,
    pub ip_assignment: &'static str,
    pub not_set_up: &'static str,
    pub dhcp: &'static str,
    pub fixed_address: &'static str,
    pub fixed_address_title: &'static str,
    pub ip_address: &'static str,
    pub subnet_mask: &'static str,
    pub gateway: &'static str,
    pub friendly_name: &'static str,
    pub multicast_ttl: &'static str,
    pub additional_addresses: &'static str,
    pub fill_addresses: &'static str,
    pub installation: &'static str,
    pub latency_tolerance: &'static str,
    pub sync_latency: &'static str,
    pub group_telegrams: &'static str,
    pub filter_telegrams: &'static str,
    pub special_function: &'static str,
    pub central: &'static str,
    pub unfiltered: &'static str,
    pub also_unfiltered: &'static str,
    pub pass_all: &'static str,
    pub block_all: &'static str,
    pub radio: &'static str,
    pub retransmitter: &'static str,
    pub slow_resender: &'static str,
    pub decimal_point: &'static str,

    // Operations on the bus
    pub operations: &'static str,
    pub no_operations: &'static str,
    pub finished: &'static str,
    pub clear_finished: &'static str,
    pub take_from_queue: &'static str,
    pub in_queue: &'static str,
    pub starting: &'static str,
    pub steps: &'static str,
    pub done: &'static str,
    pub waits_for_answer: &'static str,
    pub operation_failed: &'static str,
    pub program: &'static str,
    pub unload: &'static str,
    pub program_all: &'static str,
    pub program_changes: &'static str,
    pub program_application: &'static str,
    pub program_address: &'static str,
    pub overwrite_address: &'static str,
    pub program_affected: &'static str,
    pub unload_application: &'static str,
    pub unload_all: &'static str,
    pub compare_device: &'static str,
    pub device_info: &'static str,
    pub read_parameters: &'static str,
    pub restart_device: &'static str,
    pub programs_devices: &'static str,
    pub programs_changed_devices: &'static str,
    pub nothing_changed: &'static str,
    pub restarts_devices: &'static str,
    pub current_address: &'static str,
    pub current_address_rule: &'static str,
    pub press_button: &'static str,
    pub goes_on_by_itself: &'static str,
    pub use_serial_number: &'static str,
    pub switch_interface: &'static str,
    pub no_access_key: &'static str,
    pub no_certificate: &'static str,
    pub load_completely: &'static str,
    pub program_as_replacement: &'static str,
    pub write_key: &'static str,
    pub take_address: &'static str,
    pub load_address: &'static str,
    pub load_address_by_button: &'static str,
    pub take_over_values: &'static str,
    pub still_running: &'static str,
    pub interrupts_operation: &'static str,
    pub close_anyway: &'static str,

    // What a project keeps for its reader
    pub trades: &'static str,
    pub add_trade: &'static str,
    pub add_function: &'static str,
    pub add_task: &'static str,
    pub functions: &'static str,
    pub function_kind: &'static str,
    pub no_role: &'static str,
    pub tasks: &'static str,
    pub task: &'static str,
    pub task_about: &'static str,
    pub is_done: &'static str,
    pub project_number: &'static str,
    pub contract: &'static str,
    pub start: &'static str,
    pub end: &'static str,
    pub address_style: &'static str,
    pub three_level: &'static str,
    pub two_level: &'static str,
    pub free_level: &'static str,
    pub completion: &'static str,
    pub editing: &'static str,
    pub finished_design: &'static str,
    pub finished_commissioning: &'static str,
    pub tested: &'static str,
    pub accepted: &'static str,
    pub locked: &'static str,
    pub usage: &'static str,
    pub default_line: &'static str,
    pub installation_hints: &'static str,
    pub condition: &'static str,
    pub broken: &'static str,
    pub interfaces: &'static str,
    pub tunnel: &'static str,
    pub usb_connection: &'static str,
    pub routing_connection: &'static str,
    pub additional_address: &'static str,
    /// In the order of [`USAGES`](crate::details::USAGES).
    pub usages: [&'static str; 27],

    // With something in them
    pub step_of: fn(usize, usize) -> String,
    pub octets_of: fn(u64, u64) -> String,
    pub asks_access_key: fn(u8) -> String,
    pub asks_certificate: fn(&str) -> String,
    pub has_other_program: fn(&str) -> String,
    pub is_other_device: fn(&str, &str, &str) -> String,
    pub has_other_key: fn(&str) -> String,
    pub address_is_taken: fn(&str, &str) -> String,
    pub answers_elsewhere: fn(&str, &str, &str) -> String,
    pub does_not_answer: fn(&str, &str) -> String,
    pub took_over: fn(usize, usize, usize) -> String,
    pub catalog_not_read: fn(&str) -> String,
    /// How many, and the name of the file.
    pub imported_products: fn(usize, &str) -> String,
    pub imported_before: fn(usize, &str) -> String,
    pub not_imported: fn(&str, &str) -> String,
    /// The product, its media, and that of the line it is to go onto.
    pub made_for: fn(&str, &str, &str) -> String,
    pub not_for_segments: fn(&str) -> String,
    /// The address of the coupler, and its name.
    pub with_coupler: fn(&str, &str) -> String,
    pub show_named: fn(&str) -> String,
    pub hide_named: fn(&str) -> String,
    pub hidden_named: fn(&str) -> String,
    pub copy_named: fn(&str) -> String,
    pub enter_named: fn(&str) -> String,
    pub replace_named: fn(&str) -> String,
    pub remove_named: fn(&str) -> String,
    pub password_for: fn(&str) -> String,
    pub other_certificate: fn(&str, &str) -> String,
    pub no_certificate_in: fn(&str) -> String,
    /// The name of the file, and the reason.
    pub cannot_read_image: fn(&str, &str) -> String,
    pub added_certificates: fn(usize) -> String,
    pub exported_to: fn(&str) -> String,
    pub imported_keys: fn(usize, usize) -> String,
    pub ignored_keys: fn(usize, usize) -> String,
    pub without_certificate: fn(&str) -> String,
    pub routers_need_data_secure: fn(&str) -> String,
    pub no_ip_address: fn(&str) -> String,
    pub no_rf_domain: fn(&str) -> String,
    pub no_power_line_domain: fn(&str) -> String,
    pub no_installation: fn(&str) -> String,
    pub friendly_name_rule: fn(usize) -> String,
    pub too_many_addresses: fn(usize) -> String,
    pub added_named: fn(&str) -> String,
    pub added_count: fn(usize) -> String,
    /// Several things of any kind, as one name.
    pub entries: fn(usize) -> String,
    pub selected_count: fn(usize) -> String,
    pub to_be_added: fn(usize) -> String,
    pub unlink_from: fn(&str) -> String,
    /// The number of the object, and its device.
    pub unlinked_object: fn(&str, &str) -> String,
    /// The object, and its device.
    pub mixed_object: fn(&str, &str) -> String,
    /// The group address, and the device.
    pub needs_data_secure: fn(&str, &str) -> String,
    pub cannot_be_saved: fn(&str) -> String,
    /// Why a list of group addresses loses its protection: the device that is
    /// to blame, or nothing where it is several.
    pub opens_nets: fn(&str) -> String,
    pub opened_nets: fn(&str) -> String,
    pub secures_nets: fn(&str) -> String,
    pub and_more: fn(&str, usize) -> String,
    pub unknown_data_type: fn(&str) -> String,
    /// The old and the new address of a line or an area.
    pub renumber: fn(&str, &str) -> String,
    /// The device, and the medium.
    pub not_on_medium: fn(&str, &str) -> String,
    pub object_has_other_type: fn(u16, &str) -> String,
    pub exists_already: fn(&str) -> String,
    pub delete_named: fn(&str) -> String,
    /// The parts a device does not hold as the project says them.
    pub is_outdated: fn(&str) -> String,
    pub cannot_be_built: fn(&str) -> String,
    pub status_failed: fn(&str) -> String,
    /// What else goes with a device, and with a segment and its coupler.
    pub delete_device: fn(&str) -> String,
    pub delete_segment: fn(&str) -> String,
    /// What was deleted, and how many links went with it.
    pub deleted_named: fn(&str, usize) -> String,
    /// For so many devices.
    pub unloads_application: fn(usize) -> &'static str,
    pub unloads_all: fn(usize) -> &'static str,
    pub octet_count: fn(usize) -> String,
    /// What the services are worth, given the longest APDU they are for.
    pub about_services: fn(u16) -> String,
    /// Elements of a property, from the first to the last.
    pub elements: fn(u16, u16) -> String,
    pub erase_code: fn(u8) -> String,
    pub changed_parameter: fn(&str, &str) -> String,
    /// What was reset, or nothing for all parameters, and of which device.
    pub reset: fn(&str, &str) -> String,
    pub reset_to: fn(&str) -> String,
    pub reset_page: fn(usize) -> String,
    pub reset_all: fn(usize) -> String,
    pub changed_object: fn(&str, &str) -> String,
    pub no_number: fn(&str) -> String,
    pub between: fn(&str, &str) -> String,
    pub close_named: fn(&str) -> String,
    pub open_named: fn(&str) -> String,
    pub view_named: fn(&str) -> String,
    pub cannot_open: fn(&str, &str) -> String,
    pub importing_named: fn(&str) -> String,
    pub imported_named: fn(&str) -> String,
    pub exporting_named: fn(&str) -> String,
    pub exported_named: fn(&str) -> String,
    pub no_converter_key: fn(&str) -> String,
    /// Devices, group addresses, links and rooms.
    pub import_counts: fn(usize, usize, usize, usize) -> String,
    pub save_edits_in: fn(&str) -> String,
    pub not_saved: fn(&str) -> String,
    pub cannot_read_again: fn(&str) -> String,
    pub undo_named: fn(&str) -> String,
    pub redo_named: fn(&str) -> String,
    pub changed_named: fn(&str) -> String,
    pub moved_named: fn(&str) -> String,
    pub by_group: fn(&str) -> String,
    pub changed_serial: fn(&str) -> String,
    pub data_length: fn(usize) -> String,
    pub no_individual_address: fn(&str) -> String,
    /// Says why the device that is named cannot be programmed.
    pub has_no_address: fn(&str) -> String,
    pub no_group_address: fn(&str) -> String,
    pub unknown_group_address: fn(&str) -> String,
    pub no_date: fn(&str) -> String,
    pub version: fn(&str) -> String,
    pub shown_of_all: fn(usize, usize) -> String,
    pub device_count: fn(usize) -> String,
    /// In the order of [`COLOURS`](crate::theme::COLOURS).
    pub colours: [&'static str; 7],
}

#[cfg(test)]
mod tests {
    use super::Language;

    #[test]
    fn a_locale_without_texts_gets_english() {
        assert_eq!(Language::for_locale("de_AT.UTF-8"), Language::German);
        assert_eq!(Language::for_locale("de-DE"), Language::German);
        assert_eq!(Language::for_locale("fr-FR"), Language::English);
        assert_eq!(Language::for_locale("C"), Language::English);
    }
}
