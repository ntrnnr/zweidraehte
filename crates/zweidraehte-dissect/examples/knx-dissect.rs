//! Prints the fields of a frame.
//!
//! ```text
//! knx-dissect 2900BCE011050A03010081
//! knx-dissect --tp1 BC 11 05 0A 03 E1 00 81 3E
//! ```

use std::process::ExitCode;

use zweidraehte_dissect::{Medium, dissect_cemi, dissect_tp1};

fn main() -> ExitCode {
    let mut is_tp1 = false;
    let mut digits = Vec::new();

    for argument in std::env::args().skip(1) {
        if argument == "--tp1" {
            is_tp1 = true;
            continue;
        }
        for character in argument.chars() {
            let Some(digit) = character.to_digit(16) else { return usage() };
            digits.push(digit as u8);
        }
    }
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return usage();
    }

    let frame: Vec<u8> = digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect();
    let dissection = if is_tp1 { dissect_tp1(&frame) } else { dissect_cemi(&frame, Medium::Tp1) };
    print!("{dissection}");

    ExitCode::SUCCESS
}

fn usage() -> ExitCode {
    eprintln!("Usage: knx-dissect [--tp1] <octets in hexadecimal>");
    eprintln!();
    eprintln!("Takes a cEMI message apart, or a frame as it is on TP1 with --tp1.");

    ExitCode::FAILURE
}
