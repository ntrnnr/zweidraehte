//! KNX IP Secure password derivation (03_08_09).
//!
//! A tool configures an IP Secure device with 16-byte values derived from
//! texts a person can type: the device authentication code (PID 92) and
//! one password per user (PID 93). Both are PBKDF2-HMAC-SHA256 with 65 536
//! iterations, each with its own salt.

use sha2::Sha256;

/// The PBKDF2 iterations of both derivations.
const ITERATIONS: u32 = 65_536;

/// Derive the 16-byte value of IP Parameter Object PID 92 from a device
/// authentication code text.
pub fn derive_ip_device_authentication_code(value: &str) -> [u8; 16] {
    let mut output = [0; 16];
    pbkdf2::pbkdf2_hmac::<Sha256>(
        value.as_bytes(),
        b"device-authentication-code.1.secure.ip.knx.org",
        ITERATIONS,
        &mut output,
    );
    output
}

/// Derive one 16-byte element of the IP Secure password table (PID 93)
/// from a user's password text.
pub fn derive_ip_user_password_hash(value: &str) -> [u8; 16] {
    let mut output = [0; 16];
    pbkdf2::pbkdf2_hmac::<Sha256>(value.as_bytes(), b"user-password.1.secure.ip.knx.org", ITERATIONS, &mut output);
    output
}
