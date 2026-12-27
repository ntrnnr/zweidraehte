//! Sans-io client side of a KNX IP Secure unicast session (03/08/09
//! §2.2.3, §2.4.1).
//!
//! ```text
//! Client (this module)                         Server
//!   SESSION_REQUEST(route-back TCP HPAI, X)  ──▶
//!   ◀── SESSION_RESPONSE(id, Y, MAC_DAC(X ⊕ Y))
//!   WRAP(SESSION_AUTHENTICATE(user, MAC_pw(X ⊕ Y))) ──▶
//!   ◀── WRAP(SESSION_STATUS AuthenticationSuccess)
//!   WRAP(any KNXnet/IP frame) ◀─▶ WRAP(any KNXnet/IP frame)
//!   WRAP(SESSION_STATUS Keepalive) ──▶ (before the 60 s session timeout)
//!   WRAP(SESSION_STATUS Close)     ──▶ (unconfirmed)
//! ```
//!
//! The session key is `SHA-256(X25519(x, Y))[0..16]` (§2.2.3.1.2). Every
//! frame after the handshake travels in a SECURE_WRAPPER under it, with a
//! 48-bit sequence number that starts at zero and grows by one per frame
//! sent, and message tag 0000h (§2.2.1.3.1). A received wrapper whose
//! sequence number does not exceed the last one is discarded before its
//! MAC is checked (§2.2.1.3.3, §2.2.3.3).
//!
//! The caller feeds in whole KNXnet/IP frames from the TCP stream and the
//! current time and executes the returned [`Effect`]s, as with the tunnel
//! session.

use std::time::{Duration, Instant};

use zweidraehte_proto::crypto::ip_secure_ccm::{self, IpSecureNonce};
use zweidraehte_proto::crypto::session_key;
use zweidraehte_proto::messages::knxip::substructs::HPAI;
use zweidraehte_proto::messages::knxip::{
    KNXnetIPServiceType, SecureWrapper, SecureWrapperBuilder, SessionAuthenticateBuilder, SessionRequestBuilder,
    SessionResponse, SessionStatus, SessionStatusBuilder, SessionStatusCode, peek_service_type,
};
use zweidraehte_proto::util::packets::{ParseBuffer, SerializablePacket, SerializeBuffer};

/// How long the client waits for SESSION_RESPONSE and for the
/// authentication status (§2.2.3.6.1, §2.2.3.8.1).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The server drops an authenticated session after 60 s without a valid
/// wrapper (§2.2.3.5.2.1.1); the client sends a keepalive well before.
const KEEPALIVE_AFTER: Duration = Duration::from_secs(30);
/// SESSION_RESPONSE has a fixed length (§2.2.3.7.5).
const SESSION_RESPONSE_LENGTH: usize = 56;
/// The smallest SECURE_WRAPPER: header, security information, an inner
/// KNXnet/IP header and the MAC (§2.2.1.3.3).
const MIN_WRAPPER_LENGTH: usize = 44;
/// Offset of the encapsulated frame in a SECURE_WRAPPER.
const WRAPPED_FRAME_OFFSET: usize = 22;
/// Unicast wrappers carry message tag 0000h (§2.2.1.3.1).
const UNICAST_TAG: [u8; 2] = [0, 0];

/// Credentials and verification parameters for the session handshake.
#[derive(Clone, PartialEq, Eq)]
pub struct SecureCredentials {
    /// The user the session authenticates as: 01h management, 02h–7Fh a
    /// tunnelling user (§2.2.3.8.2).
    pub user_id: u8,
    /// The user's password hash (PBKDF2, §2.3.1.4).
    pub password_hash: [u8; 16],
    /// The server's Device Authentication Code (§2.3.1.3). When given, a
    /// SESSION_RESPONSE that does not prove it ends the handshake; the
    /// check is optional in the specification (§2.2.3.7.5).
    pub device_authentication_code: Option<[u8; 16]>,
}

// The hashes are secrets; Debug names only what identifies the user.
impl std::fmt::Debug for SecureCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecureCredentials")
            .field("user_id", &self.user_id)
            .field("password_hash", &"<redacted>")
            .field("device_authentication_code", &self.device_authentication_code.map(|_| "<redacted>"))
            .finish()
    }
}

/// Actions the I/O driver must perform for the secure session.
#[derive(Debug, PartialEq, Eq)]
pub enum Effect {
    /// Write this KNXnet/IP frame to the TCP stream.
    Send(Vec<u8>),
    /// A KNXnet/IP frame arrived inside the session.
    Deliver(Vec<u8>),
    /// The server accepted the user; frames may now be sent.
    Authenticated,
    /// The session ended; no further effects follow.
    Fatal(SecureError),
}

/// Why a secure session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SecureError {
    #[error("the server did not answer the secure session request")]
    NoSessionResponse,
    #[error("the server did not prove the device authentication code")]
    DeviceNotAuthenticated,
    #[error("the server did not answer the authentication")]
    NoAuthenticationStatus,
    #[error("the server rejected the user's password")]
    AuthenticationFailed,
    #[error("the server reports the session as unauthenticated")]
    Unauthenticated,
    #[error("the server closed the session after a timeout")]
    Timeout,
    #[error("the server closed the session")]
    Closed,
}

#[derive(Debug, Clone, Copy)]
enum State {
    AwaitingResponse { deadline: Instant },
    AwaitingStatus { deadline: Instant },
    Open,
    Dead,
}

/// The client side of one secure session.
pub struct SecureSession {
    credentials: SecureCredentials,
    /// The KNX serial number the client's wrappers carry.
    serial: [u8; 6],
    private_key: [u8; 32],
    public_key: [u8; 32],
    state: State,
    session_id: u16,
    key: [u8; 16],
    send_seq: u64,
    /// Sequence number of the last accepted wrapper from the server.
    last_received: Option<u64>,
    /// When the next keepalive is due, while the session is open.
    keepalive_at: Option<Instant>,
}

impl std::fmt::Debug for SecureSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecureSession")
            .field("state", &self.state)
            .field("session_id", &self.session_id)
            .field("send_seq", &self.send_seq)
            .finish_non_exhaustive()
    }
}

fn serialize<P: SerializablePacket>(packet: &P) -> Vec<u8> {
    let mut buf = vec![0u8; packet.bytes_len()];
    {
        let mut slice: &mut [u8] = &mut buf;
        slice.serialize(packet);
    }

    buf
}

/// The low 48 bits of a counter, big-endian, and back.
fn seq48(value: u64) -> [u8; 6] {
    let bytes = value.to_be_bytes();
    [bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]
}

fn seq_value(seq: &[u8; 6]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[2..].copy_from_slice(seq);
    u64::from_be_bytes(bytes)
}

impl SecureSession {
    /// Start a session: a fresh Curve25519 key pair from `entropy` (a new
    /// one for every session, §2.2.3.1.1) and the SESSION_REQUEST.
    pub fn start(
        now: Instant,
        entropy: [u8; 32],
        credentials: SecureCredentials,
        serial: [u8; 6],
    ) -> (Self, Vec<Effect>) {
        let (private_key, public_key) = session_key::generate_keypair(&entropy);

        // A session request is valid only over TCP with a route-back HPAI
        // (§2.2.3.6.4).
        let route_back = HPAI::Ipv4Tcp { addr: std::net::Ipv4Addr::UNSPECIFIED, port: 0 };
        let request = serialize(&SessionRequestBuilder::new(route_back, public_key));

        let session = Self {
            credentials,
            serial,
            private_key,
            public_key,
            state: State::AwaitingResponse { deadline: now + HANDSHAKE_TIMEOUT },
            session_id: 0,
            key: [0; 16],
            send_seq: 0,
            last_received: None,
            keepalive_at: None,
        };
        (session, vec![Effect::Send(request)])
    }

    pub fn is_open(&self) -> bool {
        matches!(self.state, State::Open)
    }

    /// Wrap `frame` for the server. Only an authenticated session sends
    /// anything but its own handshake and status frames.
    pub fn send(&mut self, frame: &[u8], now: Instant) -> Vec<Effect> {
        if !self.is_open() {
            return Vec::new();
        }

        vec![Effect::Send(self.wrap(frame, now))]
    }

    /// Close the session: a wrapped STATUS_CLOSE, which the server does
    /// not confirm (§2.2.3.9.2).
    pub fn close(&mut self, now: Instant) -> Vec<Effect> {
        let effects = match self.state {
            State::Open | State::AwaitingStatus { .. } => {
                let close = serialize(&SessionStatusBuilder::new(SessionStatusCode::Close));
                vec![Effect::Send(self.wrap(&close, now))]
            }
            _ => Vec::new(),
        };

        self.state = State::Dead;
        self.keepalive_at = None;

        effects
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        match self.state {
            State::AwaitingResponse { deadline } | State::AwaitingStatus { deadline } => Some(deadline),
            State::Open => self.keepalive_at,
            State::Dead => None,
        }
    }

    pub fn poll(&mut self, now: Instant) -> Vec<Effect> {
        match self.state {
            State::AwaitingResponse { deadline } if now >= deadline => self.fail(SecureError::NoSessionResponse),
            State::AwaitingStatus { deadline } if now >= deadline => self.fail(SecureError::NoAuthenticationStatus),
            State::Open if self.keepalive_at.is_some_and(|at| now >= at) => {
                let keepalive = serialize(&SessionStatusBuilder::new(SessionStatusCode::Keepalive));
                vec![Effect::Send(self.wrap(&keepalive, now))]
            }
            _ => Vec::new(),
        }
    }

    /// Process one KNXnet/IP frame from the stream.
    pub fn handle_frame(&mut self, frame: &[u8], now: Instant) -> Vec<Effect> {
        match (self.state, peek_service_type(frame)) {
            (State::AwaitingResponse { .. }, Ok(KNXnetIPServiceType::SessionResponse)) => {
                self.handle_response(frame, now)
            }
            (State::AwaitingStatus { .. } | State::Open, Ok(KNXnetIPServiceType::SecureWrapper)) => {
                let Some(inner) = self.unwrap(frame) else {
                    log::debug!(
                        "Discarding a wrapper of {} octets: not of this session, repeated or not authentic",
                        frame.len()
                    );

                    return Vec::new();
                };
                log::trace!("Unwrapped {inner:02X?}");

                self.handle_inner(inner, now)
            }
            // Plain frames, and anything out of place, are ignored: inside
            // a session the server answers only wrapped (§2.4.1).
            (_, service) => {
                log::debug!("Ignoring {service:?} outside of a wrapper");

                Vec::new()
            }
        }
    }

    fn handle_response(&mut self, frame: &[u8], now: Instant) -> Vec<Effect> {
        if frame.len() != SESSION_RESPONSE_LENGTH {
            return Vec::new();
        }

        let Ok(response) = { frame }.parse::<SessionResponse>() else { return Vec::new() };

        let xor = ip_secure_ccm::xor_public_keys(&self.public_key, &response.public_key);
        if let Some(code) = &self.credentials.device_authentication_code
            && ip_secure_ccm::verify_session_response_mac(code, response.session_id, &xor, &response.mac).is_err()
        {
            return self.fail(SecureError::DeviceNotAuthenticated);
        }

        self.session_id = response.session_id;
        self.key = session_key::derive_session_key(&session_key::x25519_dh(&self.private_key, &response.public_key));

        let mac =
            ip_secure_ccm::session_authenticate_mac(&self.credentials.password_hash, self.credentials.user_id, &xor);
        let authenticate = serialize(&SessionAuthenticateBuilder::new(self.credentials.user_id, mac));

        self.state = State::AwaitingStatus { deadline: now + HANDSHAKE_TIMEOUT };
        vec![Effect::Send(self.wrap(&authenticate, now))]
    }

    fn handle_inner(&mut self, inner: Vec<u8>, now: Instant) -> Vec<Effect> {
        if peek_service_type(&inner) != Ok(KNXnetIPServiceType::SessionStatus) {
            return if self.is_open() { vec![Effect::Deliver(inner)] } else { Vec::new() };
        }

        let Ok(status) = { &inner[..] }.parse::<SessionStatus>() else { return Vec::new() };

        match (self.state, status.status) {
            (State::AwaitingStatus { .. }, SessionStatusCode::AuthenticationSuccess) => {
                self.state = State::Open;
                self.keepalive_at = Some(now + KEEPALIVE_AFTER);
                vec![Effect::Authenticated]
            }
            (_, SessionStatusCode::AuthenticationFailed) => self.fail(SecureError::AuthenticationFailed),
            (_, SessionStatusCode::Unauthenticated) => self.fail(SecureError::Unauthenticated),
            (_, SessionStatusCode::Timeout) => self.fail(SecureError::Timeout),
            (_, SessionStatusCode::Close) => self.fail(SecureError::Closed),
            _ => Vec::new(),
        }
    }

    fn fail(&mut self, error: SecureError) -> Vec<Effect> {
        self.state = State::Dead;
        self.keepalive_at = None;
        vec![Effect::Fatal(error)]
    }

    /// Encapsulate `frame` under the session key with the next sequence
    /// number. Sending anything keeps the session alive.
    fn wrap(&mut self, frame: &[u8], now: Instant) -> Vec<u8> {
        let seq_info = seq48(self.send_seq);
        self.send_seq += 1;

        let nonce = IpSecureNonce { seq_info, serial_number: self.serial, message_tag: UNICAST_TAG };
        let assoc = SecureWrapper::associated_data(self.session_id, frame.len());
        let mut payload = frame.to_vec();
        let mac = ip_secure_ccm::wrap_secure(&self.key, &nonce, &assoc, &mut payload);

        if self.keepalive_at.is_some() {
            self.keepalive_at = Some(now + KEEPALIVE_AFTER);
        }

        serialize(&SecureWrapperBuilder::new(self.session_id, seq_info, self.serial, UNICAST_TAG, &payload, mac))
    }

    /// The encapsulated frame of a wrapper for this session, if it is
    /// fresh and authentic.
    fn unwrap(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < MIN_WRAPPER_LENGTH {
            return None;
        }

        let wrapper = { frame }.parse::<SecureWrapper>().ok()?;
        if wrapper.session_id != self.session_id {
            return None;
        }

        let seq = seq_value(&wrapper.seq_info);
        if self.last_received.is_some_and(|last| seq <= last) {
            return None;
        }

        let end = WRAPPED_FRAME_OFFSET + wrapper.payload_len;
        let mut payload = frame.get(WRAPPED_FRAME_OFFSET..end)?.to_vec();
        let mac: [u8; 16] = frame.get(end..end + 16)?.try_into().ok()?;

        let nonce = IpSecureNonce {
            seq_info: wrapper.seq_info,
            serial_number: wrapper.serial_number,
            message_tag: wrapper.message_tag,
        };
        let assoc = SecureWrapper::associated_data(wrapper.session_id, wrapper.payload_len);
        ip_secure_ccm::unwrap_secure(&self.key, &nonce, &assoc, &mut payload, &mac).ok()?;
        self.last_received = Some(seq);

        Some(payload)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub const DAC: [u8; 16] = [0xD0; 16];
    const PASSWORD: [u8; 16] = [0x22; 16];
    const SERVER_SERIAL: [u8; 6] = [0x00, 0xFA, 0, 0, 0, 0x10];

    pub fn credentials() -> SecureCredentials {
        SecureCredentials { user_id: 2, password_hash: PASSWORD, device_authentication_code: Some(DAC) }
    }

    /// The server's side of the handshake and of its wrappers, built from
    /// the same primitives the device stack uses.
    pub struct Server {
        public: [u8; 32],
        client_public: [u8; 32],
        key: [u8; 16],
        seq: u64,
    }

    impl Server {
        pub fn answer(request: &[u8]) -> Self {
            // SESSION_REQUEST: header(6) | TCP route-back HPAI(8) | X(32).
            assert_eq!(request.len(), 46);
            assert_eq!(request[6..14], [0x08, 0x02, 0, 0, 0, 0, 0, 0]);

            let client_public: [u8; 32] = request[14..46].try_into().expect("X is 32 octets");
            let (private, public) = session_key::generate_keypair(&[0x5A; 32]);
            let key = session_key::derive_session_key(&session_key::x25519_dh(&private, &client_public));

            Self { public, client_public, key, seq: 0 }
        }

        pub fn response(&self, session_id: u16, code: &[u8; 16]) -> Vec<u8> {
            let xor = ip_secure_ccm::xor_public_keys(&self.client_public, &self.public);
            let mac = ip_secure_ccm::session_response_mac(code, session_id, &xor);
            serialize(&zweidraehte_proto::messages::knxip::SessionResponseBuilder::new(session_id, self.public, mac))
        }

        pub fn wrap(&mut self, session_id: u16, seq: u64, frame: &[u8]) -> Vec<u8> {
            self.seq = seq;

            let nonce = IpSecureNonce { seq_info: seq48(seq), serial_number: SERVER_SERIAL, message_tag: UNICAST_TAG };
            let assoc = SecureWrapper::associated_data(session_id, frame.len());
            let mut payload = frame.to_vec();
            let mac = ip_secure_ccm::wrap_secure(&self.key, &nonce, &assoc, &mut payload);
            serialize(&SecureWrapperBuilder::new(session_id, seq48(seq), SERVER_SERIAL, UNICAST_TAG, &payload, mac))
        }

        /// Unwrap a client wrapper: its sequence number and inner frame.
        pub fn unwrap(&self, frame: &[u8]) -> (u64, Vec<u8>) {
            let wrapper = { frame }.parse::<SecureWrapper>().expect("a wrapper");
            let end = WRAPPED_FRAME_OFFSET + wrapper.payload_len;
            let mut payload = frame[WRAPPED_FRAME_OFFSET..end].to_vec();
            let mac: [u8; 16] = frame[end..end + 16].try_into().expect("a MAC");

            let nonce = IpSecureNonce {
                seq_info: wrapper.seq_info,
                serial_number: wrapper.serial_number,
                message_tag: wrapper.message_tag,
            };
            let assoc = SecureWrapper::associated_data(wrapper.session_id, wrapper.payload_len);
            ip_secure_ccm::unwrap_secure(&self.key, &nonce, &assoc, &mut payload, &mac).expect("an authentic wrapper");
            (seq_value(&wrapper.seq_info), payload)
        }
    }

    fn sent(effects: &[Effect]) -> &[u8] {
        match effects {
            [Effect::Send(frame)] => frame,
            other => panic!("expected one frame sent, got {other:?}"),
        }
    }

    pub fn status(code: SessionStatusCode) -> Vec<u8> {
        serialize(&SessionStatusBuilder::new(code))
    }

    /// A session through the handshake, with the server that ran it.
    fn open(now: Instant) -> (SecureSession, Server) {
        let (mut session, effects) = SecureSession::start(now, [0x11; 32], credentials(), [0; 6]);
        let mut server = Server::answer(sent(&effects));
        let effects = session.handle_frame(&server.response(7, &DAC), now);
        let (seq, authenticate) = server.unwrap(sent(&effects));

        assert_eq!(seq, 0);

        // SESSION_AUTHENTICATE: header | 00h | user | MAC over X ⊕ Y.
        let xor = ip_secure_ccm::xor_public_keys(&server.client_public, &server.public);

        assert_eq!(authenticate[6..8], [0x00, 2]);

        ip_secure_ccm::verify_session_authenticate_mac(
            &PASSWORD,
            2,
            &xor,
            authenticate[8..24].try_into().expect("a MAC"),
        )
        .expect("the password proves the user");

        let success = server.wrap(7, 0, &status(SessionStatusCode::AuthenticationSuccess));
        assert_eq!(session.handle_frame(&success, now), [Effect::Authenticated]);

        (session, server)
    }

    #[test]
    fn the_handshake_authenticates_and_frames_travel_wrapped() {
        let now = Instant::now();
        let (mut session, mut server) = open(now);

        // Sequence numbers go on from the authenticate frame's.
        let effects = session.send(&[0x06, 0x10, 0x02, 0x05, 0x00, 0x06], now);
        assert_eq!(server.unwrap(sent(&effects)), (1, vec![0x06, 0x10, 0x02, 0x05, 0x00, 0x06]));

        let frame = [0x06, 0x10, 0x04, 0x20, 0x00, 0x06];
        let wrapped = server.wrap(7, 1, &frame);
        assert_eq!(session.handle_frame(&wrapped, now), [Effect::Deliver(frame.to_vec())]);

        // A replayed or older sequence number is discarded.
        assert!(session.handle_frame(&wrapped, now).is_empty());

        // A frame for another session is discarded.
        assert!(session.handle_frame(&server.wrap(8, 5, &frame), now).is_empty());
    }

    #[test]
    fn a_server_without_the_device_code_is_not_trusted_with_the_password() {
        let now = Instant::now();
        let (mut session, effects) = SecureSession::start(now, [0x11; 32], credentials(), [0; 6]);

        let server = Server::answer(sent(&effects));

        assert_eq!(session.handle_frame(&server.response(7, &[0xEE; 16]), now), [Effect::Fatal(
            SecureError::DeviceNotAuthenticated
        )]);
    }

    #[test]
    fn a_rejected_password_and_a_silent_server_end_the_handshake() {
        let now = Instant::now();
        let (mut session, effects) = SecureSession::start(now, [0x11; 32], credentials(), [0; 6]);
        let mut server = Server::answer(sent(&effects));
        session.handle_frame(&server.response(7, &DAC), now);

        let failed = server.wrap(7, 0, &status(SessionStatusCode::AuthenticationFailed));
        assert_eq!(session.handle_frame(&failed, now), [Effect::Fatal(SecureError::AuthenticationFailed)]);

        let (mut session, _) = SecureSession::start(now, [0x11; 32], credentials(), [0; 6]);

        assert_eq!(session.next_deadline(), Some(now + HANDSHAKE_TIMEOUT));
        assert_eq!(session.poll(now + HANDSHAKE_TIMEOUT), [Effect::Fatal(SecureError::NoSessionResponse)]);
    }

    #[test]
    fn an_idle_session_sends_a_keepalive_and_a_close_ends_it() {
        let now = Instant::now();
        let (mut session, server) = open(now);

        let later = now + KEEPALIVE_AFTER;
        let (_, keepalive) = server.unwrap(sent(&session.poll(later)));

        assert_eq!(keepalive, status(SessionStatusCode::Keepalive));
        assert_eq!(session.next_deadline(), Some(later + KEEPALIVE_AFTER));

        let (_, close) = server.unwrap(sent(&session.close(later)));

        assert_eq!(close, status(SessionStatusCode::Close));
        assert!(session.send(&[0x06, 0x10, 0x02, 0x05, 0x00, 0x06], later).is_empty());
    }

    #[test]
    fn the_server_ending_the_session_is_reported() {
        let now = Instant::now();
        let (mut session, mut server) = open(now);

        let timeout = server.wrap(7, 1, &status(SessionStatusCode::Timeout));

        assert_eq!(session.handle_frame(&timeout, now), [Effect::Fatal(SecureError::Timeout)]);
    }
}
