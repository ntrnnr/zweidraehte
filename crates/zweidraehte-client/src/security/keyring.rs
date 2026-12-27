//! Bus-level keyring: which devices are secure, under which key.

use std::collections::HashMap;

use tokio::time::{Duration, Instant};

use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_util::secret::SecretBytes;

use super::SecureError;
use super::channel::SecureChannel;
use super::store::{MemSeqStore, SeqNumberStore};

/// The short window suppresses immediately repeated synchronization exchanges
/// without treating persisted counters as proof of current agreement. Two
/// seconds also clears the device's one-second sync-response rate limit.
const SECURE_SYNC_FRESHNESS: Duration = Duration::from_secs(2);

struct SynchronizedCredential {
    key: SecretBytes,
    synchronized_at: Instant,
}

/// Whether a device is currently spoken to securely.
///
/// This is explicit rather than inferred from key presence: a
/// secure-capable device whose security mode is switched off answers
/// plain management only, even though its FDSK is printed on the label.
/// The keyring can hold that FDSK (for later commissioning) without
/// forcing secure communication.
///
/// Exhaustive by design: a device runs its management either plain or secure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceSecurityMode {
    /// Plain management — no wrapping, no sync handshake.
    Plain,
    /// Data Secure management under the active key.
    Secure,
}

/// Security material for one device.
///
/// FDSK and tool key are distinct slots because they are valid at
/// different points in a device's life: factory-fresh (and after a
/// master reset with erase code `FactoryReset`) the FDSK *is* the tool
/// key; once commissioned, the written tool key replaces it. On the
/// wire both are used identically. The active key is the tool key when
/// present, otherwise the FDSK — the same precedence the device itself
/// applies (FDSK fallback while no tool key is set).
#[derive(Clone)]
pub struct SecurityEntry {
    mode: DeviceSecurityMode,
    tool_key: Option<SecretBytes>,
    fdsk: Option<SecretBytes>,
    /// KNX serial number — the stable identity the sequence counters
    /// are persisted under. `None` (e.g. a keyring device exported
    /// without its serial) means the counters are not persisted; the
    /// sync handshake recovers them on every connect.
    serial: Option<[u8; 6]>,
    /// How a synchronisation by serial number is sent.
    serial_sync: SerialSync,
}

/// How a synchronisation by serial number (an FDSK-only entry) is sent.
///
/// A device reached only by system broadcasts needs the request's SBC flag;
/// the frame itself is a system broadcast only where the tool sends system
/// broadcasts on its own medium, and an ordinary broadcast where a coupler
/// on the way converts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerialSync {
    /// The SCF's system-broadcast flag.
    pub sbc: bool,
    /// Whether the frame is a system broadcast rather than an ordinary one.
    pub system_broadcast_frame: bool,
}

impl Default for SerialSync {
    fn default() -> Self {
        Self { sbc: true, system_broadcast_frame: true }
    }
}

impl core::fmt::Debug for SecurityEntry {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SecurityEntry")
            .field("mode", &self.mode)
            .field("tool_key", &self.tool_key.as_ref().map(|_| "[REDACTED]"))
            .field("fdsk", &self.fdsk.as_ref().map(|_| "[REDACTED]"))
            .field("serial", &self.serial)
            .field("serial_sync", &self.serial_sync)
            .finish()
    }
}

impl SecurityEntry {
    /// Secure device with a commissioned tool key.
    pub fn secure_with_tool_key(tool_key: [u8; 16], serial: [u8; 6]) -> Self {
        Self {
            mode: DeviceSecurityMode::Secure,
            tool_key: Some(tool_key.into()),
            fdsk: None,
            serial: Some(serial),
            serial_sync: SerialSync::default(),
        }
    }

    /// Factory-fresh secure device — the FDSK acts as the tool key.
    pub fn secure_with_fdsk(fdsk: [u8; 16], serial: [u8; 6]) -> Self {
        Self {
            mode: DeviceSecurityMode::Secure,
            tool_key: None,
            fdsk: Some(fdsk.into()),
            serial: Some(serial),
            serial_sync: SerialSync::default(),
        }
    }

    /// Device spoken to plain (e.g. secure-capable but security mode
    /// disabled). Any keys carried alongside are inert.
    pub fn plain(serial: [u8; 6]) -> Self {
        Self {
            mode: DeviceSecurityMode::Plain,
            tool_key: None,
            fdsk: None,
            serial: Some(serial),
            serial_sync: SerialSync::default(),
        }
    }

    /// Build an entry with both commissioning credentials. Secure entries are
    /// rejected when neither credential is present, preventing an accidental
    /// plaintext-or-fail configuration from being represented.
    pub fn with_credentials(
        mode: DeviceSecurityMode,
        tool_key: Option<[u8; 16]>,
        fdsk: Option<[u8; 16]>,
        serial: Option<[u8; 6]>,
    ) -> Result<Self, SecureError> {
        if mode == DeviceSecurityMode::Secure && tool_key.is_none() && fdsk.is_none() {
            return Err(SecureError::MissingKey);
        }

        Ok(Self {
            mode,
            tool_key: tool_key.map(Into::into),
            fdsk: fdsk.map(Into::into),
            serial,
            serial_sync: SerialSync::default(),
        })
    }

    /// Send a synchronisation by serial number as `sync`.
    pub fn with_serial_sync(mut self, sync: SerialSync) -> Self {
        self.serial_sync = sync;
        self
    }

    pub fn serial_sync(&self) -> SerialSync {
        self.serial_sync
    }

    pub fn mode(&self) -> DeviceSecurityMode {
        self.mode
    }

    pub fn tool_key(&self) -> Option<&[u8; 16]> {
        self.tool_key.as_ref().map(|key| key.key16_ref().expect("tool keys have fixed width"))
    }

    pub fn fdsk(&self) -> Option<&[u8; 16]> {
        self.fdsk.as_ref().map(|key| key.key16_ref().expect("FDSKs have fixed width"))
    }

    pub fn serial(&self) -> Option<[u8; 6]> {
        self.serial
    }

    /// The key secure traffic runs under: tool key if set, else FDSK.
    pub fn active_key(&self) -> Option<&[u8; 16]> {
        self.tool_key().or_else(|| self.fdsk())
    }

    /// Whether the device uses only its factory device setup key (FDSK).
    pub(crate) fn is_factory_access(&self) -> bool {
        self.tool_key.is_none() && self.fdsk.is_some()
    }

    /// Record that the device now holds `tool_key`. The FDSK stays, so a
    /// caller can still recover after a factory reset.
    pub(crate) fn install_tool_key(&mut self, tool_key: [u8; 16]) {
        self.mode = DeviceSecurityMode::Secure;
        self.tool_key = Some(tool_key.into());
    }
}

/// Bus-level keyring plus the sequence-counter store.
///
/// Owned by the bus task; mutated through `BusCommand::SetDeviceSecurity`.
pub struct SecurityStore {
    entries: HashMap<IndividualAddress, SecurityEntry>,
    /// Recently synchronized credentials. This deliberately does not survive
    /// process restart and expires quickly: durable sequence floors prevent
    /// number reuse, but do not prove that the peer still agrees with them.
    synchronized_credentials: HashMap<[u8; 6], SynchronizedCredential>,
    /// Group keys by raw group address. A group address appearing here
    /// makes its traffic secure in both directions: outgoing telegrams
    /// are wrapped, incoming plaintext is dropped (downgrade
    /// protection, same gate a device applies to its secured group
    /// objects).
    group_keys: HashMap<GroupAddress, SecretBytes>,
    /// Lower receive floors the user accepted for devices whose sending
    /// number fell behind the stored one, by serial number.
    ///
    /// They live as long as the bus. The stored number is the highest the
    /// device ever sent, which its other receivers may have seen too, so an
    /// accepted floor never replaces it. A device still behind it when the
    /// next bus is opened is asked about again.
    accepted_floors: HashMap<[u8; 6], u64>,
    seq_store: Box<dyn SeqNumberStore>,
}

/// Milliseconds since the KNX Data Secure epoch 2018-01-05T00:00:00Z —
/// the conventional wall-clock floor for a tool's sending sequence
/// number (ETS and xknx seed the same way).
pub(crate) fn knx_sequence_timestamp_floor() -> u64 {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    const KNX_EPOCH: Duration = Duration::from_secs(1_515_110_400); // 2018-01-05T00:00:00Z
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(KNX_EPOCH).saturating_sub(KNX_EPOCH).as_millis() as u64
}

impl SecurityStore {
    /// Empty keyring with in-memory (non-persistent) sequence counters.
    pub fn new() -> Self {
        Self::with_store(Box::new(MemSeqStore::new()))
    }

    /// Empty keyring over a caller-provided sequence store.
    pub fn with_store(seq_store: Box<dyn SeqNumberStore>) -> Self {
        Self {
            entries: HashMap::new(),
            synchronized_credentials: HashMap::new(),
            group_keys: HashMap::new(),
            accepted_floors: HashMap::new(),
            seq_store,
        }
    }

    /// Register or replace a device's security entry.
    pub fn set_device_security(&mut self, ia: IndividualAddress, entry: SecurityEntry) {
        self.entries.insert(ia, entry);
    }

    /// Re-key the address lookup after a serial-number IA write. Secure
    /// counters stay associated with the entry's serial number.
    pub fn move_device_security(&mut self, previous: IndividualAddress, current: IndividualAddress) {
        if previous == current {
            return;
        }
        if let Some(entry) = self.entries.remove(&previous) {
            self.entries.insert(current, entry);
        }
    }

    /// Remove a device entry so the next connection is explicitly plain.
    pub fn remove_device_security(&mut self, ia: IndividualAddress) {
        self.entries.remove(&ia);
    }

    /// Commit a tool-key rotation after its response authenticated under the
    /// new key. Keep the FDSK so a caller can still recover after a factory
    /// reset.
    ///
    /// A caller may open the link with a credential different from the one stored
    /// for `ia`. If that credential identifies a serial number, update only a
    /// matching entry. This preserves the key for a different device recorded at the
    /// same address.
    pub(crate) fn commit_tool_key(&mut self, ia: IndividualAddress, serial: Option<[u8; 6]>, tool_key: [u8; 16]) {
        let Some(entry) = self.entries.get_mut(&ia) else { return };

        // An unknown serial number on either side proves nothing, and the
        // address is then all there is to go by.
        if let (Some(written), Some(known)) = (serial, entry.serial)
            && written != known
        {
            return;
        }

        entry.install_tool_key(tool_key);
    }

    pub fn entry(&self, ia: IndividualAddress) -> Option<&SecurityEntry> {
        self.entries.get(&ia)
    }

    /// Build the secure channel of a connection or session opened under
    /// `entry`, loading its counters from the sequence store. The entry
    /// need not be the keyring's: a caller may open a link under a
    /// credential of its own.
    ///
    /// `Ok(None)` means the link is plain (mode `Plain`). `Err(MissingKey)`
    /// means the entry demands security but carries no key — failing the
    /// connect is better than a silent plaintext downgrade.
    pub(crate) fn make_channel(&self, entry: &SecurityEntry) -> Result<Option<SecureChannel>, SecureError> {
        if entry.mode == DeviceSecurityMode::Plain {
            return Ok(None);
        }

        let key = entry.active_key().ok_or(SecureError::MissingKey)?;

        Ok(Some(match entry.serial {
            Some(serial) => {
                let table_seq = self.receive_floor(&serial);
                SecureChannel::new(*key, serial, table_seq)
            }
            None => SecureChannel::new_unpersisted(*key, 1),
        }))
    }

    /// Whether an immediately repeated connection under `entry` can reuse a
    /// recent sync.
    pub(crate) fn has_fresh_sync(&self, entry: &SecurityEntry) -> bool {
        let Some(serial) = entry.serial else { return false };
        let Some(active_key) = entry.active_key() else { return false };

        if entry.mode != DeviceSecurityMode::Secure {
            return false;
        }

        self.synchronized_credentials.get(&serial).is_some_and(|credential| {
            credential.key.key16_ref().expect("synchronized keys have fixed width") == active_key
                && credential.synchronized_at.elapsed() < SECURE_SYNC_FRESHNESS
        })
    }

    /// Whether this exact credential has authoritative counters and may send
    /// outside the point-to-point connection which established them.
    ///
    /// Synchronization is tracked by device serial number and key. A caller can use
    /// a successfully verified credential without registering it against an
    /// individual address in the keyring.
    pub(crate) fn can_send_with(&self, serial: &[u8; 6], key: &[u8; 16]) -> bool {
        self.synchronized_credentials
            .get(serial)
            .is_some_and(|credential| credential.key.key16_ref().expect("synchronized keys have fixed width") == key)
    }

    /// Cache `entry`'s active credential briefly after both sequence
    /// directions are established successfully.
    pub(crate) fn mark_synchronized(&mut self, entry: &SecurityEntry) {
        let (Some(serial), Some(active_key)) = (entry.serial, entry.active_key()) else { return };

        self.synchronized_credentials
            .insert(serial, SynchronizedCredential { key: (*active_key).into(), synchronized_at: Instant::now() });
    }

    /// Forget that `serial` synchronized: the next connection has to do it
    /// again, whichever credential it is opened under.
    pub(crate) fn forget_sync(&mut self, serial: &[u8; 6]) {
        self.synchronized_credentials.remove(serial);
    }

    /// Accept frames of the device with `serial` from `next` on, although it
    /// sent higher numbers before. Lasts as long as the bus; the stored
    /// number stays.
    pub(crate) fn accept_device_sequence(&mut self, serial: [u8; 6], next: u64) {
        if next < self.seq_store.load_device_seq(&serial) {
            self.accepted_floors.insert(serial, next);
        }
    }

    /// The lowest number accepted from the device with `serial`: the one the
    /// user accepted for this bus, else the stored one.
    fn receive_floor(&self, serial: &[u8; 6]) -> u64 {
        self.accepted_floors.get(serial).copied().unwrap_or_else(|| self.seq_store.load_device_seq(serial))
    }

    /// The client-wide next sending value advertised in S-A_Sync.
    pub fn client_sequence(&self) -> u64 {
        self.seq_store.load_client_seq().max(knx_sequence_timestamp_floor())
    }

    /// Durably reserve the next value shared by management and group traffic.
    pub fn reserve_sending_sequence(&mut self) -> std::io::Result<u64> {
        self.seq_store.reserve_client_seq(knx_sequence_timestamp_floor())
    }

    /// Durably reserve the shared client counter for tool access. A
    /// project-backed store may allow this restricted path while recovering
    /// state, after secure sync established the receiver's floor.
    pub fn reserve_management_sequence(&mut self) -> std::io::Result<u64> {
        self.seq_store.reserve_management_client_seq(knx_sequence_timestamp_floor())
    }

    /// A verified sync response may move the client floor forward, never back.
    pub fn advance_client_sequence(&mut self, next: u64) -> std::io::Result<u64> {
        let selected = self.client_sequence().max(next);
        self.seq_store.save_client_seq(selected)?;
        Ok(selected)
    }

    /// Persist a managed device's authenticated incoming floor before delivery.
    ///
    /// An accepted lower floor advances with the frames of its device, so a
    /// frame is still taken once only. The store keeps its higher number until
    /// the device has passed it.
    pub fn save_device_seq(&mut self, serial: &[u8; 6], seq: u64) -> std::io::Result<()> {
        if let Some(accepted) = self.accepted_floors.get_mut(serial) {
            *accepted = seq.max(*accepted);

            if *accepted >= self.seq_store.load_device_seq(serial) {
                self.accepted_floors.remove(serial);
            }
        }

        self.seq_store.save_device_seq(serial, seq)
    }

    /// The next authenticated number expected from one managed device.
    ///
    /// Programming PID 59 must not move behind an observation that was
    /// already authenticated and committed by an earlier session.
    pub fn device_sequence_floor(&self, serial: &[u8; 6]) -> u64 {
        self.seq_store.load_device_seq(serial)
    }

    /// Register or replace the group key for a group address.
    pub fn set_group_key(&mut self, group: GroupAddress, key: [u8; 16]) {
        self.group_keys.insert(group, key.into());
    }

    /// The group key for a group address, if that address is secured.
    pub fn group_key(&self, group: GroupAddress) -> Option<&[u8; 16]> {
        self.group_keys.get(&group).map(|key| key.key16_ref().expect("group keys have fixed width"))
    }

    /// The next sequence number accepted from group sender `ia`
    /// (replay floor).
    pub fn sender_seq_floor(&self, ia: IndividualAddress) -> u64 {
        self.entries
            .get(&ia)
            .and_then(|entry| entry.serial)
            .map_or_else(|| self.seq_store.load_sender_seq(ia), |serial| self.receive_floor(&serial))
    }

    /// Persist a sender's replay floor after a verified group frame;
    /// failures logged, not fatal.
    // TODO: watermark batching if a store write per frame ever matters
    // on a busy secured bus (the device batches its *sending* counter
    // the same way).
    pub fn save_sender_seq(&mut self, ia: IndividualAddress, seq: u64) -> std::io::Result<()> {
        if let Some(serial) = self.entries.get(&ia).and_then(|entry| entry.serial) {
            self.save_device_seq(&serial, seq)
        } else {
            self.seq_store.save_sender_seq(ia, seq)
        }
    }
}

impl Default for SecurityStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 16] = [0x11; 16];
    const FDSK: [u8; 16] = [0x22; 16];
    const SERIAL: [u8; 6] = [0x00, 0xFA, 0x00, 0x00, 0x00, 0x01];

    fn ia() -> IndividualAddress {
        IndividualAddress::from_bytes(&[0x11, 0x2A])
    }

    #[test]
    fn plain_mode_yields_no_channel_even_with_key() {
        let store = SecurityStore::new();
        let entry = SecurityEntry::with_credentials(DeviceSecurityMode::Plain, None, Some(FDSK), Some(SERIAL))
            .expect("plain entries permit retained credentials");

        assert!(store.make_channel(&entry).expect("plain mode is not an error").is_none());
    }

    #[test]
    fn tool_key_takes_precedence_over_fdsk() {
        let store = SecurityStore::new();
        let entry = SecurityEntry::with_credentials(DeviceSecurityMode::Secure, Some(KEY), Some(FDSK), Some(SERIAL))
            .expect("tool key and FDSK form a valid secure entry");
        let ch = store.make_channel(&entry).expect("keyed entry").expect("secure mode");

        assert_eq!(ch.key(), &KEY);
    }

    #[test]
    fn committing_tool_key_preserves_factory_key_and_serial() {
        let mut store = SecurityStore::new();
        store.set_device_security(ia(), SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

        store.commit_tool_key(ia(), Some(SERIAL), KEY);

        let entry = store.entry(ia()).expect("entry survives rotation");

        assert_eq!(entry.tool_key(), Some(&KEY));
        assert_eq!(entry.fdsk(), Some(&FDSK));
        assert_eq!(entry.serial(), Some(SERIAL));
        assert_eq!(entry.mode(), DeviceSecurityMode::Secure);
    }

    #[test]
    fn a_tool_key_written_to_another_device_at_the_address_is_not_committed() {
        let mut store = SecurityStore::new();
        store.set_device_security(ia(), SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

        let mut other = SERIAL;
        other[5] ^= 1;

        store.commit_tool_key(ia(), Some(other), KEY);

        assert_eq!(store.entry(ia()).expect("entry stays").tool_key(), None);

        // A link whose credential names no serial number has only the
        // address to go by.
        store.commit_tool_key(ia(), None, KEY);

        assert_eq!(store.entry(ia()).expect("entry stays").tool_key(), Some(&KEY));
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_recent_sync_suppresses_the_next_handshake() {
        let mut store = SecurityStore::new();
        let factory = SecurityEntry::secure_with_fdsk(FDSK, SERIAL);
        store.set_device_security(ia(), factory.clone());
        store.seq_store.save_client_seq(42).expect("client floor seeds");
        store.seq_store.save_device_seq(&SERIAL, 17).expect("device floor seeds");

        assert!(!store.has_fresh_sync(&factory), "persisted counters do not prove current agreement");

        store.mark_synchronized(&factory);

        assert!(store.has_fresh_sync(&factory), "an immediately repeated connection may reuse the sync");

        tokio::time::advance(SECURE_SYNC_FRESHNESS).await;

        assert!(!store.has_fresh_sync(&factory), "the synchronization cache expires after two seconds");
        assert!(store.can_send_with(&SERIAL, &FDSK), "expiry requires a new connection sync, not retroactive distrust");

        let commissioned = SecurityEntry::secure_with_tool_key(KEY, SERIAL);
        store.set_device_security(ia(), commissioned.clone());

        assert!(!store.has_fresh_sync(&commissioned), "durable Tool-Key counters do not suppress synchronization");
        assert!(!store.can_send_with(&SERIAL, &KEY), "a different credential must synchronize before broadcast use");
    }

    /// A frame accepted under a lower floor is as little accepted twice as
    /// any other, and the stored number never falls.
    #[test]
    fn an_accepted_lower_floor_advances_and_ends_at_the_stored_one() {
        let mut store = SecurityStore::new();
        store.set_device_security(ia(), SecurityEntry::secure_with_fdsk(FDSK, SERIAL));
        store.save_device_seq(&SERIAL, 500).expect("in-memory save cannot fail");

        store.accept_device_sequence(SERIAL, 100);
        assert_eq!(store.receive_floor(&SERIAL), 100);
        assert_eq!(store.sender_seq_floor(ia()), 100, "group telegrams of the device follow");
        assert_eq!(store.device_sequence_floor(&SERIAL), 500);

        store.save_device_seq(&SERIAL, 102).expect("in-memory save cannot fail");
        assert_eq!(store.receive_floor(&SERIAL), 102);
        assert_eq!(store.device_sequence_floor(&SERIAL), 500);

        store.save_device_seq(&SERIAL, 501).expect("in-memory save cannot fail");
        assert_eq!(store.receive_floor(&SERIAL), 501);
        assert!(store.accepted_floors.is_empty());

        // A number that is not behind needs no permission and gets none.
        store.accept_device_sequence(SERIAL, 600);
        assert_eq!(store.receive_floor(&SERIAL), 501);
    }

    #[test]
    fn secure_without_key_is_an_error() {
        assert!(matches!(
            SecurityEntry::with_credentials(DeviceSecurityMode::Secure, None, None, Some(SERIAL)),
            Err(SecureError::MissingKey)
        ));
    }

    #[test]
    fn security_entry_debug_redacts_credentials() {
        let entry = SecurityEntry::with_credentials(
            DeviceSecurityMode::Secure,
            Some(*b"tool-key-canary!"),
            Some(*b"fdsk-key-canary!"),
            Some(SERIAL),
        )
        .expect("credentials are valid");
        let diagnostic = format!("{entry:?}");
        assert!(!diagnostic.contains("tool-key-canary"));
        assert!(!diagnostic.contains("fdsk-key-canary"));
        assert!(diagnostic.contains("[REDACTED]"));
    }

    #[test]
    fn client_seq_starts_at_timestamp_floor_and_is_monotonic() {
        let mut store = SecurityStore::new();

        // ms since 2018-01-05 — in 2026 this is comfortably above
        // 2×10¹¹ and can only have come from the timestamp floor
        // (the fresh MemSeqStore holds nothing).
        let first = store.reserve_sending_sequence().expect("sequence persists");
        assert!(first > 200_000_000_000, "seeded from wall clock, got {first}");

        let second = store.reserve_sending_sequence().expect("sequence persists");
        let third = store.reserve_sending_sequence().expect("sequence persists");
        assert_eq!(second, first + 1);
        assert_eq!(third, first + 2);
    }

    #[test]
    fn client_seq_resumes_from_persisted_value_when_higher() {
        let mut seq_store = MemSeqStore::new();
        let far_future = 0xFF00_0000_0000;
        seq_store.save_client_seq(far_future).expect("in-memory save cannot fail");

        let mut store = SecurityStore::with_store(Box::new(seq_store));
        assert_eq!(
            store.reserve_sending_sequence().expect("sequence persists"),
            far_future,
            "persisted value above the timestamp floor wins"
        );
    }

    #[test]
    fn channel_loads_counters_from_store() {
        let mut seq_store = MemSeqStore::new();
        seq_store.save_client_seq(42).expect("in-memory save cannot fail");
        seq_store.save_device_seq(&SERIAL, 17).expect("in-memory save cannot fail");

        let store = SecurityStore::with_store(Box::new(seq_store));
        let entry = SecurityEntry::secure_with_fdsk(FDSK, SERIAL);

        // Capture the lower bound before channel construction. Comparing to
        // a fresh wall-clock reading afterwards is flaky at a millisecond
        // boundary even when the channel selected the correct floor.
        let floor = knx_sequence_timestamp_floor();

        let mut ch = store.make_channel(&entry).expect("keyed entry").expect("secure mode");

        assert!(store.client_sequence() >= floor);
        assert_eq!(ch.apply_remote_sync(1), Err(SecureError::Replay { received: 1, expected: 17 }));
    }
}
