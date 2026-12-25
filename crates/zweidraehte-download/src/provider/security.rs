//! Owned security values: management credentials and device tables.
//!
//! Source selection, conflict policy and provenance construction belong to the
//! installation adapter. These values retain one set of application tables and
//! lend management credentials to the bus without teaching it project policy.

use std::collections::BTreeMap;
use std::num::NonZeroU8;
use zweidraehte_project::{KeyMetadata, LoadedKeyRecord};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_util::secret::SecretBytes;

/// Private IP Secure bytes resolved alongside the public topology intent.
///
/// Debug output redacts every secret.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ResolvedIpSecureConfiguration {
    pub backbone_key: Option<SecretBytes>,
    pub device_authentication_code: Option<SecretBytes>,
    /// Sorted by user ID, one hash per user.
    pub password_hashes: Vec<(NonZeroU8, SecretBytes)>,
}

impl ResolvedIpSecureConfiguration {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_backbone_key(mut self, key: [u8; 16]) -> Self {
        self.backbone_key = Some(key.into());
        self
    }

    pub fn with_device_authentication_code(mut self, code: [u8; 16]) -> Self {
        self.device_authentication_code = Some(code.into());
        self
    }

    pub fn with_password_hash(mut self, user_id: NonZeroU8, hash: [u8; 16]) -> Self {
        if let Some((_, existing)) = self.password_hashes.iter_mut().find(|(existing, _)| *existing == user_id) {
            *existing = hash.into();
        } else {
            self.password_hashes.push((user_id, hash.into()));
            self.password_hashes.sort_by_key(|(user_id, _)| *user_id);
        }

        self
    }

    pub fn backbone_key(&self) -> Option<&[u8; 16]> {
        self.backbone_key.as_ref().map(|key| key.key16_ref().expect("backbone keys have fixed width"))
    }

    pub fn device_authentication_code(&self) -> Option<&[u8; 16]> {
        self.device_authentication_code
            .as_ref()
            .map(|code| code.key16_ref().expect("device authentication codes have fixed width"))
    }

    pub fn password_hashes(&self) -> impl ExactSizeIterator<Item = (NonZeroU8, &[u8; 16])> {
        self.password_hashes
            .iter()
            .map(|(user_id, hash)| (*user_id, hash.key16_ref().expect("IP password hashes have fixed width")))
    }
}

impl core::fmt::Debug for ResolvedIpSecureConfiguration {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ResolvedIpSecureConfiguration")
            .field("backbone_key", &self.backbone_key.as_ref().map(|_| "[REDACTED]"))
            .field("device_authentication_code", &self.device_authentication_code.as_ref().map(|_| "[REDACTED]"))
            .field("password_users", &self.password_hashes.iter().map(|(user_id, _)| *user_id).collect::<Vec<_>>())
            .finish()
    }
}

/// A device the configured device exchanges secured point-to-point
/// telegrams with: whose sending sequence number its security individual
/// address table (SIAT) records.
#[derive(Clone)]
pub struct SecurePeer {
    pub address: IndividualAddress,
    /// The key the peer synchronises management under.
    pub tool_key: SecretBytes,
    pub serial_number: Option<[u8; 6]>,
}

impl core::fmt::Debug for SecurePeer {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SecurePeer")
            .field("address", &self.address)
            .field("tool_key", &"[REDACTED]")
            .field("serial_number", &self.serial_number)
            .finish()
    }
}

/// Key material and device tables resolved before any bus mutation.
///
/// [`Default`] holds no serial number, secrets or tables; the `with_*`
/// setters add each value that was resolved.
#[derive(Clone, Default)]
pub struct ResolvedKeyMaterial {
    serial_number: Option<[u8; 6]>,
    fdsk: Option<SecretBytes>,
    tool_key: Option<SecretBytes>,
    /// The tool keys before that one, which the device may still hold.
    retired_tool_keys: Vec<SecretBytes>,
    application_security: Option<SecurityConfig>,
    security_proxy: Option<SecurityProxyConfig>,
    ip_secure: Option<ResolvedIpSecureConfiguration>,
    secured_groups: BTreeMap<GroupAddress, GroupObjectProtection>,
    secure_peers: Vec<SecurePeer>,
    needs_tool_key_generation: bool,
    /// Non-secret audit trail for every value which participated in the
    /// merge. Equal values retain both origins instead of collapsing into an
    /// untraceable byte array.
    provenance: Vec<KeyMetadata>,
}

impl core::fmt::Debug for ResolvedKeyMaterial {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ResolvedKeyMaterial")
            .field("serial_number", &self.serial_number)
            .field("fdsk", &self.fdsk.as_ref().map(|_| "[REDACTED]"))
            .field("tool_key", &self.tool_key.as_ref().map(|_| "[REDACTED]"))
            .field("retired_tool_keys", &self.retired_tool_keys.len())
            .field("application_security", &self.application_security.as_ref().map(|_| "[REDACTED]"))
            .field("security_proxy", &self.security_proxy)
            .field("ip_secure", &self.ip_secure)
            .field("secured_groups", &self.secured_groups)
            .field("secure_peers", &self.secure_peers)
            .field("needs_tool_key_generation", &self.needs_tool_key_generation)
            .field("provenance", &self.provenance)
            .finish()
    }
}

impl ResolvedKeyMaterial {
    pub fn with_serial_number(mut self, serial_number: [u8; 6]) -> Self {
        self.serial_number = Some(serial_number);
        self
    }

    pub fn with_fdsk(mut self, fdsk: [u8; 16]) -> Self {
        self.fdsk = Some(fdsk.into());
        self
    }

    pub fn with_tool_key(mut self, tool_key: [u8; 16]) -> Self {
        self.tool_key = Some(tool_key.into());
        self
    }

    pub fn with_application_security(mut self, security: SecurityConfig) -> Self {
        self.application_security = Some(security);
        self
    }

    pub fn with_security_proxy(mut self, proxy: SecurityProxyConfig) -> Self {
        self.security_proxy = Some(proxy);
        self
    }

    pub fn with_secure_peers(mut self, peers: Vec<SecurePeer>) -> Self {
        self.secure_peers = peers;
        self
    }

    pub fn with_ip_secure(mut self, security: ResolvedIpSecureConfiguration) -> Self {
        self.ip_secure = Some(security);
        self
    }

    pub fn with_secured_groups(mut self, secured_groups: BTreeMap<GroupAddress, GroupObjectProtection>) -> Self {
        self.secured_groups = secured_groups;
        self
    }

    pub fn requiring_tool_key_generation(mut self) -> Self {
        self.needs_tool_key_generation = true;
        self
    }

    pub fn with_provenance(mut self, provenance: Vec<KeyMetadata>) -> Self {
        self.provenance = provenance;
        self
    }

    pub fn serial_number(&self) -> Option<[u8; 6]> {
        self.serial_number
    }

    pub fn fdsk(&self) -> Option<&[u8; 16]> {
        self.fdsk.as_ref().map(|key| key.key16_ref().expect("FDSKs have fixed width"))
    }

    pub fn tool_key(&self) -> Option<&[u8; 16]> {
        self.tool_key.as_ref().map(|key| key.key16_ref().expect("tool keys have fixed width"))
    }

    /// The tool keys that were replaced since the device was last loaded, the
    /// oldest first.
    pub fn retired_tool_keys(&self) -> impl Iterator<Item = &[u8; 16]> {
        self.retired_tool_keys.iter().map(|key| key.key16_ref().expect("tool keys have fixed width"))
    }

    /// The tool key that the device answers to, going by what its programming
    /// record says of it: a replaced one until the device is loaded with
    /// [`Self::tool_key`].
    pub fn held_tool_key(&self, loaded: LoadedKeyRecord) -> Option<&[u8; 16]> {
        let LoadedKeyRecord::Key { fingerprint } = loaded else { return self.tool_key() };
        let replaced = self.retired_tool_keys.iter().find(|key| key.fingerprint() == fingerprint);

        replaced.map(|key| key.key16_ref().expect("tool keys have fixed width")).or_else(|| self.tool_key())
    }

    pub fn application_security(&self) -> Option<&SecurityConfig> {
        self.application_security.as_ref()
    }

    pub fn security_proxy(&self) -> Option<&SecurityProxyConfig> {
        self.security_proxy.as_ref()
    }

    pub fn secure_peers(&self) -> &[SecurePeer] {
        &self.secure_peers
    }

    pub fn ip_secure(&self) -> Option<&ResolvedIpSecureConfiguration> {
        self.ip_secure.as_ref()
    }

    pub fn secured_groups(&self) -> &BTreeMap<GroupAddress, GroupObjectProtection> {
        &self.secured_groups
    }

    pub fn needs_tool_key_generation(&self) -> bool {
        self.needs_tool_key_generation
    }

    pub fn provenance(&self) -> &[KeyMetadata] {
        &self.provenance
    }
}

/// Installation-specific KNX Data Secure tables.
#[derive(Clone, Default)]
pub struct SecurityConfig {
    group_keys: Vec<(GroupAddress, SecretBytes)>,
    siat: Vec<(IndividualAddress, u64)>,
    group_objects: Vec<GroupObjectSecurity>,
}

impl SecurityConfig {
    pub fn new(
        group_keys: Vec<(GroupAddress, [u8; 16])>,
        siat: Vec<(IndividualAddress, u64)>,
        group_objects: Vec<GroupObjectSecurity>,
    ) -> Self {
        Self {
            group_keys: group_keys.into_iter().map(|(address, key)| (address, key.into())).collect(),
            siat,
            group_objects,
        }
    }

    pub fn group_keys(&self) -> impl ExactSizeIterator<Item = (GroupAddress, &[u8; 16])> {
        self.group_keys.iter().map(|(address, key)| (*address, key.key16_ref().expect("group keys have fixed width")))
    }

    pub fn siat(&self) -> &[(IndividualAddress, u64)] {
        &self.siat
    }

    pub fn group_objects(&self) -> &[GroupObjectSecurity] {
        &self.group_objects
    }
}

impl core::fmt::Debug for SecurityConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SecurityConfig")
            .field("group_keys", &format_args!("[REDACTED; {} entries]", self.group_keys.len()))
            .field("siat", &self.siat)
            .field("group_objects", &self.group_objects)
            .finish()
    }
}

/// What a coupler is given that takes group telegrams between a side that
/// secures an address and a side that does not.
///
/// Such a coupler, a security proxy, secures a telegram on its way to the
/// secured side and opens it on its way to the plain one. It needs the key
/// of every address that is secured on one side only; an address secured on
/// both sides, or on neither, passes as it is and is not listed.
///
/// Which side secures an address follows from the devices of the whole
/// installation, so the installation adapter supplies the list.
#[derive(Clone, Default)]
pub struct SecurityProxyConfig {
    groups: Vec<ProxiedGroup>,
    firewall: Option<ProxyFirewall>,
}

impl SecurityProxyConfig {
    /// A proxy for `groups`. Its firewall follows the groups unless
    /// [`with_firewall`](Self::with_firewall) sets it.
    pub fn new(groups: Vec<ProxiedGroup>) -> Self {
        Self { groups, firewall: None }
    }

    pub fn with_firewall(mut self, firewall: ProxyFirewall) -> Self {
        self.firewall = Some(firewall);
        self
    }

    pub fn groups(&self) -> &[ProxiedGroup] {
        &self.groups
    }

    /// Requested firewall policy. If absent, derive the policy from the proxy's
    /// duties.
    pub fn firewall(&self) -> Option<ProxyFirewall> {
        self.firewall
    }
}

impl core::fmt::Debug for SecurityProxyConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SecurityProxyConfig")
            .field("groups", &self.groups)
            .field("firewall", &self.firewall)
            .finish()
    }
}

/// A group address a security proxy secures on one of its sides.
#[derive(Clone)]
pub struct ProxiedGroup {
    pub address: GroupAddress,
    /// The side whose devices secure the address.
    pub secured_side: CouplerSide,
    key: SecretBytes,
    /// The devices that send to the address on the secured side, each with
    /// the last sequence number known to be used up. The proxy checks their
    /// telegrams, so they join its security individual address table.
    pub senders: Vec<(IndividualAddress, u64)>,
}

impl ProxiedGroup {
    pub fn new(
        address: GroupAddress,
        secured_side: CouplerSide,
        key: [u8; 16],
        senders: Vec<(IndividualAddress, u64)>,
    ) -> Self {
        Self { address, secured_side, key: key.into(), senders }
    }

    pub fn key(&self) -> &[u8; 16] {
        self.key.key16_ref().expect("group keys have fixed width")
    }
}

impl core::fmt::Debug for ProxiedGroup {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ProxiedGroup")
            .field("address", &self.address)
            .field("secured_side", &self.secured_side)
            .field("key", &"[REDACTED]")
            .field("senders", &self.senders)
            .finish()
    }
}

/// Exhaustive by design: a coupler has the side towards the backbone and the
/// side towards its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CouplerSide {
    /// Towards the backbone or main line.
    Primary,
    /// Towards the coupler's own line or segment.
    Secondary,
}

/// Whether the security proxy blocks traffic it cannot verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyFirewall {
    /// Telegrams to individual addresses.
    pub unicast: bool,
    /// Broadcast telegrams.
    pub broadcast: bool,
}

/// Exhaustive by design: one object's protection is its number and protection level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupObjectSecurity {
    pub com_object: u16,
    pub protection: GroupObjectProtection,
}

/// Exhaustive by design: Data Secure group traffic is plain, authenticated, or authenticated and encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GroupObjectProtection {
    Plain,
    Authentication,
    AuthenticationConfidentiality,
}

// Project coordination fills generated credentials and authenticated replay
// floors after resolving the other inputs.
impl ResolvedKeyMaterial {
    pub fn application_security_mut(&mut self) -> Option<&mut SecurityConfig> {
        self.application_security.as_mut()
    }

    /// Install the value with provenance supplied by the owning adapter.
    pub fn install_generated_tool_key(&mut self, key: [u8; 16], metadata: KeyMetadata) {
        self.tool_key = Some(key.into());
        self.needs_tool_key_generation = false;
        self.provenance.push(metadata);
    }

    /// Transfer already checked secrets without copying them through raw arrays.
    pub fn with_management_secrets(mut self, fdsk: Option<SecretBytes>, tool_key: Option<SecretBytes>) -> Self {
        self.fdsk = fdsk;
        self.tool_key = tool_key;

        self
    }

    pub fn with_retired_tool_keys(mut self, keys: Vec<SecretBytes>) -> Self {
        self.retired_tool_keys = keys;

        self
    }
}

impl SecurityConfig {
    pub fn replace_siat(&mut self, siat: Vec<(IndividualAddress, u64)>) {
        self.siat = siat;
    }

    /// Record `sequence` as the last valid sequence number of `address`,
    /// where the SIAT lists it.
    pub fn set_last_valid_sequence(&mut self, address: IndividualAddress, sequence: u64) {
        for (listed, last_valid) in &mut self.siat {
            if *listed == address {
                *last_valid = sequence;
            }
        }
    }
}
