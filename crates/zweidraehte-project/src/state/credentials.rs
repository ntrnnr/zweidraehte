//! Commitments to the credentials a device was loaded with.
//!
//! A commitment names a key by identity and proves its value without
//! revealing it, so a project can tell whether the group key a device holds
//! is the one it would load now.

use crate::keys::{KeyEpoch, KeyId, KeyKind, KeyMetadata, KeyScope, format_serial};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialCommitment {
    pub id: KeyId,
    pub epoch: Option<KeyEpoch>,
    pub commitment: [u8; 32],
}

impl CredentialCommitment {
    pub fn from_metadata(metadata: &KeyMetadata) -> Option<Self> {
        if metadata.id.kind == KeyKind::Fdsk {
            return None;
        }

        let mut proof = Self { id: metadata.id.clone(), epoch: metadata.epoch, commitment: [0; 32] };
        proof.commitment = semantic_fingerprint("credential", &proof.identity(), &metadata.fingerprint);

        Some(proof)
    }

    // This spelling is part of the commitment domain. Keep it unchanged:
    // persisted commitments cannot be converted back into key fingerprints.
    pub fn identity(&self) -> String {
        let kind = match self.id.kind {
            KeyKind::Fdsk => "fdsk",
            KeyKind::ToolKey => "tool-key",
            KeyKind::GroupKey => "group-key",
            KeyKind::DeviceAuthenticationCode => "device-authentication-code",
            KeyKind::BackboneKey => "backbone-key",
            KeyKind::IpPasswordHash => "ip-password-hash",
            KeyKind::TunnellingKey => "tunnelling-key",
            KeyKind::AccessKey => "access-key",
        };

        let scope = match &self.id.scope {
            KeyScope::Project => "project".into(),
            KeyScope::Device(id) => format!("device:{id}"),
            KeyScope::SerialNumber(serial) => format!("serial-number:{}", format_serial(serial)),
            KeyScope::Group(id) => format!("group:{id}"),
            KeyScope::IpBackbone => "ip-backbone".into(),
            KeyScope::IpInterface(id) => format!("ip-interface:{id}"),
            KeyScope::IpUser { interface, user_id } => format!("ip-user:{interface}:{user_id}"),
        };

        let epoch = self.epoch.map_or_else(|| "active".into(), |epoch| epoch.0.to_string());
        format!("{kind}:{scope}:{epoch}")
    }
}

impl CredentialCommitment {
    #[cfg(feature = "storage")]
    pub(crate) fn validate_set(proofs: &[Self]) -> Result<(), String> {
        for proof in proofs {
            if proof.id.kind == KeyKind::Fdsk
                || matches!(&proof.id.scope, KeyScope::Device(id) | KeyScope::Group(id) | KeyScope::IpInterface(id) if id.is_empty())
                || matches!(&proof.id.scope, KeyScope::IpUser { interface, .. } if interface.is_empty())
                || proof.id.kind == KeyKind::GroupKey && !matches!(proof.id.scope, KeyScope::Group(_))
            {
                return Err("malformed deployed credential proof".into());
            }
        }

        if proofs.windows(2).any(|pair| pair[0].id >= pair[1].id) {
            return Err("deployed credential proofs must be sorted and unique".into());
        }

        Ok(())
    }
}

/// The existing credential commitment domain is deliberately stable across
/// image-format migrations. This function never receives raw secret bytes.
pub fn semantic_fingerprint(namespace: &str, identity: &str, value: &[u8]) -> [u8; 32] {
    let id = format!("semantic:{namespace}:{identity}");
    let mut hash = Sha256::new();
    hash.update(b"zweidraehte-programming-manifest-v1\0");
    hash.update(id.as_bytes());
    hash.update([0]);
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group_key(epoch: u32, commitment: u8) -> CredentialCommitment {
        CredentialCommitment {
            id: KeyId { kind: KeyKind::GroupKey, scope: KeyScope::Group("light".into()) },
            epoch: Some(KeyEpoch(epoch)),
            commitment: [commitment; 32],
        }
    }

    #[test]
    fn the_commitment_domain_is_stable() {
        assert_eq!(semantic_fingerprint("credential", "group-key:group:floor:room:7", &[9; 32]), [
            153, 31, 11, 6, 121, 181, 30, 136, 75, 235, 214, 236, 8, 24, 3, 236, 234, 185, 77, 34, 22, 165, 136, 137,
            114, 14, 55, 187, 104, 28, 184, 70,
        ]);
        assert_eq!(group_key(7, 0).identity(), "group-key:group:light:7");
    }

    #[cfg(feature = "storage")]
    #[test]
    fn proofs_are_strictly_ordered_and_unique() {
        let proof = group_key(1, 1);

        assert!(CredentialCommitment::validate_set(&[proof.clone(), proof]).is_err());

        let mut device_scoped = group_key(1, 1);
        device_scoped.id.scope = KeyScope::Device("button".into());

        assert!(CredentialCommitment::validate_set(&[device_scoped]).is_err());
        assert!(CredentialCommitment::validate_set(&[group_key(1, 1)]).is_ok());
    }
}
