//! Access protection by keys (03/03/07 §3.5.5 and §3.5.6).

use zweidraehte_proto::messages::apdu::auth::{AuthorizeRequest, AuthorizeResponse, KeyResponse, KeyWrite};

use crate::dissect::{Dissect, Service};
use crate::finding::FindingKind;
use crate::scope::Scope;

struct AccessLevel(u8);

impl Dissect for AccessLevel {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.number("access.level", "Access level", 8, self.0);
    }
}

struct AccessKey([u8; 4]);

impl Dissect for AccessKey {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.hex("access.key", "Key", 32, u32::from_be_bytes(self.0));
        scope.mark_secret();
    }
}

impl Dissect for AuthorizeRequest {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.reserved(8);
        scope.add(&AccessKey(self.key));
    }
}

impl Service<'_> for AuthorizeRequest {
    const HAS_KEY: bool = true;

    fn parse(message: &[u8]) -> Option<Self> {
        Self::parse(message)
    }
}

/// The level that a key gave access to.
pub(super) struct AuthorizedLevel(AccessLevel);

impl Dissect for AuthorizedLevel {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&self.0);
    }
}

impl Service<'_> for AuthorizedLevel {
    fn parse(message: &[u8]) -> Option<Self> {
        AuthorizeResponse::parse(message).map(|level| Self(AccessLevel(level)))
    }
}

impl Dissect for KeyWrite {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&AccessLevel(self.level));
        scope.add(&AccessKey(self.key));
    }
}

impl Service<'_> for KeyWrite {
    const HAS_KEY: bool = true;

    fn parse(message: &[u8]) -> Option<Self> {
        Self::parse(message)
    }
}

/// The level whose key was changed.
pub(super) struct KeyLevel(AccessLevel);

impl Dissect for KeyLevel {
    fn dissect(&self, scope: &mut Scope<'_>) {
        const REFUSED: u8 = 0xFF;

        scope.add(&self.0);
        if self.0.0 == REFUSED {
            scope.finding_here(FindingKind::Refused);
        }
    }
}

impl Service<'_> for KeyLevel {
    fn parse(message: &[u8]) -> Option<Self> {
        KeyResponse::parse(message).map(|level| Self(AccessLevel(level)))
    }
}
