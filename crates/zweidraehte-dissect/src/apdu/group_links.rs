//! `A_Link_*`: which group addresses a group object has (03/03/07 §3.4.6).

use zweidraehte_proto::address::GroupAddress;
use zweidraehte_proto::messages::apdu::link::{LinkRead, LinkResponse, LinkWrite};

use crate::dissect::{Dissect, Service};
use crate::field::FieldValue;
use crate::finding::FindingKind;
use crate::scope::Scope;

struct GroupObject(u8);

impl Dissect for GroupObject {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.number("link.group_object", "Group object", 8, self.0);
    }
}

struct StartIndex(u8);

impl Dissect for StartIndex {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.number("link.start_index", "Start index", 4, self.0);
    }
}

struct LinkedAddress(GroupAddress);

impl Dissect for LinkedAddress {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.value("link.group_address", "Group address", 16, FieldValue::Group(self.0));
    }
}

impl Dissect for LinkRead {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&GroupObject(self.group_object));
        scope.reserved(4);
        scope.add(&StartIndex(self.start_index));
    }
}

impl Service<'_> for LinkRead {
    fn parse(message: &[u8]) -> Option<Self> {
        Self::parse(message)
    }
}

impl Dissect for LinkResponse<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&GroupObject(self.group_object));
        scope.number("link.sending_index", "Index of the sending address", 4, self.sending_address);
        scope.add(&StartIndex(self.start_index));
        if self.start_index == 0 {
            scope.finding_here(FindingKind::Refused);
        }
        for address in self.group_addresses() {
            scope.add(&LinkedAddress(address));
        }
    }
}

impl<'a> Service<'a> for LinkResponse<'a> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        Self::parse(message)
    }
}

impl Dissect for LinkWrite {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&GroupObject(self.group_object));
        scope.reserved(6);
        scope.flag("link.action", "Action", self.is_removed, ["Add", "Delete"]);
        scope.flag("link.sending", "Sending address", self.is_sending, ["No", "Yes"]);
        scope.add(&LinkedAddress(self.group_address));
    }
}

impl Service<'_> for LinkWrite {
    fn parse(message: &[u8]) -> Option<Self> {
        Self::parse(message)
    }
}
