//! Where the user is in a project, and the way back.

use zweidraehte_editor::keys::EditableKey;
use zweidraehte_ets_files::archive::PackageCatalogSelector;
use zweidraehte_project::{FunctionId, GroupRange, NetId, ProjectDeviceId, SegmentRef, SpaceId, TradeId};
use zweidraehte_proto::address::IndividualAddress;

use crate::icons::{self, Icon};
use crate::language::texts;
use crate::monitor::Page;

/// The ways to look at a project. Each arranges it as a tree of its own.
///
/// Exhaustive by design: a pane has to say what it shows for each of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum View {
    Buildings,
    Topology,
    GroupAddresses,
    /// The devices by who looks after them.
    Trades,
    /// The products that devices can be added of.
    Catalog,
    /// The traffic on the bus. It is no part of the project, and has no tree.
    Monitor,
    /// What the monitor has beside the telegrams, see [`Page`].
    Page(Page),
}

impl View {
    pub const ALL: [Self; 8] = [
        Self::Buildings,
        Self::Topology,
        Self::GroupAddresses,
        Self::Trades,
        Self::Catalog,
        Self::Monitor,
        Self::Page(Page::Device),
        Self::Page(Page::Keyring),
    ];

    /// Whether it is about the bus, and has nothing of the project in a tree.
    pub const fn is_of_monitor(self) -> bool {
        matches!(self, Self::Monitor | Self::Page(_))
    }

    /// Whether to offer it, wherever it may be open already.
    pub fn is_offered(self) -> bool {
        if let Self::Page(page) = self { page.is_offered() } else { true }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Buildings => texts().buildings,
            Self::Topology => texts().topology,
            Self::GroupAddresses => texts().group_addresses,
            Self::Trades => texts().trades,
            Self::Catalog => texts().catalog,
            Self::Monitor => texts().monitor,
            Self::Page(page) => page.look().1,
        }
    }

    pub fn icon(self) -> Icon {
        match self {
            Self::Buildings => icons::BUILDINGS,
            Self::Topology => icons::TOPOLOGY,
            Self::GroupAddresses => icons::GROUP_ADDRESSES,
            Self::Trades => icons::TRADE,
            Self::Catalog => icons::CATALOG,
            Self::Monitor => icons::MONITOR,
            Self::Page(page) => page.look().0,
        }
    }
}

/// Something in a project that can be selected.
///
/// Exhaustive by design: every item has contents and properties to show.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Item {
    /// The project as the view shows it: the root that everything in the
    /// view is under, apart from the search folders.
    Project,
    /// What the search folders of a view are in. They stand beside the root,
    /// since they find things and do not hold them.
    SearchFolders,
    Space(SpaceId),
    /// The devices that are in no space.
    NoSpace,
    /// The devices that are on no line yet.
    NoLine,
    /// The nets that no object is linked with.
    Unlinked,
    /// The devices that do not hold what the project says.
    Outdated,
    /// One of these where the search folder lists it. The device is in the
    /// same tree a second time, and only the node that was clicked is
    /// selected. Nothing but the trees tells the two apart: what is done with
    /// it is done with [`Self::found`].
    OutdatedDevice(ProjectDeviceId),
    Area(u8),
    /// A line, as its main segment, or a segment of one.
    Segment(SegmentRef),
    Range(GroupRange),
    Net(NetId),
    Device(ProjectDeviceId),
    /// A group object of a device. It is in tables only, and is no place to
    /// go to.
    Object(ProjectDeviceId, u16),
    Function(FunctionId),
    /// A group address of a function, by its place there. This and what
    /// follows down to the additional address are in tables only, too.
    FunctionPoint(FunctionId, usize),
    Trade(TradeId),
    /// By its place in the list.
    Task(usize),
    /// A tunnel or another connection of a device, by its number.
    Interface(ProjectDeviceId, u8),
    /// An additional individual address of a KNX/IP device.
    AdditionalAddress(ProjectDeviceId, IndividualAddress),
    /// By its ID, as are the sections of the catalogue below it.
    Manufacturer(String),
    CatalogSection(String),
    /// An entry of the catalogue. It is in tables only, too.
    Product(PackageCatalogSelector),
    /// The certificate of a device, in tables only as well.
    Certificate(EditableKey),
}

impl Item {
    /// The item itself, where this is how a search folder lists it.
    pub fn found(&self) -> Self {
        match self {
            Self::OutdatedDevice(id) => Self::Device(id.clone()),
            item => item.clone(),
        }
    }
}

/// What one pane shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub view: View,
    pub item: Item,
}

impl Place {
    pub const fn start(view: View) -> Self {
        Self { view, item: Item::Project }
    }
}

/// The places visited in one project, across its panes: each step names the
/// pane it was made in, so going back undoes the last move, wherever it was.
#[derive(Debug, Default)]
pub struct History {
    steps: Vec<Step>,
    /// How many of `steps` are done. Those behind were gone back over.
    done: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Step {
    pane: usize,
    from: Place,
    to: Place,
}

/// A pane and where it goes.
pub type Move = (usize, Place);

impl History {
    /// More steps than anyone goes back; the oldest are forgotten.
    const LIMIT: usize = 200;

    pub fn record(&mut self, pane: usize, from: Place, to: Place) {
        if from == to {
            return;
        }

        self.steps.truncate(self.done);
        self.steps.push(Step { pane, from, to });

        if self.steps.len() > Self::LIMIT {
            self.steps.remove(0);
        }

        self.done = self.steps.len();
    }

    /// Drop the moves of a pane that was closed.
    pub fn forget(&mut self, pane: usize) {
        self.done = self.steps[..self.done].iter().filter(|step| step.pane != pane).count();
        self.steps.retain(|step| step.pane != pane);
    }

    pub fn can_go_back(&self) -> bool {
        self.done > 0
    }

    pub fn can_go_forward(&self) -> bool {
        self.done < self.steps.len()
    }

    pub fn back(&mut self) -> Option<Move> {
        self.done = self.done.checked_sub(1)?;
        let step = &self.steps[self.done];

        Some((step.pane, step.from.clone()))
    }

    pub fn forward(&mut self) -> Option<Move> {
        let step = self.steps.get(self.done)?;
        self.done += 1;

        Some((step.pane, step.to.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area(number: u8) -> Place {
        Place { view: View::Topology, item: Item::Area(number) }
    }

    #[test]
    fn back_and_forward_retrace_the_moves_of_every_pane() {
        let mut history = History::default();
        assert_eq!(history.back(), None);

        history.record(0, area(1), area(2));
        history.record(1, area(7), area(8));

        assert_eq!(history.back(), Some((1, area(7))));
        assert_eq!(history.back(), Some((0, area(1))));
        assert!(!history.can_go_back());

        assert_eq!(history.forward(), Some((0, area(2))));
        assert_eq!(history.forward(), Some((1, area(8))));
        assert_eq!(history.forward(), None);
    }

    #[test]
    fn a_new_move_ends_the_way_forward() {
        let mut history = History::default();
        history.record(0, area(1), area(2));
        history.record(0, area(2), area(3));

        history.back();
        history.record(0, area(2), area(4));

        assert!(!history.can_go_forward());
        assert_eq!(history.back(), Some((0, area(2))));
        assert_eq!(history.back(), Some((0, area(1))));
    }

    #[test]
    fn the_moves_of_a_closed_pane_are_forgotten() {
        let mut history = History::default();
        history.record(0, area(1), area(2));
        history.record(1, area(7), area(8));
        history.record(0, area(2), area(3));
        history.back();

        history.forget(1);

        assert_eq!(history.back(), Some((0, area(1))));
        assert!(!history.can_go_back());
        assert_eq!(history.forward(), Some((0, area(2))));
        assert_eq!(history.forward(), Some((0, area(3))));
    }

    #[test]
    fn staying_in_place_is_no_move() {
        let mut history = History::default();
        history.record(0, area(1), area(1));

        assert!(!history.can_go_back());
    }

    #[test]
    fn the_oldest_moves_are_forgotten() {
        let mut history = History::default();
        for number in 0..=u8::MAX {
            history.record(0, area(number), area(number.wrapping_add(1)));
        }

        let ways_back = std::iter::from_fn(|| history.back()).count();
        assert_eq!(ways_back, History::LIMIT);
    }
}
