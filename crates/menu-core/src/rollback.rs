//! Pure-safe bounded interactive ZFS rollback boot-environment submenu model
//! and single-winner atomic confirmation latch.

use alloc::string::String;
use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::MenuKey;

/// Maximum number of rollback boot environments retained in the submenu.
pub const MAX_ROLLBACK_MENU_ENTRIES: usize = 64;

/// Menu metadata for a single read-only `elysian-rebuild-gen-*` snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackMenuEntry {
    /// Parsed rebuild generation number.
    pub generation: u64,
    /// Snapshot short name (without `@`).
    pub snapshot_name: String,
    /// Canonical `zfs:<spec>:/` root URI.
    pub root_uri: String,
    /// Transaction group ID that committed the snapshot.
    pub creation_txg: u64,
}

/// Action emitted by [`RollbackSubmenuState::handle_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollbackMenuAction {
    /// Stay in the rollback submenu.
    Pending,
    /// Exit back to the primary boot menu without booting a snapshot.
    Back,
    /// Boot the selected read-only rollback generation snapshot.
    ConfirmBoot {
        /// Index inside [`RollbackSubmenuState::entries`].
        index: usize,
        /// Generation number of the selected snapshot.
        generation: u64,
    },
}

/// Pure-safe bounded state machine for the ZFS rollback boot-environment submenu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackSubmenuState {
    entries: Vec<RollbackMenuEntry>,
    selected: usize,
}

impl RollbackSubmenuState {
    /// Creates a submenu state sorted newest generation first and capped at
    /// [`MAX_ROLLBACK_MENU_ENTRIES`].
    #[must_use]
    pub fn new(mut entries: Vec<RollbackMenuEntry>) -> Self {
        entries.sort_by(|a, b| {
            b.generation
                .cmp(&a.generation)
                .then_with(|| b.creation_txg.cmp(&a.creation_txg))
                .then_with(|| a.snapshot_name.cmp(&b.snapshot_name))
        });
        entries.dedup_by_key(|entry| entry.generation);
        entries.truncate(MAX_ROLLBACK_MENU_ENTRIES);
        Self {
            entries,
            selected: 0,
        }
    }

    /// Returns the bounded rollback entries (newest generation first).
    #[must_use]
    pub fn entries(&self) -> &[RollbackMenuEntry] {
        &self.entries
    }

    /// Returns the number of entries in this submenu.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no rollback snapshots are available.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the currently highlighted row index.
    #[must_use]
    pub fn selected(&self) -> usize {
        self.selected
    }

    /// Returns the currently highlighted rollback entry, if non-empty.
    #[must_use]
    pub fn selected_entry(&self) -> Option<&RollbackMenuEntry> {
        self.entries.get(self.selected)
    }

    /// Moves selection to `row`, clamped to the available entry range.
    pub fn select_row(&mut self, row: usize) {
        if self.entries.is_empty() {
            self.selected = 0;
        } else {
            self.selected = row.min(self.entries.len() - 1);
        }
    }

    /// Advances selection by one row without wrapping past the last entry.
    pub fn select_next(&mut self) {
        if !self.entries.is_empty() {
            let last = self.entries.len() - 1;
            self.selected = (self.selected + 1).min(last);
        }
    }

    /// Moves selection up by one row without underflowing below zero.
    pub fn select_prev(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    /// Processes a single hardware-independent key event inside the rollback submenu.
    pub fn handle_key(&mut self, key: MenuKey, page_size: usize) -> RollbackMenuAction {
        let page = page_size.max(1);
        let last = self.entries.len().saturating_sub(1);
        match key {
            MenuKey::Up => self.select_prev(),
            MenuKey::Down => self.select_next(),
            MenuKey::Home => self.selected = 0,
            MenuKey::End => self.selected = last,
            MenuKey::PageUp => self.selected = self.selected.saturating_sub(page),
            MenuKey::PageDown => self.selected = (self.selected + page).min(last),
            MenuKey::Left | MenuKey::Escape | MenuKey::Char('q') | MenuKey::Char('Q') => {
                return RollbackMenuAction::Back;
            }
            MenuKey::Enter => {
                if let Some(entry) = self.entries.get(self.selected) {
                    return RollbackMenuAction::ConfirmBoot {
                        index: self.selected,
                        generation: entry.generation,
                    };
                }
            }
            _ => {}
        }
        RollbackMenuAction::Pending
    }
}

/// Lock-free single-winner confirmation latch state: no winner yet.
const LATCH_EMPTY: u8 = 0;
/// Lock-free single-winner confirmation latch state: winner publishing generation.
const LATCH_CLAIMING: u8 = 1;
/// Lock-free single-winner confirmation latch state: generation published and visible.
const LATCH_CONFIRMED: u8 = 2;

/// Lock-free single-winner confirmation latch guaranteeing that at most one
/// rollback boot-environment generation can be committed per boot cycle, and
/// that concurrent readers never observe an uninitialized generation.
pub struct AtomicRollbackSelection {
    state: AtomicU8,
    generation: AtomicU64,
}

impl AtomicRollbackSelection {
    /// Creates an uncommitted rollback selection latch.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(LATCH_EMPTY),
            generation: AtomicU64::new(0),
        }
    }

    /// Creates an uncommitted rollback selection latch under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(LATCH_EMPTY),
            generation: AtomicU64::new(0),
        }
    }

    /// Attempts to claim confirmation for `generation`.
    ///
    /// Transitions `LATCH_EMPTY -> LATCH_CLAIMING -> LATCH_CONFIRMED` with
    /// release/acquire ordering so concurrent readers never observe the
    /// default placeholder value `0` before the winning generation is stored.
    ///
    /// Returns `true` strictly for the first winning caller; subsequent calls
    /// return `false` without overwriting the winning generation.
    pub fn try_confirm(&self, generation: u64) -> bool {
        if self
            .state
            .compare_exchange(
                LATCH_EMPTY,
                LATCH_CLAIMING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.generation.store(generation, Ordering::Release);
            self.state.store(LATCH_CONFIRMED, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Returns `true` once a rollback generation has been fully published.
    #[must_use]
    pub fn is_confirmed(&self) -> bool {
        self.state.load(Ordering::Acquire) == LATCH_CONFIRMED
    }

    /// Returns the committed generation if and only if publication completed.
    #[must_use]
    pub fn confirmed_generation(&self) -> Option<u64> {
        if self.state.load(Ordering::Acquire) == LATCH_CONFIRMED {
            Some(self.generation.load(Ordering::Acquire))
        } else {
            None
        }
    }
}

impl Default for AtomicRollbackSelection {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    fn mk_entry(generation: u64, txg: u64) -> RollbackMenuEntry {
        RollbackMenuEntry {
            generation,
            snapshot_name: format!("elysian-rebuild-gen-{}", generation),
            root_uri: format!("zfs:rpool@elysian-rebuild-gen-{}:/", generation),
            creation_txg: txg,
        }
    }

    #[test]
    fn submenu_sorts_bounds_navigates_and_confirms() {
        let mut state = RollbackSubmenuState::new(vec![
            mk_entry(10, 100),
            mk_entry(42, 420),
            mk_entry(42, 450),
            mk_entry(19, 190),
        ]);
        assert_eq!(state.len(), 3);
        assert_eq!(state.selected_entry().unwrap().generation, 42);
        assert_eq!(state.selected_entry().unwrap().creation_txg, 450);

        assert_eq!(
            state.handle_key(MenuKey::Down, 4),
            RollbackMenuAction::Pending
        );
        assert_eq!(state.selected_entry().unwrap().generation, 19);

        assert_eq!(
            state.handle_key(MenuKey::Enter, 4),
            RollbackMenuAction::ConfirmBoot {
                index: 1,
                generation: 19,
            }
        );
        assert_eq!(
            state.handle_key(MenuKey::End, 4),
            RollbackMenuAction::Pending
        );
        assert_eq!(state.selected_entry().unwrap().generation, 10);
        assert_eq!(
            state.handle_key(MenuKey::Escape, 4),
            RollbackMenuAction::Back
        );
    }

    #[test]
    fn empty_submenu_never_confirms_boot() {
        let mut state = RollbackSubmenuState::new(Vec::new());
        assert!(state.is_empty());
        assert_eq!(
            state.handle_key(MenuKey::Down, 4),
            RollbackMenuAction::Pending
        );
        assert_eq!(
            state.handle_key(MenuKey::Enter, 4),
            RollbackMenuAction::Pending
        );
        assert_eq!(state.handle_key(MenuKey::Left, 4), RollbackMenuAction::Back);
    }

    #[test]
    fn atomic_rollback_selection_is_single_winner() {
        let latch = AtomicRollbackSelection::new();
        assert!(!latch.is_confirmed());
        assert_eq!(latch.confirmed_generation(), None);
        assert!(latch.try_confirm(42));
        assert!(!latch.try_confirm(99));
        assert!(latch.is_confirmed());
        assert_eq!(latch.confirmed_generation(), Some(42));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_rollback_selection_single_winner() {
        loom::model(|| {
            let latch = Arc::new(AtomicRollbackSelection::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);

            let t1 = thread::spawn(move || l1.try_confirm(11));
            let t2 = thread::spawn(move || l2.try_confirm(22));

            let w1 = t1.join().unwrap();
            let w2 = t2.join().unwrap();

            assert_ne!(w1, w2);
            assert!(latch.is_confirmed());
            let expected = if w1 { 11 } else { 22 };
            // Once both threads join, the winner's generation store is visible.
            assert_eq!(latch.confirmed_generation(), Some(expected));
        });
    }

    #[test]
    fn loom_rollback_selection_rejects_late_loser() {
        loom::model(|| {
            let latch = Arc::new(AtomicRollbackSelection::new());
            assert!(latch.try_confirm(42));
            let l1 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.try_confirm(7));
            assert!(!t1.join().unwrap());
            assert_eq!(latch.confirmed_generation(), Some(42));
        });
    }

    #[test]
    fn loom_rollback_selection_reader_never_sees_uninitialized_generation() {
        loom::model(|| {
            let latch = Arc::new(AtomicRollbackSelection::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let lr = Arc::clone(&latch);

            let t1 = thread::spawn(move || l1.try_confirm(11));
            let t2 = thread::spawn(move || l2.try_confirm(22));
            let tr = thread::spawn(move || lr.confirmed_generation());

            let observed = tr.join().unwrap();
            let w1 = t1.join().unwrap();
            let w2 = t2.join().unwrap();

            assert_ne!(w1, w2);
            let winner = if w1 { 11 } else { 22 };
            assert!(matches!(observed, None | Some(11) | Some(22)));
            if let Some(seen) = observed {
                assert_eq!(seen, winner);
            }
            assert!(latch.is_confirmed());
            assert_eq!(latch.confirmed_generation(), Some(winner));
        });
    }
}
