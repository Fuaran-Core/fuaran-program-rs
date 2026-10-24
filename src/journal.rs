//! A bounded journal: the record of the steps an invocation took that a re-run could not reproduce
//! from the program alone — the host clock's reading, and each windowed-limit decision taken
//! against it ([`crate::window`]).
//!
//! It follows the reference's effect journal in what an entry may carry and how a step is
//! recorded, and differs in one deliberate respect: it is a RING. A device has a fixed arena, and a
//! journal that grows with every invocation is a journal that eventually stops the device, so this
//! one holds at most `capacity` entries and evicts the OLDEST to admit the newest, counting what it
//! evicted. An eviction is never silent: [`Journal::evicted`] says how many entries were dropped,
//! and [`Journal::complete`] says whether an invocation's record still begins at its first step.
//!
//! **What an entry carries.** The capability, never the payload — the same rule a denial keeps. An
//! entry names the invocation, the step's ordinal within it, the capability it was journaled under
//! and, where the capability alone cannot say what the step was about, its subject. A completed
//! step carries its value because that value is the record: the clock's reading, a counter.
//!
//! **Two records per step.** `Attempted` before the step and `Completed` / `Refused` after, so a
//! crash between the two leaves the step readable as indeterminate rather than as never taken.
//!
//! **What this is not.** It is the record, not the replay. The reference's durable interpreter
//! SERVES a recorded step to a resumed run instead of re-taking it; this crate does not carry the
//! durable interpreter, and a bounded journal cannot promise a replay of an invocation it has
//! evicted. A host that needs replay reads the record back itself.

use crate::prelude::*;
use alloc::collections::VecDeque;
use fuaran_core::json::JVal;

/// How far one journaled step got.
#[derive(Debug, Clone, PartialEq)]
pub enum JournalPhase {
    /// The step is about to be taken. Written BEFORE it.
    Attempted,
    /// The step was taken and answered this value.
    Completed(JVal),
    /// The step was taken and refused, with this log-safe token.
    Refused(String),
}

impl JournalPhase {
    /// The phase's log-safe tag.
    pub fn tag(&self) -> &'static str {
        match self {
            JournalPhase::Attempted => "attempted",
            JournalPhase::Completed(_) => "completed",
            JournalPhase::Refused(_) => "refused",
        }
    }
}

/// One journal record.
#[derive(Debug, Clone, PartialEq)]
pub struct JournalEntry {
    pub invocation: String,
    /// The step's ordinal within the invocation — a position, never a string a document chose.
    pub step: u32,
    pub capability: String,
    /// What the step was about, where the capability cannot say: for a limit decision, the
    /// capability it decided.
    pub subject: Option<String>,
    pub phase: JournalPhase,
}

/// The ring.
#[derive(Debug, Clone, PartialEq)]
pub struct Journal {
    capacity: usize,
    entries: VecDeque<JournalEntry>,
    evicted: u64,
}

impl Journal {
    /// A journal holding at most `capacity` entries; a capacity below one is read as one, since a
    /// journal that can hold nothing records nothing and says it did.
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Journal {
            capacity,
            entries: VecDeque::with_capacity(capacity),
            evicted: 0,
        }
    }

    /// The bound.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Append one record, evicting the oldest when the ring is full. Append-only otherwise:
    /// nothing edits a recorded entry.
    pub fn append(&mut self, entry: JournalEntry) {
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
            self.evicted = self.evicted.saturating_add(1);
        }
        self.entries.push_back(entry);
    }

    /// How many entries the ring has evicted since it was made.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Every retained record, oldest first.
    pub fn entries(&self) -> impl Iterator<Item = &JournalEntry> {
        self.entries.iter()
    }

    /// The number of retained records.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the ring holds nothing.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every retained record for one invocation, in append order.
    pub fn for_invocation<'j>(
        &'j self,
        invocation: &'j str,
    ) -> impl Iterator<Item = &'j JournalEntry> {
        self.entries
            .iter()
            .filter(move |e| e.invocation == invocation)
    }

    /// Whether the retained record of an invocation is WHOLE: it has records, and they begin at
    /// step 0. The ring evicts oldest first, so an invocation that lost any record lost its first.
    pub fn complete(&self, invocation: &str) -> bool {
        self.for_invocation(invocation).next().map(|e| e.step) == Some(0)
    }
}
