//! Windowed limits (reference D52): the one decision the gate takes from a STATE. A count per
//! window, a quantity per window and a dwell, judged against the host clock and the capability's
//! counters.
//!
//! A gate judging each effect alone admits every one of a legitimate command sent too often for too
//! long. These clauses bound what N individually valid effects do together, kept in host-reserved
//! state no program can write.
//!
//! - **Fixed windows**, anchored at the first admission: the `count`+1th inside one is refused,
//!   the first past it opens a fresh one; the quantity window is the same shape over the summed
//!   argument; the dwell is the distance from the last admission. A clock that runs backwards reads
//!   as "still inside the window", the conservative side. A window does not slide: a fixed window
//!   is what a counter can hold and a microcontroller can keep.
//! - **One decision per effect**, in the fixed order dwell, count, quantity, and only when every
//!   clause admits does the counter move. Pure: [`decide`] is the reference's model clause for
//!   clause.
//! - **The clock is read ONCE per invocation**, at the first windowed decision, and journaled under
//!   `ReadClock`; each decision is journaled under `Limit` with the capability as its subject — the
//!   counter an admission leaves as the completed value, a refusal's token as a refused record.
//! - **The counters live in the store** under `<reserved prefix>limit/<capability>`, read off the
//!   ENTRY store, tallied through the invocation, and written back after the run — committed or not,
//!   because an admission the gate let through is spent whatever the handler did afterwards, and a
//!   window that forgot an admission on rollback would be breached by failing.
//! - **Unjudgeable is refused.** A placement with no clock refuses every windowed clause
//!   (`limit-unjudgeable:no-clock`): a bound nobody can read admits nothing.

use crate::journal::{Journal, JournalEntry, JournalPhase};
use crate::policy::{Clause, ConstraintDefect, integer_of};
use crate::prelude::*;
use crate::witness::DispatchFold;
use fuaran_core::json::JVal;

/// The capability the host clock's reading is journaled under.
pub const CLOCK_CAPABILITY: &str = "ReadClock";
/// The capability a windowed-limit decision is journaled under.
pub const LIMIT_CAPABILITY: &str = "Limit";

/// The limits over time one capability declares, read together. `None` is a clause nobody
/// declared; a later clause of one kind replaces an earlier one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WindowedLimit {
    /// At most `count` admissions per `window`.
    pub count: Option<(i32, i32)>,
    /// At most `quantity` of the named argument, summed per `window`.
    pub quantity: Option<(String, i32, i32)>,
    /// At least this much of the host clock between admissions.
    pub dwell: Option<i32>,
}

impl WindowedLimit {
    /// Fold a capability's clauses into its windowed limit, or `None` where no clause is windowed.
    /// A window or dwell that is not positive is refused (`window-not-positive`): the gate could
    /// only read it as "every instant is past the window", which would make the mildest-looking
    /// misdeclaration the most permissive.
    pub fn of_clauses(clauses: &[Clause]) -> Result<Option<WindowedLimit>, ConstraintDefect> {
        let positive = |window: i32| {
            if window > 0 {
                Ok(())
            } else {
                Err(ConstraintDefect::Unjudgeable(
                    "window-not-positive".to_string(),
                ))
            }
        };
        let mut declared: Option<WindowedLimit> = None;
        for clause in clauses {
            match clause {
                Clause::PerWindow { count, window } => {
                    positive(*window)?;
                    declared.get_or_insert_with(WindowedLimit::default).count =
                        Some((*count, *window));
                }
                Clause::QuantityPerWindow {
                    argument,
                    quantity,
                    window,
                } => {
                    positive(*window)?;
                    declared.get_or_insert_with(WindowedLimit::default).quantity =
                        Some((argument.clone(), *quantity, *window));
                }
                Clause::Dwell(window) => {
                    positive(*window)?;
                    declared.get_or_insert_with(WindowedLimit::default).dwell = Some(*window);
                }
                Clause::AllowList { .. }
                | Clause::Ceiling(_)
                | Clause::Label(_)
                | Clause::DenyList { .. }
                | Clause::AtMost { .. }
                | Clause::AtLeast { .. }
                | Clause::Required(_)
                | Clause::AllowPrefix { .. } => {}
            }
        }
        Ok(declared)
    }
}

/// One capability's counters. `since` is the open count window's start, read only while
/// `count > 0`; `quantity_since` likewise while `quantity > 0`; `last` is the last admission.
/// Instants are the host clock's, in whatever unit it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WindowCounter {
    pub since: i64,
    pub count: i32,
    pub quantity_since: i64,
    pub quantity: i64,
    pub last: Option<i64>,
}

const MALFORMED: &str = "window-counter-malformed";

impl WindowCounter {
    /// A capability never admitted.
    pub const FRESH: WindowCounter = WindowCounter {
        since: 0,
        count: 0,
        quantity_since: 0,
        quantity: 0,
        last: None,
    };

    /// The store key a capability's counters live under.
    pub fn key(reserved_prefix: &str, capability: &str) -> String {
        format!("{reserved_prefix}limit/{capability}")
    }

    /// The counter as the store and the journal carry it: instants as canonical decimal text,
    /// because the wire's integer is 32-bit and a clock reading is not.
    pub fn encode(&self) -> JVal {
        let instant = |v: i64| JVal::Str(format!("{v}"));
        JVal::Obj(vec![
            ("since".to_string(), instant(self.since)),
            ("count".to_string(), JVal::Num(f64::from(self.count))),
            ("quantitySince".to_string(), instant(self.quantity_since)),
            ("quantity".to_string(), instant(self.quantity)),
            (
                "last".to_string(),
                match self.last {
                    Some(last) => instant(last),
                    None => JVal::Obj(Vec::new()),
                },
            ),
        ])
    }

    /// The inverse. A value that is not a counter is refused, never read as a fresh one: a store
    /// holding something else under the reserved key must not have a spent cap read off it as
    /// unspent.
    pub fn decode(value: &JVal) -> Result<WindowCounter, String> {
        let malformed = || MALFORMED.to_string();
        let instant = |v: &JVal| match v {
            JVal::Str(text) => integer_of(text).ok_or_else(malformed),
            _ => Err(malformed()),
        };
        let field = |name: &str| value.field(name).ok_or_else(malformed);
        if !matches!(value, JVal::Obj(_)) {
            return Err(malformed());
        }
        let count = match field("count")? {
            JVal::Num(n) if (*n as i32) as f64 == *n => *n as i32,
            _ => return Err(malformed()),
        };
        let since = instant(field("since")?)?;
        let quantity_since = instant(field("quantitySince")?)?;
        let quantity = instant(field("quantity")?)?;
        let last = match field("last")? {
            JVal::Obj(members) if members.is_empty() => None,
            other => Some(instant(other)?),
        };
        Ok(WindowCounter {
            since,
            count,
            quantity_since,
            quantity,
            last,
        })
    }
}

/// What the windowed gate decided about one effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowDecision {
    /// Admitted, with the counter as the admission leaves it.
    Admitted(WindowCounter),
    /// Refused, naming the declaration. A refusal is not an admission, so it moves no counter.
    Refused(ConstraintDefect),
}

fn within(since: i64, window: i32, now: i64) -> bool {
    now.saturating_sub(since) < i64::from(window)
}

/// ONE decision for one effect, in the fixed order dwell, count, quantity: the first clause that
/// refuses names the refusal, and only when every clause admits does the counter move — by one
/// admission, by `quantity`, to `now`. Pure.
pub fn decide(
    limit: &WindowedLimit,
    now: i64,
    quantity: i64,
    counter: &WindowCounter,
) -> WindowDecision {
    let dwell_admits = match (limit.dwell, counter.last) {
        (Some(dwell), Some(last)) => now.saturating_sub(last) >= i64::from(dwell),
        _ => true,
    };
    let (since, count) = match limit.count {
        Some((_, window)) if counter.count > 0 && within(counter.since, window, now) => {
            (counter.since, counter.count)
        }
        _ => (now, 0),
    };
    let (quantity_since, sum) = match &limit.quantity {
        Some((_, _, window))
            if counter.quantity > 0 && within(counter.quantity_since, *window, now) =>
        {
            (counter.quantity_since, counter.quantity)
        }
        _ => (now, 0),
    };
    if let (Some(dwell), false) = (limit.dwell, dwell_admits) {
        return WindowDecision::Refused(ConstraintDefect::WithinDwell(dwell));
    }
    if let Some((cap, window)) = limit.count {
        if i64::from(count) + 1 > i64::from(cap) {
            return WindowDecision::Refused(ConstraintDefect::OverWindow { count: cap, window });
        }
    }
    if let Some((argument, cap, window)) = &limit.quantity {
        if sum.saturating_add(quantity) > i64::from(*cap) {
            return WindowDecision::Refused(ConstraintDefect::OverQuantity {
                argument: argument.clone(),
                quantity: *cap,
                window: *window,
            });
        }
    }
    WindowDecision::Admitted(WindowCounter {
        since,
        count: count + 1,
        quantity_since,
        quantity: sum.saturating_add(quantity),
        last: Some(now),
    })
}

/// How a placement DECIDES a windowed limit: asked once per effect of a capability that declares
/// one, after the gate and every stateless clause admitted it, with the capability, the limit and
/// the quantity the effect carries under the declared argument (zero where it names nothing).
pub trait Limiter {
    fn decide(
        &mut self,
        capability: &str,
        limit: &WindowedLimit,
        quantity: i64,
    ) -> Result<(), ConstraintDefect>;
}

/// The default limiter: no clock, so every windowed clause is refused, never admitted.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoClock;

impl Limiter for NoClock {
    fn decide(&mut self, _: &str, _: &WindowedLimit, _: i64) -> Result<(), ConstraintDefect> {
        Err(ConstraintDefect::Unjudgeable("no-clock".to_string()))
    }
}

/// The reference limiter for one INVOCATION: the host clock read once, at the first windowed
/// decision; the counters read off the entry store and tallied; every read and decision journaled
/// at its ordinal. [`ClockedLimiter::write_back`] puts the tallied counters onto a store.
pub struct ClockedLimiter<'a, D: DispatchFold> {
    fold: &'a D,
    entry: &'a D::Store,
    clock: Option<&'a dyn Fn() -> i64>,
    journal: &'a mut Journal,
    invocation: String,
    step: u32,
    reading: Option<Result<i64, ConstraintDefect>>,
    counters: BTreeMap<String, WindowCounter>,
}

impl<'a, D: DispatchFold> ClockedLimiter<'a, D> {
    pub fn new(
        fold: &'a D,
        entry: &'a D::Store,
        clock: Option<&'a dyn Fn() -> i64>,
        journal: &'a mut Journal,
        invocation: &str,
    ) -> Self {
        ClockedLimiter {
            fold,
            entry,
            clock,
            journal,
            invocation: invocation.to_string(),
            step: 0,
            reading: None,
            counters: BTreeMap::new(),
        }
    }

    /// Journal `Attempted` for the next step, before the step is taken; returns its ordinal.
    fn attempt(&mut self, capability: &str, subject: Option<&str>) -> u32 {
        let step = self.step;
        self.step += 1;
        self.record(step, capability, subject, JournalPhase::Attempted);
        step
    }

    fn record(&mut self, step: u32, capability: &str, subject: Option<&str>, phase: JournalPhase) {
        self.journal.append(JournalEntry {
            invocation: self.invocation.clone(),
            step,
            capability: capability.to_string(),
            subject: subject.map(ToString::to_string),
            phase,
        });
    }

    fn now(&mut self) -> Result<i64, ConstraintDefect> {
        if let Some(reading) = &self.reading {
            return reading.clone();
        }
        let reading = match self.clock {
            None => Err(ConstraintDefect::Unjudgeable("no-clock".to_string())),
            Some(clock) => {
                let step = self.attempt(CLOCK_CAPABILITY, None);
                let text = format!("{}", clock());
                self.record(
                    step,
                    CLOCK_CAPABILITY,
                    None,
                    JournalPhase::Completed(JVal::Str(text.clone())),
                );
                integer_of(&text)
                    .ok_or_else(|| ConstraintDefect::Unjudgeable("clock-malformed".to_string()))
            }
        };
        self.reading = Some(reading.clone());
        reading
    }

    /// The counters this invocation's admissions moved.
    pub fn counters(&self) -> &BTreeMap<String, WindowCounter> {
        &self.counters
    }

    /// The store with every moved counter written under the reserved prefix.
    pub fn write_back(&self, store: D::Store) -> D::Store {
        self.counters
            .iter()
            .fold(store, |store, (capability, counter)| {
                self.fold.assign(
                    &WindowCounter::key(self.fold.reserved_prefix(), capability),
                    counter.encode(),
                    store,
                )
            })
    }
}

impl<D: DispatchFold> Limiter for ClockedLimiter<'_, D> {
    fn decide(
        &mut self,
        capability: &str,
        limit: &WindowedLimit,
        quantity: i64,
    ) -> Result<(), ConstraintDefect> {
        let now = self.now()?;
        let counter = match self.counters.get(capability) {
            Some(counter) => *counter,
            None => match self.fold.read(
                &WindowCounter::key(self.fold.reserved_prefix(), capability),
                self.entry,
            ) {
                None => WindowCounter::FRESH,
                Some(held) => {
                    WindowCounter::decode(&held).map_err(ConstraintDefect::Unjudgeable)?
                }
            },
        };
        let step = self.attempt(LIMIT_CAPABILITY, Some(capability));
        match decide(limit, now, quantity, &counter) {
            WindowDecision::Admitted(next) => {
                self.record(
                    step,
                    LIMIT_CAPABILITY,
                    Some(capability),
                    JournalPhase::Completed(next.encode()),
                );
                self.counters.insert(capability.to_string(), next);
                Ok(())
            }
            WindowDecision::Refused(defect) => {
                self.record(
                    step,
                    LIMIT_CAPABILITY,
                    Some(capability),
                    JournalPhase::Refused(defect.describe()),
                );
                Err(defect)
            }
        }
    }
}
