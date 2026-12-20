//! The ARGUMENT half of the gate: what an effect's arguments are, and whether the clauses a host
//! declared for its capability admit them (program wire §5.1 and §10.11; certified against the
//! shared `wire-fixtures/argument-policy/vectors.json` corpus, Phase 3203, D13).
//!
//! The gate decides about a CAPABILITY, by name. That is not the whole decision for an effect
//! whose arguments carry a value that came off the wire: a permitted capability reaching an
//! endpoint nobody permitted is the confused deputy, and "may this host act" is a different
//! question from "may it act THERE, THIS much". The clauses are declared DATA, not a second
//! predicate, so a bound written down can be read back and put in front of a deployer.
//!
//! **What an argument is.** An effect's NAMED arguments, as `(argument, value)` pairs, derived
//! from the effect value: a host call's top-level string and number members (a number as its exact
//! canonical decimal text when it is whole and in the `i64` range, so an `AtMost` declared on a
//! number sees the number in whatever JSON shape it arrived); a notification's `channel`; a
//! finding's `code` and `severity`; and what each op of an op-carrying arm REACHES, through the
//! state witness. One argument may occur many times, and every value must satisfy a clause.
//!
//! **What no clause can read is refused, never dropped** (Phase 3031, D10). A host call's member
//! holding a boolean, a null, an array, an object, a fraction, a non-finite number or a magnitude
//! past `i64` is [`uncheckable`]: not a value and not a reach, and every clause that names its
//! argument — `Required` and a quantity included — refuses it as `argument-type-unexpected`. Until
//! then such a member was dropped, and every clause on its argument passed vacuously over exactly
//! the value it bounds.
//!
//! **What is vacuous.** Every clause but `Required` is vacuously true where the effect names
//! nothing under its argument: an allow-list bounds what the effect reaches there, and an effect
//! naming nothing there reaches nothing there. `Required` is the one clause that decides presence.
//!
//! **Where it stands.** After registration and the gate have admitted the capability, before
//! anything is applied or performed; and its refusal is a HALT, not a denial — the capability
//! exists and the gate admitted it, so neither denial arm is true (§5.3). The windowed clauses are
//! decided LAST and together ([`crate::window`]), because the limiter counts an admission and an
//! effect a stateless clause refused was never admitted.

use crate::handler::ServerEffect;
use crate::prelude::*;
use crate::window::{Limiter, WindowedLimit};
use crate::witness::StateWitness;
use fuaran_core::json::{JVal, render_canonical};

/// The argument a notification's channel is bounded under.
pub const CHANNEL_ARGUMENT: &str = "channel";
/// The argument a finding's code is bounded under.
pub const CODE_ARGUMENT: &str = "code";
/// The argument a finding's severity is bounded under.
pub const SEVERITY_ARGUMENT: &str = "severity";

/// One declared clause of a capability's argument policy. The vocabulary is CLOSED — a host
/// declares from it and nothing else — and its numbers are 32-bit, as the document's are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Clause {
    /// The values permitted for one named argument. An empty list is a real declaration.
    AllowList {
        argument: String,
        permitted: Vec<String>,
    },
    /// A ceiling on the payload's canonical encoded size, in bytes.
    Ceiling(i32),
    /// A disclosure label: carried, never checked.
    Label(String),
    /// The values refused for one named argument. Beside an allow-list on the same argument the
    /// lock wins: a value either list excludes is refused.
    DenyList {
        argument: String,
        refused: Vec<String>,
    },
    /// Every value under the argument is an integer no greater than `limit`.
    AtMost { argument: String, limit: i32 },
    /// At most `count` admissions of the capability per `window` of the host clock.
    PerWindow { count: i32, window: i32 },
    /// At most `quantity` of one argument's integer value, summed per `window`.
    QuantityPerWindow {
        argument: String,
        quantity: i32,
        window: i32,
    },
    /// At least `window` of the host clock between two admissions.
    Dwell(i32),
    /// Every value under the argument is an integer no LESS than `limit` (D55).
    AtLeast { argument: String, limit: i32 },
    /// The effect names at least one value under the argument (D55).
    Required(String),
    /// Every value under the argument is under at least one of `prefixes`, on [`under_prefix`]'s
    /// reading: a path bound (the reference's D80, ported by Phase 3031). An empty list is a real
    /// declaration that admits no value.
    AllowPrefix {
        argument: String,
        prefixes: Vec<String>,
    },
}

/// Why an effect's arguments did not satisfy its capability's policy. Every arm names the
/// DECLARATION and never the value, the measured size, the clock reading or the counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstraintDefect {
    /// A value an allow-list does not permit, a deny-list refuses, or an integer bound cannot read
    /// or does not admit. One token for all: which list excluded the value is a fact about the
    /// value.
    OffList(String),
    /// The payload is larger than the declared ceiling.
    OverCeiling(i32),
    /// The open window already holds `count` admissions.
    OverWindow { count: i32, window: i32 },
    /// Admitting this would take the window's sum under `argument` past `quantity`.
    OverQuantity {
        argument: String,
        quantity: i32,
        window: i32,
    },
    /// Less than the declared dwell has elapsed since the last admission.
    WithinDwell(i32),
    /// A windowed clause this placement cannot judge: `no-clock`, `no-store`,
    /// `window-not-positive`, `clock-malformed`, or a counter the store holds malformed.
    Unjudgeable(String),
    /// The effect names nothing under an argument declared `Required`.
    Missing(String),
    /// The effect names a constrained argument with a value no clause can read (Phase 3031): a
    /// boolean, a null, an array, an object, or a number that is not whole in the `i64` range.
    UnexpectedArgType(String),
}

impl ConstraintDefect {
    /// The refusal as the outcome carries it — a closed token, log-safe on a denial's terms.
    pub fn describe(&self) -> String {
        match self {
            ConstraintDefect::OffList(argument) => format!("argument-not-allowed:{argument}"),
            ConstraintDefect::OverCeiling(limit) => format!("payload-over-ceiling:{limit}"),
            ConstraintDefect::OverWindow { count, window } => {
                format!("admissions-over-window:{count}/{window}")
            }
            ConstraintDefect::OverQuantity {
                argument,
                quantity,
                window,
            } => format!("quantity-over-window:{argument}:{quantity}/{window}"),
            ConstraintDefect::WithinDwell(window) => format!("within-dwell:{window}"),
            ConstraintDefect::Unjudgeable(reason) => format!("limit-unjudgeable:{reason}"),
            ConstraintDefect::Missing(argument) => format!("argument-required:{argument}"),
            ConstraintDefect::UnexpectedArgType(argument) => {
                format!("argument-type-unexpected:{argument}")
            }
        }
    }
}

/// An argument's value read as an integer, in its CANONICAL decimal spelling only: an optional
/// minus sign and digits, no sign on zero, no leading zero, no whitespace, at most eighteen digits.
/// A second spelling of one number would let a value pass a bound under one reading and reach the
/// performer under another (D55's reason for not reusing a lenient reader).
pub fn integer_of(value: &str) -> Option<i64> {
    let (negative, digits) = match value.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, value),
    };
    let bytes = digits.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 18
        || !bytes.iter().all(u8::is_ascii_digit)
        || (bytes.len() > 1 && bytes[0] == b'0')
        || (negative && digits == "0")
    {
        return None;
    }
    let magnitude = bytes
        .iter()
        .fold(0i64, |acc, d| acc * 10 + i64::from(d - b'0'));
    Some(if negative { -magnitude } else { magnitude })
}

/// A JSON number as an argument: a whole value in the `i64` range, `[-2^63, 2^63)`, as its exact
/// decimal text (Phase 3031; the reference's `ArgumentPolicy` reads `3000000000` and `100000.0`
/// alike). A fraction, a non-finite value and a magnitude past the range read as nothing: the range
/// comparisons are false for NaN and refuse both infinities, and inside the range the conversion is
/// exact, so a value that converts back to itself is whole.
fn integer_text(n: f64) -> Option<String> {
    let in_range = (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&n);
    if in_range && (n as i64) as f64 == n {
        Some(format!("{}", n as i64))
    } else {
        None
    }
}

/// One host-call member's value as a clause reads it: a string as itself, a whole number as its
/// decimal text, and anything else as nothing.
fn read_value(value: &JVal) -> Option<String> {
    match value {
        JVal::Str(text) => Some(text.clone()),
        JVal::Num(n) => integer_text(*n),
        JVal::Null | JVal::Bool(_) | JVal::Arr(_) | JVal::Obj(_) => None,
    }
}

/// The effect's named arguments, as `(argument, value)` pairs, in the effect's own order. A query
/// names none here: this core has no query engine, so a `RunQuery` is refused at registration and
/// never reaches the policy.
pub fn arguments<W: StateWitness>(
    state: &W,
    effect: &ServerEffect<W::Op>,
) -> Vec<(String, String)> {
    match effect {
        ServerEffect::HostCall { args, .. } => match args {
            JVal::Obj(members) => members
                .iter()
                .filter_map(|(key, value)| read_value(value).map(|text| (key.clone(), text)))
                .collect(),
            _ => Vec::new(),
        },
        ServerEffect::Notify { channel, .. } => {
            vec![(CHANNEL_ARGUMENT.to_string(), channel.clone())]
        }
        ServerEffect::Report { code, severity, .. } => vec![
            (CODE_ARGUMENT.to_string(), code.clone()),
            (SEVERITY_ARGUMENT.to_string(), severity.clone()),
        ],
        ServerEffect::ApplyOps(ops) | ServerEffect::EmitPatch(ops) => ops
            .iter()
            .flat_map(|op| state.reach(op).arguments)
            .collect(),
        ServerEffect::RunQuery { .. } => Vec::new(),
    }
}

/// The arguments the effect names with a value no clause can read, in the effect's own order
/// (Phase 3031): a host call's members that [`arguments`] does not read. Every other arm's
/// arguments are text already, so it names none.
pub fn uncheckable<Op>(effect: &ServerEffect<Op>) -> Vec<String> {
    match effect {
        ServerEffect::HostCall {
            args: JVal::Obj(members),
            ..
        } => members
            .iter()
            .filter(|(_, value)| read_value(value).is_none())
            .map(|(key, _)| key.clone())
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether `value` is UNDER `prefix` — `AllowPrefix`'s reading, the reference's
/// `ArgumentPolicy.underPrefix` rule for rule (its D80; this port and the NUL and empty-segment
/// refusals, Phase 3031):
///
/// - **Ordinal, on the value exactly as the effect carries it**: no case folding, normalisation,
///   decoding or separator conversion.
/// - **The prefix ends at a separator**: `archive` and `archive/` admit `archive/x` and not
///   `archive-old/x`; a prefix not ending in `/` also admits the value equal to it; an EMPTY prefix
///   admits nothing.
/// - **A `..` segment is refused, never normalised**, split on `/` or on `\`.
/// - **An empty segment and a NUL are refused, never cleaned**: two adjacent separators (`//`,
///   `\\`, `/\`, `\/`) are a second spelling a resolver collapses, and a NUL ends the path a
///   C-string performer opens. A single separator at the head or the tail is not an empty segment.
pub fn under_prefix(prefix: &str, value: &str) -> bool {
    let separator = |b: u8| b == b'/' || b == b'\\';
    let bytes = value.as_bytes();
    let traverses = value.split(['/', '\\']).any(|segment| segment == "..");
    let empty_segment = bytes.windows(2).any(|w| separator(w[0]) && separator(w[1]));
    !traverses
        && !empty_segment
        && !bytes.contains(&0)
        && !prefix.is_empty()
        && value.starts_with(prefix)
        && (prefix.ends_with('/') || value.len() == prefix.len() || bytes[prefix.len()] == b'/')
}

/// The size of the effect's declarative payload, in bytes of its canonical encoding: a host call's
/// arguments, a notification's payload, a finding's message as the string the wire carries, and an
/// op-carrying arm's ops through the state witness's encoder, summed. Zero for a query.
pub fn payload_bytes<W: StateWitness>(state: &W, effect: &ServerEffect<W::Op>) -> usize {
    match effect {
        ServerEffect::HostCall { args, .. } => render_canonical(args).len(),
        ServerEffect::Notify { payload, .. } => render_canonical(payload).len(),
        ServerEffect::Report { message, .. } => render_canonical(&JVal::Str(message.clone())).len(),
        ServerEffect::ApplyOps(ops) | ServerEffect::EmitPatch(ops) => ops
            .iter()
            .map(|op| render_canonical(&state.encode_op(op)).len())
            .sum(),
        ServerEffect::RunQuery { .. } => 0,
    }
}

/// What one effect carries, as the clauses read it: its values, and the arguments it names with a
/// value no clause can read.
struct Carried<'a> {
    values: &'a [(String, String)],
    uncheckable: &'a [String],
}

impl Carried<'_> {
    fn is_uncheckable(&self, argument: &str) -> bool {
        self.uncheckable.iter().any(|name| name == argument)
    }

    /// The value clauses' one reading: refused as `UnexpectedArgType` where the argument holds a
    /// value no clause can read, vacuously true where the effect names nothing under it, and
    /// otherwise every value under it must satisfy `admits`, refused under the allow-list's token.
    fn every_value(
        &self,
        argument: &str,
        admits: impl Fn(&str) -> bool,
    ) -> Result<(), ConstraintDefect> {
        if self.is_uncheckable(argument) {
            Err(ConstraintDefect::UnexpectedArgType(argument.to_string()))
        } else if self
            .values
            .iter()
            .all(|(name, value)| name != argument || admits(value))
        {
            Ok(())
        } else {
            Err(ConstraintDefect::OffList(argument.to_string()))
        }
    }

    fn every_integer(
        &self,
        argument: &str,
        admits: impl Fn(i64) -> bool,
    ) -> Result<(), ConstraintDefect> {
        self.every_value(argument, |value| integer_of(value).is_some_and(&admits))
    }
}

fn check_clause<W: StateWitness>(
    state: &W,
    effect: &ServerEffect<W::Op>,
    carried: &Carried<'_>,
    clause: &Clause,
) -> Result<(), ConstraintDefect> {
    match clause {
        Clause::AllowList {
            argument,
            permitted,
        } => carried.every_value(argument, |value| permitted.iter().any(|p| p == value)),
        Clause::Ceiling(limit) => {
            if i64::try_from(payload_bytes(state, effect)).unwrap_or(i64::MAX) <= i64::from(*limit)
            {
                Ok(())
            } else {
                Err(ConstraintDefect::OverCeiling(*limit))
            }
        }
        Clause::Label(_) => Ok(()),
        Clause::DenyList { argument, refused } => {
            carried.every_value(argument, |value| !refused.iter().any(|r| r == value))
        }
        Clause::AtMost { argument, limit } => {
            carried.every_integer(argument, |n| n <= i64::from(*limit))
        }
        Clause::AtLeast { argument, limit } => {
            carried.every_integer(argument, |n| n >= i64::from(*limit))
        }
        // Presence alone; a value no clause can read does not satisfy it (Phase 3031).
        Clause::Required(argument) => {
            if carried.is_uncheckable(argument) {
                Err(ConstraintDefect::UnexpectedArgType(argument.clone()))
            } else if carried.values.iter().any(|(name, _)| name == argument) {
                Ok(())
            } else {
                Err(ConstraintDefect::Missing(argument.clone()))
            }
        }
        Clause::AllowPrefix { argument, prefixes } => carried.every_value(argument, |value| {
            prefixes.iter().any(|prefix| under_prefix(prefix, value))
        }),
        // Decided together, after every stateless clause, by `check`.
        Clause::PerWindow { .. } | Clause::QuantityPerWindow { .. } | Clause::Dwell(_) => Ok(()),
    }
}

/// The quantity an effect carries under `argument`, summed: every value must read as a
/// NON-NEGATIVE canonical integer — a negative contribution would buy back a spent cap. An effect
/// naming nothing under it carries zero.
fn quantity_of(arguments: &[(String, String)], argument: &str) -> Result<i64, ConstraintDefect> {
    arguments
        .iter()
        .filter(|(name, _)| name == argument)
        .try_fold(0i64, |total, (_, value)| match integer_of(value) {
            Some(n) if n >= 0 => Ok(total.saturating_add(n)),
            _ => Err(ConstraintDefect::OffList(argument.to_string())),
        })
}

/// Check an effect against every clause declared for its capability, in declaration order,
/// reporting the FIRST that refuses — then, where the clauses declare a limit over time, the
/// windowed clauses together, through the limiter. An effect whose capability declares nothing
/// passes: the list is empty and the check is vacuous.
pub fn check<W: StateWitness>(
    state: &W,
    clauses: &[Clause],
    effect: &ServerEffect<W::Op>,
    limiter: &mut dyn Limiter,
) -> Result<(), ConstraintDefect> {
    if clauses.is_empty() {
        return Ok(());
    }
    let values = arguments(state, effect);
    let uncheckable = uncheckable(effect);
    let carried = Carried {
        values: &values,
        uncheckable: &uncheckable,
    };
    for clause in clauses {
        check_clause(state, effect, &carried, clause)?;
    }
    match WindowedLimit::of_clauses(clauses)? {
        None => Ok(()),
        Some(limit) => {
            let quantity = match &limit.quantity {
                // A quantity no clause can read is never counted (Phase 3031).
                Some((argument, _, _)) if carried.is_uncheckable(argument) => {
                    return Err(ConstraintDefect::UnexpectedArgType(argument.clone()));
                }
                Some((argument, _, _)) => quantity_of(&values, argument)?,
                None => 0,
            };
            limiter.decide(&effect.capability(), &limit, quantity)
        }
    }
}
