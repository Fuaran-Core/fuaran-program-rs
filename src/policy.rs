//! The ARGUMENT half of the gate: what an effect's arguments are, and whether the clauses a host
//! declared for its capability admit them (program wire §5.1; the reference's argument policy,
//! through its D52 and D55).
//!
//! The gate decides about a CAPABILITY, by name. That is not the whole decision for an effect
//! whose arguments carry a value that came off the wire: a permitted capability reaching an
//! endpoint nobody permitted is the confused deputy, and "may this host act" is a different
//! question from "may it act THERE, THIS much". The clauses are declared DATA, not a second
//! predicate, so a bound written down can be read back and put in front of a deployer.
//!
//! **What an argument is.** An effect's NAMED arguments, as `(argument, value)` pairs, derived
//! from the effect value: a host call's top-level string and integer members (an integer as its
//! canonical decimal text, so an `AtMost` declared on a number sees the number); a notification's
//! `channel`; a finding's `code` and `severity`; and what each op of an op-carrying arm REACHES,
//! through the state witness. One argument may occur many times, and every value must satisfy a
//! clause. A value nested inside an object or an array is not an argument, and neither is a boolean
//! or a fractional number: a bound belongs on the top-level argument a performer takes.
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

/// A JSON number as an argument: an integer within the wire's 32-bit range, as its decimal text.
/// A fraction, a negative zero and a value past the range are not arguments — the reference's
/// reader holds those as a float, which its argument reading does not see.
fn integer_text(n: f64) -> Option<String> {
    let in_range = n >= f64::from(i32::MIN) && n <= f64::from(i32::MAX);
    if in_range && (n as i64) as f64 == n && !(n == 0.0 && n.is_sign_negative()) {
        Some(format!("{}", n as i64))
    } else {
        None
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
                .filter_map(|(key, value)| match value {
                    JVal::Str(text) => Some((key.clone(), text.clone())),
                    JVal::Num(n) => integer_text(*n).map(|text| (key.clone(), text)),
                    _ => None,
                })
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

fn every_integer(
    arguments: &[(String, String)],
    argument: &str,
    admits: impl Fn(i64) -> bool,
) -> Result<(), ConstraintDefect> {
    let holds = arguments
        .iter()
        .filter(|(name, _)| name == argument)
        .all(|(_, value)| integer_of(value).is_some_and(&admits));
    if holds {
        Ok(())
    } else {
        Err(ConstraintDefect::OffList(argument.to_string()))
    }
}

fn check_clause<W: StateWitness>(
    state: &W,
    effect: &ServerEffect<W::Op>,
    arguments: &[(String, String)],
    clause: &Clause,
) -> Result<(), ConstraintDefect> {
    let off_list = |argument: &str| Err(ConstraintDefect::OffList(argument.to_string()));
    match clause {
        Clause::AllowList {
            argument,
            permitted,
        } => {
            if arguments
                .iter()
                .all(|(name, value)| name != argument || permitted.contains(value))
            {
                Ok(())
            } else {
                off_list(argument)
            }
        }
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
            if arguments
                .iter()
                .all(|(name, value)| name != argument || !refused.contains(value))
            {
                Ok(())
            } else {
                off_list(argument)
            }
        }
        Clause::AtMost { argument, limit } => {
            every_integer(arguments, argument, |n| n <= i64::from(*limit))
        }
        Clause::AtLeast { argument, limit } => {
            every_integer(arguments, argument, |n| n >= i64::from(*limit))
        }
        Clause::Required(argument) => {
            if arguments.iter().any(|(name, _)| name == argument) {
                Ok(())
            } else {
                Err(ConstraintDefect::Missing(argument.clone()))
            }
        }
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
    let arguments = arguments(state, effect);
    for clause in clauses {
        check_clause(state, effect, &arguments, clause)?;
    }
    match WindowedLimit::of_clauses(clauses)? {
        None => Ok(()),
        Some(limit) => {
            let quantity = match &limit.quantity {
                Some((argument, _, _)) => quantity_of(&arguments, argument)?,
                None => 0,
            };
            limiter.decide(&effect.capability(), &limit, quantity)
        }
    }
}
