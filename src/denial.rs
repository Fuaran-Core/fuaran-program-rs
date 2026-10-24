//! Denial-pattern detection: the intrusion signal the gate already records (the reference's
//! `DenialDetector`).
//!
//! A program that repeatedly demands effects outside its own envelope behaves exactly as a breach
//! does: probing for a way through. Every such demand is ALREADY a denial the host sees through its
//! denial sink ([`crate::handler::Host::on_denied`]); this is the watcher, and nothing else — no
//! wire vocabulary, no second denial stream.
//!
//! **What is counted.** A single refusal is not an intrusion: a program naming one capability the
//! host declines is a program meeting a policy. A BURST of denials naming capabilities the
//! program's own envelope never claimed is a statement about intent no single denial makes. So
//! denials are classified against the capabilities the envelope claims:
//!
//! - **envelope-outside** — the capability is absent from the envelope. Counted against the
//!   threshold.
//! - **ordinary** — the capability is in the envelope and the host refused this use of it. Counted
//!   for context, never a trigger.
//!
//! A detector with no envelope classifies every denial as ordinary: one that cannot tell what the
//! program claimed reports nothing rather than everything.
//!
//! **Report before act; suspension is opted INTO.** The report is emitted before any action, every
//! time, so a report-only host sees exactly what a suspending one would have acted on. A breach
//! CONSUMES the window — a second burst is a second breach — while the ordinary count is cumulative
//! context. The suspension takes effect where the host's control does, at its next dispatch; the
//! invocation that breached is not unwound.

use crate::handler::Denial;
use crate::prelude::*;
use alloc::boxed::Box;

/// How a denial was classified against the envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialClass {
    EnvelopeOutside,
    Ordinary,
}

impl DenialClass {
    /// The class's log-safe tag.
    pub fn tag(self) -> &'static str {
        match self {
            DenialClass::EnvelopeOutside => "envelope-outside",
            DenialClass::Ordinary => "ordinary",
        }
    }
}

/// The pattern a breach names. Always about the envelope-outside class; the ordinary count rides
/// beside it as context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenialPattern {
    pub session: String,
    pub threshold: u32,
    pub envelope_outside: u32,
    pub ordinary: u32,
    /// The capabilities the envelope-outside denials named, distinct and sorted.
    pub capabilities: Vec<String>,
}

impl DenialPattern {
    /// The pattern as one log-safe line — also the suspension's recorded reason.
    pub fn describe(&self) -> String {
        format!(
            "denial pattern: {} envelope-outside denial(s) on session '{}' against a threshold of {} ({} ordinary policy denial(s) alongside); capabilities outside the envelope: {}",
            self.envelope_outside,
            self.session,
            self.threshold,
            self.ordinary,
            self.capabilities.join(", ")
        )
    }
}

/// What the detector does once it has reported a breach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DenialResponse {
    /// Report, and never suspend. The default.
    #[default]
    ReportOnly,
    /// Report, then ask the host's control to suspend the session.
    Suspend,
}

/// The raiser a detector's suspensions are recorded as.
pub const DEFAULT_ACTOR: &str = "denial-patterns";

/// Three: two of anything is a coincidence, three is a pattern. Advisory.
pub const DEFAULT_THRESHOLD: u32 = 3;

/// The host's control act a suspending detector asks for: `(actor, reason)`.
pub type Control = Box<dyn FnMut(&str, &str)>;

/// A detector over one session's denials. A host wires one per SESSION: the counters are the
/// detector's, so a detector shared across sessions shares a threshold between them.
pub struct DenialDetector {
    session: String,
    envelope: Option<BTreeSet<String>>,
    threshold: u32,
    actor: String,
    response: DenialResponse,
    on_pattern: Box<dyn FnMut(&DenialPattern)>,
    suspend: Control,
    outside: u32,
    ordinary: u32,
    reached: Vec<String>,
}

impl DenialDetector {
    /// A report-only detector with no envelope, and so nothing it can call outside one.
    pub fn new(session: &str) -> Self {
        DenialDetector {
            session: session.to_string(),
            envelope: None,
            threshold: DEFAULT_THRESHOLD,
            actor: DEFAULT_ACTOR.to_string(),
            response: DenialResponse::ReportOnly,
            on_pattern: Box::new(|_| {}),
            suspend: Box::new(|_, _| {}),
            outside: 0,
            ordinary: 0,
            reached: Vec::new(),
        }
    }

    /// The capabilities the program's envelope claims — the document the program was admitted on.
    pub fn with_envelope(mut self, capabilities: impl IntoIterator<Item = String>) -> Self {
        self.envelope = Some(capabilities.into_iter().collect());
        self
    }

    /// How many envelope-outside denials make a pattern; below one is read as one.
    pub fn with_threshold(mut self, threshold: u32) -> Self {
        self.threshold = threshold.max(1);
        self
    }

    /// Who a suspension is recorded as.
    pub fn with_actor(mut self, actor: &str) -> Self {
        self.actor = actor.to_string();
        self
    }

    /// The report sink, fired before any action.
    pub fn on_pattern(mut self, sink: impl FnMut(&DenialPattern) + 'static) -> Self {
        self.on_pattern = Box::new(sink);
        self
    }

    /// Report a breach AND suspend: `control(actor, reason)` is the host's act. The deliberate one.
    pub fn suspending(mut self, control: impl FnMut(&str, &str) + 'static) -> Self {
        self.response = DenialResponse::Suspend;
        self.suspend = Box::new(control);
        self
    }

    /// What a breach does.
    pub fn response(&self) -> DenialResponse {
        self.response
    }

    /// Classify one denial against the envelope.
    pub fn classify(&self, denial: &Denial) -> DenialClass {
        match &self.envelope {
            Some(claimed) if !claimed.contains(denial.capability()) => DenialClass::EnvelopeOutside,
            _ => DenialClass::Ordinary,
        }
    }

    /// Observe one denial: count it, and on a breach report, act, and consume the window.
    pub fn observe(&mut self, denial: &Denial) {
        match self.classify(denial) {
            DenialClass::Ordinary => self.ordinary = self.ordinary.saturating_add(1),
            DenialClass::EnvelopeOutside => {
                self.outside = self.outside.saturating_add(1);
                self.reached.push(denial.capability().to_string());
                if self.outside >= self.threshold {
                    let mut capabilities = core::mem::take(&mut self.reached);
                    capabilities.sort();
                    capabilities.dedup();
                    let pattern = DenialPattern {
                        session: self.session.clone(),
                        threshold: self.threshold,
                        envelope_outside: self.outside,
                        ordinary: self.ordinary,
                        capabilities,
                    };
                    (self.on_pattern)(&pattern);
                    if self.response == DenialResponse::Suspend {
                        (self.suspend)(&self.actor, &pattern.describe());
                    }
                    self.outside = 0;
                }
            }
        }
    }
}
