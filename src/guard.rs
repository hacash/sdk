use base::{ActionConf, types::TxProtocol};
use protocol::guard::{height_in_range, validate_balance_floor_struct};
use sdk_core::{SdkAction, SdkTransaction};
/// Effective guard-action facts for one transaction: chains/height-range are the
/// intersection of all `ChainAllow`/`HeightScope` actions. Review uses the protocol guard predicates.
#[derive(Debug, Clone, PartialEq)]
pub struct GuardFacts {
    /// Effective allowed chain set (intersection of all `ChainAllow`
    /// actions); `None` when no `ChainAllow` action is present.
    pub chains: Option<Vec<u32>>,
    /// Effective height range `(start, end)` — intersection of all `HeightScope`
    /// actions; `None` when none present, `end == 0` means unlimited.
    pub height_range: Option<(u64, u64)>,
    /// (action index, note) pairs attached to the matching action descriptor.
    pub action_notes: Vec<(usize, String)>,
    /// Protocol-level violations: signing must be rejected, decode stays ok.
    pub protocol_violations: Vec<String>,
}

impl GuardFacts {
    pub fn height_status(&self, height: Option<u64>) -> &'static str {
        match (self.height_range, height) {
            (None, _) => "unrestricted",
            (Some((a, b)), _) if b != 0 && a > b => "conflict",
            (_, None) => "unchecked",
            (Some((a, _)), Some(h)) if h < a => "not_yet_valid",
            (Some((a, b)), Some(h)) if height_in_range(a, b, h) => "valid",
            _ => "expired",
        }
    }
    pub fn chain_status(&self, wrong: Option<bool>) -> &'static str {
        match (&self.chains, wrong) {
            (Some(ids), _) if ids.is_empty() => "conflict",
            (_, Some(true)) => "mismatch",
            (None, _) => "unrestricted",
            (_, None) => "unchecked",
            _ => "matched",
        }
    }

    /// Evaluate facts against a height and chain id → `(expired_height, wrong_chain)`,
    /// using the same predicates as the execute bodies; a missing fact = check inactive.
    pub fn against_context(&self, current_height: u64, expected_chain_id: u32) -> (bool, bool) {
        let expired = self
            .height_range
            .is_some_and(|(start, end)| !height_in_range(start, end, current_height));
        let wrong = self
            .chains
            .as_ref()
            .is_some_and(|chains| !chains.contains(&expected_chain_id));
        (expired, wrong)
    }
}

fn push_guard_note(facts: &mut GuardFacts, index: usize, text: String) {
    facts.protocol_violations.push(text.clone());
    facts.action_notes.push((index, text));
}

/// Single guard-facts analysis for a transaction (see `GuardFacts`).
pub fn guard_facts(tx: &SdkTransaction, policy: &chain_policy::ChainPolicy) -> GuardFacts {
    let mut facts = GuardFacts {
        chains: None,
        height_range: None,
        action_notes: Vec::new(),
        protocol_violations: Vec::new(),
    };
    for (index, action) in tx.actions().iter().enumerate() {
        match action {
            SdkAction::ChainAllow(chain_allow) => {
                let allowed: Vec<u32> = chain_allow
                    .chains
                    .as_list()
                    .iter()
                    .map(|id| id.uint())
                    .collect();
                if allowed.is_empty() {
                    push_guard_note(
                        &mut facts,
                        index,
                        "chain_allow with empty chain list is protocol-invalid".to_owned(),
                    );
                }
                facts.chains = Some(match facts.chains.take() {
                    None => allowed,
                    Some(prev) => prev.into_iter().filter(|id| allowed.contains(id)).collect(),
                });
                if !chain_allow.chains.as_list().is_empty()
                    && facts.chains.as_ref().is_some_and(|set| set.is_empty())
                {
                    push_guard_note(
                        &mut facts,
                        index,
                        "chain_allow constraints conflict: no chain satisfies all of them"
                            .to_owned(),
                    );
                }
            }
            SdkAction::HeightScope(scope) => {
                let start = scope.start.uint();
                let end = scope.end.uint();
                if start > end && end != 0 {
                    push_guard_note(
                        &mut facts,
                        index,
                        format!("height_scope left {start} exceeds right {end}"),
                    );
                }
                let end = if end == 0 { u64::MAX } else { end };
                facts.height_range = Some(match facts.height_range {
                    None => (start, end),
                    Some(prev) => (prev.0.max(start), prev.1.min(end)),
                });
                if (end >= start)
                    && facts
                        .height_range
                        .as_ref()
                        .is_some_and(|range| range.0 > range.1)
                {
                    push_guard_note(
                        &mut facts,
                        index,
                        "height_scope constraints conflict: no height satisfies all of them"
                            .to_owned(),
                    );
                }
            }
            SdkAction::RequiredSigners(list) => {
                if let Err(error) = list.validate_against(&tx.addrs(), policy) {
                    push_guard_note(&mut facts, index, error.to_string());
                }
            }
            SdkAction::BalanceFloor(floor) => {
                if let Err(error) =
                    validate_balance_floor_struct(floor).and_then(|_| floor.addr.real(&tx.addrs()))
                {
                    push_guard_note(&mut facts, index, error.to_string());
                }
            }
            // `tx_message` / `tx_blob` share the GUARD scope because they are transaction-level
            // attachments (never CALL actions), but they constrain nothing: the payload is a byte
            // blob the reviewer displays verbatim, so there is no fact to intersect. Named
            // explicitly so the catch-all below cannot report a payload carrier as a violation —
            // otherwise every bridge deposit (which by protocol must carry a `tx_message`) reads
            // as `protocol_valid: false`, and anything gating on that fact refuses it.
            SdkAction::Message(_) | SdkAction::Blob(_) => {}
            _ if action.scope().is_guard() => {
                push_guard_note(
                    &mut facts,
                    index,
                    format!("guard action kind {} has no review facts", action.kind()),
                );
            }
            _ => {}
        }
    }
    // Convert the internal unlimited sentinel back to the wire's 0 form.
    if let Some(range) = &mut facts.height_range
        && range.1 == u64::MAX
    {
        range.1 = 0;
    }
    facts
}
