//! Peer selection (design §7.4): which allied nodes to keep live sessions
//! with. Up to `max_active_peers` (8), chosen to cover every node this one
//! routes for most often (by queued bytes), the best-cost neighbours, and
//! at least two different operators; up to 32 more are kept as
//! candidates. This follows the active and passive views of HyParView
//! (Leitão et al., DSN 2007).

use std::cmp::Ordering;
use std::collections::HashSet;

use mm_admission::NodeId;
use mm_admission::ids::Kid;

/// What is known of one allied node with an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub node: NodeId,
    /// Its operator (from its NodeCert's provenance).
    pub operator: Kid,
    /// Bytes queued here whose next hop or destination it is.
    pub queued_bytes: u64,
    /// Its link cost: smoothed RTT in ms when measured.
    pub cost_ms: Option<u64>,
    /// Whether a session with it is up now (kept on ties, so the set does
    /// not churn).
    pub connected: bool,
}

/// The result of a review.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    /// Keep live sessions with these.
    pub active: Vec<NodeId>,
    /// Keep these as candidates, best first.
    pub passive: Vec<NodeId>,
}

fn by_cost(a: &Candidate, b: &Candidate) -> Ordering {
    // Unknown cost after any known one; then connected first; then id.
    a.cost_ms
        .is_none()
        .cmp(&b.cost_ms.is_none())
        .then(a.cost_ms.cmp(&b.cost_ms))
        .then(b.connected.cmp(&a.connected))
        .then(a.node.cmp(&b.node))
}

/// Chooses the active set and the candidates from `cands` (self excluded
/// by the caller).
pub fn choose(cands: &[Candidate], max_active: usize, max_passive: usize) -> Selection {
    let mut rest: Vec<&Candidate> = cands.iter().collect();
    rest.sort_by(|a, b| by_cost(a, b));
    // One entry per node, its best: the list is in cost order, so a node
    // listed twice need not sit next to itself.
    let mut seen = HashSet::new();
    rest.retain(|c| seen.insert(c.node));
    let mut active: Vec<&Candidate> = Vec::new();

    // 1. The nodes it routes for most, by queued bytes.
    let mut busy: Vec<&Candidate> = rest
        .iter()
        .copied()
        .filter(|c| c.queued_bytes > 0)
        .collect();
    busy.sort_by(|a, b| b.queued_bytes.cmp(&a.queued_bytes).then(by_cost(a, b)));
    // Leave room for the best-cost ones and a second operator.
    let busy_room = max_active.saturating_sub(max_active / 4).max(1);
    for c in busy.into_iter().take(busy_room.min(max_active)) {
        active.push(c);
    }
    // 2. The best-cost ones.
    for c in &rest {
        if active.len() >= max_active {
            break;
        }
        if !active.iter().any(|a| a.node == c.node) {
            active.push(c);
        }
    }
    // 3. At least two operators, where the candidates allow it.
    let ops = |v: &[&Candidate]| {
        let mut o: Vec<Kid> = v.iter().map(|c| c.operator).collect();
        o.sort();
        o.dedup();
        o.len()
    };
    if max_active >= 2
        && ops(&active) < 2
        && let Some(first) = active.first().map(|c| c.operator)
        && let Some(other) = rest.iter().find(|c| c.operator != first)
    {
        if active.len() >= max_active {
            // Replace the last pick that is neither busy nor the only one.
            if let Some(i) = active.iter().rposition(|c| c.queued_bytes == 0) {
                active.remove(i);
            } else {
                active.pop();
            }
        }
        active.push(other);
    }
    let passive: Vec<NodeId> = rest
        .iter()
        .filter(|c| !active.iter().any(|a| a.node == c.node))
        .take(max_passive)
        .map(|c| c.node)
        .collect();
    Selection {
        active: active.into_iter().map(|c| c.node).collect(),
        passive,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(n: u8, op: u8, queued: u64, cost: Option<u64>) -> Candidate {
        Candidate {
            node: Kid([n; 32]),
            operator: Kid([op; 32]),
            queued_bytes: queued,
            cost_ms: cost,
            connected: false,
        }
    }

    fn ids(v: &[u8]) -> Vec<NodeId> {
        v.iter().map(|n| Kid([*n; 32])).collect()
    }

    #[test]
    fn busy_first_then_best_cost_up_to_the_bound() {
        let cands: Vec<Candidate> = (1..=12)
            .map(|n| c(n, n % 3, 0, Some(u64::from(n) * 10)))
            .chain([c(20, 1, 5000, Some(900)), c(21, 2, 9000, None)])
            .collect();
        let s = choose(&cands, 8, 32);
        assert_eq!(s.active.len(), 8);
        assert_eq!(&s.active[..2], &ids(&[21, 20])[..], "most queued first");
        assert_eq!(&s.active[2..], &ids(&[1, 2, 3, 4, 5, 6])[..]);
        assert_eq!(s.passive, ids(&[7, 8, 9, 10, 11, 12]));
    }

    #[test]
    fn at_least_two_operators_when_there_are_two() {
        let mut cands: Vec<Candidate> = (1..=8).map(|n| c(n, 1, 0, Some(u64::from(n)))).collect();
        cands.push(c(9, 2, 0, Some(500)));
        let s = choose(&cands, 8, 32);
        assert_eq!(s.active.len(), 8);
        assert!(s.active.contains(&Kid([9; 32])), "{:?}", s.active);
        assert!(!s.active.contains(&Kid([8; 32])));
        assert_eq!(s.passive, ids(&[8]));
    }

    #[test]
    fn small_meshes_take_everyone_and_passive_is_bounded() {
        let cands = vec![c(1, 1, 0, None), c(2, 1, 0, Some(3))];
        let s = choose(&cands, 8, 32);
        assert_eq!(s.active, ids(&[2, 1]));
        let many: Vec<Candidate> = (1..=60).map(|n| c(n, n, 0, Some(u64::from(n)))).collect();
        let s = choose(&many, 8, 32);
        assert_eq!(s.active.len(), 8);
        assert_eq!(s.passive.len(), 32);
        assert!(choose(&many, 0, 0).active.is_empty());
    }

    #[test]
    fn a_node_listed_twice_is_chosen_once() {
        let mut far = c(1, 1, 0, Some(90));
        far.connected = true;
        let cands = vec![c(1, 1, 0, Some(10)), c(2, 2, 0, Some(20)), far];
        let s = choose(&cands, 1, 8);
        assert_eq!(s.active, ids(&[1]));
        assert_eq!(s.passive, ids(&[2]));
        let s = choose(&cands, 0, 8);
        assert_eq!(s.passive, ids(&[1, 2]));
    }

    #[test]
    fn connected_peers_win_ties() {
        let mut a = c(1, 1, 0, None);
        let mut b = c(2, 2, 0, None);
        b.connected = true;
        a.connected = false;
        let s = choose(&[a, b], 1, 1);
        assert_eq!(s.active, ids(&[2]));
    }
}
