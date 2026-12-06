//! Choosing the next hop (design §10.3, rules 2–4 and 6).
//!
//! The link-state routes of §10.2 come with the federation work. Until
//! then a node has static routes: per destination, an ordered list of
//! neighbours to go through when it has no session with the destination
//! itself.

use std::collections::HashMap;

use mm_net::NodeId;

/// Static next hops.
#[derive(Clone, Debug, Default)]
pub struct StaticRouter {
    routes: HashMap<NodeId, Vec<NodeId>>,
}

impl StaticRouter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Go through `via` (in order of preference) to reach `dest`.
    pub fn set_route(&mut self, dest: NodeId, via: Vec<NodeId>) {
        self.routes.insert(dest, via);
    }

    /// The neighbour to hand an item to now, or `None` to hold it.
    ///
    /// The destination itself when a session to it is ready; otherwise the
    /// first listed neighbour that is ready and not already on the item's
    /// path. Never a node on the path (rule 6), never `me`.
    pub fn next_hop(
        &self,
        me: NodeId,
        dest: NodeId,
        path: &[NodeId],
        ready: impl Fn(NodeId) -> bool,
    ) -> Option<NodeId> {
        if dest != me && !path.contains(&dest) && ready(dest) {
            return Some(dest);
        }
        self.routes
            .get(&dest)?
            .iter()
            .copied()
            .find(|h| *h != me && *h != dest && !path.contains(h) && ready(*h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mm_net::PeerId;

    #[test]
    fn direct_first_then_listed_hops_never_the_path() {
        let [me, a, b, d] = ["me", "a", "b", "d"].map(PeerId::for_test_name);
        let mut r = StaticRouter::new();
        r.set_route(d, vec![a, b]);
        assert_eq!(r.next_hop(me, d, &[], |_| true), Some(d));
        assert_eq!(r.next_hop(me, d, &[], |n| n != d), Some(a));
        assert_eq!(r.next_hop(me, d, &[a], |n| n != d), Some(b));
        assert_eq!(r.next_hop(me, d, &[], |n| n == me), None);
        assert_eq!(
            r.next_hop(me, a, &[], |n| n != a),
            None,
            "no route listed: hold"
        );
    }
}
