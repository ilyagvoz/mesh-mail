//! A seam for node-to-node features that live in their own crates, such
//! as discovery (design §7): extra operations served on a neighbour's
//! session, and a notice when each neighbour's session comes up. With a
//! trust store, both wait for the session's trust sync (Ready, §8.6), and
//! each operation also for a pull of the peer's log (§7.3).
//!
//! The node serves its own operations first; a request for an operation it
//! does not know goes to the first hook that lists it, ahead of the
//! client service, and the service gets the rest (with no service, status
//! 2, unknown op). Hooks see only node sessions, never a device's.

use std::fmt;

use mm_net::{NodeId, Request, Response, Session};

/// One feature's part in every neighbour session.
pub trait SessionHook: Send + Sync + fmt::Debug + 'static {
    /// The operations (design §8.5) this hook answers.
    fn ops(&self) -> &[u64];

    /// Answers one request for an operation in [`Self::ops`] from the
    /// authenticated neighbour `peer`. It runs on the node's serving task:
    /// keep it short, and spawn anything slow. With a trust store, only
    /// once the session is Ready (its trust sync done, design §8.6, §9.4)
    /// and the node has then pulled the peer's log as it stood when the
    /// request came (§7.3), so the hook acts with every revocation the
    /// peer held when it asked; until then, for at most half the request
    /// timeout, the request waits, and then gets status 11 (BUSY) without
    /// reaching the hook.
    fn serve(&self, peer: NodeId, request: &Request) -> Response;

    /// A neighbour's authenticated session was registered and is served
    /// from now on: with a trust store, once the session is Ready, so
    /// nothing a hook sends goes out before the trust sync. Called once
    /// per session, before [`Self::serve`] answers on it, and never for a
    /// session that does not become Ready.
    fn session_up(&self, session: &Session);
}
