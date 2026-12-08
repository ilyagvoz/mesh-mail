//! Parameters the client uses, with the defaults of design §16. The design
//! requires that code reads these from the Charter (mesh-wide) or local
//! configuration rather than hard-coding them; an app builds a [`Params`]
//! from those sources and hands it to the client.

use std::time::Duration;

/// Tunable limits and timers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Params {
    /// Longest subject, in bytes (§11.2).
    pub subject_max_bytes: usize,
    /// Largest message the client will accept for sending: Charter #24,
    /// `max_message_bytes` (25 MiB).
    pub max_message_bytes: usize,
    /// First retry wait after a failed contact: `backoff_base` (2 s, §8.7).
    pub backoff_base: Duration,
    /// Longest retry wait: `backoff_cap` (15 min, §8.7).
    pub backoff_cap: Duration,
    /// Bytes asked for in one Pull (op 20). Kept below the smallest
    /// `max_frame` less 1 KiB of framing (§8.5).
    pub pull_max_bytes: u32,
    /// Entries asked for in one Pull (op 20).
    pub pull_max_items: u32,
    /// Most Pull pages applied in one sync pass before yielding to the app.
    pub pull_pages_per_pass: u32,
    /// Most files one message may carry: Charter #48 `max_attachments`
    /// (128) less one, kept for a long body sent as a file (§11.3 step 9).
    pub max_attachments: usize,
    /// Largest file fetched without the user's asking on a constrained
    /// link (design §14.1: "on demand (eager ≤ 256 KiB)"). Long bodies
    /// always come at once; on a severe link no file does.
    pub eager_file_max_bytes: u64,
    /// Largest long body (§11.6 item 7) fetched without the user's asking
    /// on a slow link. Text is compressed before it is sealed, so 1 MiB is
    /// a very long letter; a larger one waits for an ask like a file.
    pub eager_body_max_bytes: u64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            subject_max_bytes: 998,
            max_message_bytes: 25 * 1024 * 1024,
            backoff_base: Duration::from_secs(2),
            backoff_cap: Duration::from_secs(15 * 60),
            pull_max_bytes: 15 * 1024,
            pull_max_items: 64,
            pull_pages_per_pass: 64,
            max_attachments: 127,
            eager_file_max_bytes: 256 * 1024,
            eager_body_max_bytes: 1024 * 1024,
        }
    }
}
