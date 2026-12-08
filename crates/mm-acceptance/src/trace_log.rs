//! A small tracing subscriber for the acceptance run, on only when
//! `RUST_LOG` is set: each event goes to stderr with the seconds since the
//! run began, so a failing run's log shows what the nodes and the run did.
//!
//! `RUST_LOG` holds comma-separated directives, each `level` (the default
//! for every target) or `target=level`, as `env_logger` reads them; a
//! target covers itself and its `::` children, and the longest one that
//! matches wins. A bare word that is not a level turns its target on at
//! every level. For example:
//! `RUST_LOG=mm_node=debug,mm_acceptance=info`. Spans are not recorded.

use std::fmt::{self, Write as _};
use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

/// Installs the subscriber as the global default if `RUST_LOG` is set and
/// no other subscriber is. True if it did.
pub fn init_from_env() -> bool {
    match std::env::var("RUST_LOG") {
        Ok(spec) => tracing::subscriber::set_global_default(StderrLog::new(&spec)).is_ok(),
        Err(_) => false,
    }
}

/// What `RUST_LOG` turns on.
#[derive(Debug, PartialEq, Eq)]
struct Directives {
    default: LevelFilter,
    /// Longest target first.
    targets: Vec<(String, LevelFilter)>,
}

impl Directives {
    fn parse(spec: &str) -> Self {
        let mut default = LevelFilter::OFF;
        let mut targets = Vec::new();
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            match part.split_once('=') {
                Some((target, lvl)) => {
                    if let Some(l) = level(lvl) {
                        targets.push((target.trim().to_string(), l));
                    }
                }
                None => match level(part) {
                    Some(l) => default = l,
                    None => targets.push((part.to_string(), LevelFilter::TRACE)),
                },
            }
        }
        targets.sort_by_key(|t| std::cmp::Reverse(t.0.len()));
        Self { default, targets }
    }

    fn level_for(&self, target: &str) -> LevelFilter {
        self.targets
            .iter()
            .find(|(t, _)| {
                target
                    .strip_prefix(t.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
            })
            .map_or(self.default, |(_, l)| *l)
    }

    fn max(&self) -> LevelFilter {
        self.targets
            .iter()
            .map(|(_, l)| *l)
            .fold(self.default, std::cmp::max)
    }
}

fn level(s: &str) -> Option<LevelFilter> {
    Some(match s.trim().to_ascii_lowercase().as_str() {
        "off" => LevelFilter::OFF,
        "error" => LevelFilter::ERROR,
        "warn" => LevelFilter::WARN,
        "info" => LevelFilter::INFO,
        "debug" => LevelFilter::DEBUG,
        "trace" => LevelFilter::TRACE,
        _ => return None,
    })
}

struct StderrLog {
    directives: Directives,
    start: Instant,
    next_span: AtomicU64,
}

impl StderrLog {
    fn new(spec: &str) -> Self {
        Self {
            directives: Directives::parse(spec),
            start: Instant::now(),
            next_span: AtomicU64::new(1),
        }
    }
}

impl Subscriber for StderrLog {
    fn register_callsite(&self, meta: &'static Metadata<'static>) -> Interest {
        if self.enabled(meta) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        meta.is_event() && *meta.level() <= self.directives.level_for(meta.target())
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.directives.max())
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(self.next_span.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        let mut fields = Fields::default();
        event.record(&mut fields);
        let line = format!(
            "[{:>9.3}s {:>5} {}] {}{}",
            self.start.elapsed().as_secs_f64(),
            meta.level(),
            meta.target(),
            fields.message,
            fields.rest
        );
        let _ = writeln!(std::io::stderr().lock(), "{line}");
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// An event's message, then its other fields as ` name=value`.
#[derive(Default)]
struct Fields {
    message: String,
    rest: String,
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            let _ = write!(self.rest, " {}={value}", field.name());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.rest, " {}={value:?}", field.name());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directives_pick_the_longest_matching_target() {
        let d = Directives::parse("warn, mm_node=debug ,mm_node::store=trace,mm_mail,junk=loud");
        assert_eq!(d.default, LevelFilter::WARN);
        assert_eq!(d.level_for("mm_node"), LevelFilter::DEBUG);
        assert_eq!(d.level_for("mm_node::node"), LevelFilter::DEBUG);
        assert_eq!(d.level_for("mm_node::store"), LevelFilter::TRACE);
        assert_eq!(d.level_for("mm_mail::core"), LevelFilter::TRACE);
        // A prefix that is not a whole path segment does not match.
        assert_eq!(d.level_for("mm_nodes"), LevelFilter::WARN);
        // An unknown level drops the directive.
        assert_eq!(d.level_for("junk"), LevelFilter::WARN);
        assert_eq!(d.max(), LevelFilter::TRACE);
        assert_eq!(Directives::parse("").max(), LevelFilter::OFF);
    }
}
