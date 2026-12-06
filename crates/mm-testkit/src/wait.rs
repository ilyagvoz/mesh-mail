//! Waiting for a condition with a deadline, the backbone of every test that
//! runs over a slow or broken network.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;

/// How often conditions are polled.
pub const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// A condition did not come true in time.
#[derive(Debug, Clone)]
pub struct Timeout {
    /// What the test was waiting for.
    pub what: String,
    /// How long it waited.
    pub waited: Duration,
    /// Extra context, like the fault report of the network.
    pub context: String,
}

impl fmt::Display for Timeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "timed out after {:.1}s waiting for {}",
            self.waited.as_secs_f64(),
            self.what
        )?;
        if !self.context.is_empty() {
            write!(f, "\n{}", self.context)?;
        }
        Ok(())
    }
}

impl std::error::Error for Timeout {}

/// Poll `cond` until it returns true, or fail after `timeout`.
pub async fn wait_until(
    timeout: Duration,
    what: &str,
    mut cond: impl FnMut() -> bool,
) -> Result<(), Timeout> {
    wait_for(timeout, what, || std::future::ready(cond().then_some(()))).await
}

/// Poll the async `probe` until it yields `Some`, or fail after `timeout`.
/// A probe that hangs is cut off at the deadline too.
pub async fn wait_for<T, F, Fut>(timeout: Duration, what: &str, mut probe: F) -> Result<T, Timeout>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let start = Instant::now();
    let deadline = start + timeout;
    loop {
        match tokio::time::timeout_at(deadline, probe()).await {
            Ok(Some(v)) => return Ok(v),
            Ok(None) if Instant::now() + POLL_INTERVAL < deadline => {
                tokio::time::sleep(POLL_INTERVAL).await;
            }
            _ => {
                return Err(Timeout {
                    what: what.to_string(),
                    waited: start.elapsed(),
                    context: String::new(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test]
    async fn returns_once_true_and_times_out_otherwise() {
        let n = AtomicU32::new(0);
        wait_until(Duration::from_secs(1), "three polls", || {
            n.fetch_add(1, Ordering::Relaxed) >= 2
        })
        .await
        .unwrap();
        let err = wait_until(Duration::from_millis(30), "never", || false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("waiting for never"));
        let err = wait_for(Duration::from_millis(30), "a hung probe", || async {
            std::future::pending::<Option<()>>().await
        })
        .await
        .unwrap_err();
        assert!(err.waited < Duration::from_millis(500));
    }
}
