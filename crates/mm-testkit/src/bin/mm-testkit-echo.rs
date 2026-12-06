//! Placeholder node process for the harness's tests: a UDP and TCP echo
//! server speaking the harness's stdin/stdout protocol.

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    mm_testkit::placeholder::run_echo_process().await
}
