//! Until the network layer lands, the app runs against an in-process test
//! server ([`FakeNode`]) and the insecure test crypto. The mailbox database
//! itself is real: encrypted, on disk, and kept between runs.

use std::path::{Path, PathBuf};

use mm_client::testing::{FakeNode, TestCrypto};
use mm_client::{Client, ClientError, ClientParts, KeyVault, OsRng, Params, SystemClock};

/// The demo user's address.
pub const ME: &str = "me@home";

/// The demo mesh: the user and two correspondents whose devices answer
/// with delivery and read receipts.
pub fn demo_node() -> FakeNode {
    let node = FakeNode::new();
    node.add_user(ME);
    for peer in ["ada@north", "ben@south"] {
        node.add_user(peer);
        node.simulate_devices(peer);
    }
    node.deliver_from(
        "ada@north",
        &[ME],
        "Welcome to Mesh Mail",
        "Everything here works with no network.\n\n\
         Read, write and search while offline: new mail waits in the Outbox \
         and goes out when your server is reachable again.\n\n\
         Try \"Work offline\", send a message, then switch back.",
        false,
    );
    node.deliver_from(
        "ben@south",
        &[ME],
        "River crossing schedule",
        "The ferry runs at 07:00 and 16:30 until the bridge reopens.\n\
         Can you confirm you got this? I asked for a read receipt.",
        true,
    );
    node.deliver_from(
        "ada@north",
        &[ME, "ben@south"],
        "Seed order",
        "Barley, rye and two sacks of field beans. Pickup on Thursday.",
        false,
    );
    node
}

/// Opens the demo client with its database under `data_dir`.
pub fn open_demo(data_dir: &Path, vault: &dyn KeyVault) -> Result<(Client, FakeNode), ClientError> {
    std::fs::create_dir_all(data_dir).map_err(|e| ClientError::Store(e.to_string()))?;
    let node = demo_node();
    let client = open_client(data_dir, vault, &node)?;
    Ok((client, node))
}

/// Opens another connection to the demo mailbox (for the sync pass).
pub fn open_client(
    data_dir: &Path,
    vault: &dyn KeyVault,
    node: &FakeNode,
) -> Result<Client, ClientError> {
    let parts = ClientParts {
        node: Box::new(node.link(ME)),
        crypto: Box::new(TestCrypto::new(ME, Box::new(SystemClock), Box::new(OsRng))),
        clock: Box::new(SystemClock),
        rng: Box::new(OsRng),
        params: Params::default(),
    };
    Client::open(&data_dir.join("demo-mailbox.db"), ME, vault, parts)
}

/// Where the app keeps its files: the platform's per-user data folder.
pub fn data_dir() -> PathBuf {
    let home = || std::env::var_os("HOME").map(PathBuf::from);
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        home().map(|h| h.join("Library").join("Application Support"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| home().map(|h| h.join(".local").join("share")))
    };
    base.unwrap_or_else(std::env::temp_dir).join("mesh-mail")
}
