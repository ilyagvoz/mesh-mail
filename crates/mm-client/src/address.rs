//! Address input rules (design §11.1): `local@node`, case-folded to
//! lowercase ASCII; `local` matches `[a-z0-9][a-z0-9._-]{0,63}` and `node`
//! matches `[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?` (§6.5). Anything else is
//! rejected rather than guessed at.

use std::fmt;

/// Why an address typed by the user was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressError {
    /// No `@`, or more than one.
    Shape(String),
    /// The part before `@` breaks the local-part rule.
    Local(String),
    /// The part after `@` is not a valid node name.
    Node(String),
    /// A non-ASCII character, which the protocol does not allow.
    NotAscii(String),
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shape(a) => write!(f, "\"{a}\" is not an address of the form name@server"),
            Self::Local(a) => write!(
                f,
                "\"{a}\": the name before @ may use a-z, 0-9, '.', '_' and '-', up to 64 characters"
            ),
            Self::Node(a) => write!(
                f,
                "\"{a}\": the server after @ may use a-z, 0-9 and '-', up to 32 characters"
            ),
            Self::NotAscii(a) => write!(f, "\"{a}\" has characters other than plain ASCII"),
        }
    }
}

impl std::error::Error for AddressError {}

fn local_ok(local: &str) -> bool {
    let bytes = local.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn node_ok(node: &str) -> bool {
    let bytes = node.as_bytes();
    let edge = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    !bytes.is_empty()
        && bytes.len() <= 32
        && edge(&bytes[0])
        && edge(&bytes[bytes.len() - 1])
        && bytes.iter().all(|b| edge(b) || *b == b'-')
}

/// Checks one address and returns it in canonical (lowercase) form.
pub fn normalize_address(input: &str) -> Result<String, AddressError> {
    let trimmed = input.trim();
    if !trimmed.is_ascii() {
        return Err(AddressError::NotAscii(trimmed.to_owned()));
    }
    let lower = trimmed.to_ascii_lowercase();
    let Some((local, node)) = lower.split_once('@') else {
        return Err(AddressError::Shape(trimmed.to_owned()));
    };
    if node.contains('@') {
        return Err(AddressError::Shape(trimmed.to_owned()));
    }
    if !local_ok(local) {
        return Err(AddressError::Local(trimmed.to_owned()));
    }
    if !node_ok(node) {
        return Err(AddressError::Node(trimmed.to_owned()));
    }
    Ok(lower)
}

/// Parses a comma-, semicolon- or whitespace-separated list of addresses,
/// dropping duplicates and keeping the first-seen order.
pub fn parse_address_list(input: &str) -> Result<Vec<String>, AddressError> {
    let mut out: Vec<String> = Vec::new();
    for part in input.split([',', ';', ' ', '\n', '\t']) {
        if part.trim().is_empty() {
            continue;
        }
        let addr = normalize_address(part)?;
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_case_and_accepts_valid_addresses() {
        assert_eq!(normalize_address(" Alice@Node-A ").unwrap(), "alice@node-a");
        assert_eq!(normalize_address("a.b_c-d@n1").unwrap(), "a.b_c-d@n1");
        assert_eq!(normalize_address("0@0").unwrap(), "0@0");
    }

    #[test]
    fn rejects_what_the_design_forbids() {
        for bad in [
            "",
            "alice",
            "@node",
            "alice@",
            "a@b@c",
            ".alice@node",
            "alice@-node",
            "alice@node-",
            "al ice@node",
            "alice@no_de",
            "zoë@node",
        ] {
            assert!(normalize_address(bad).is_err(), "{bad:?} should be refused");
        }
        let long_local = format!("{}@n", "a".repeat(65));
        assert!(matches!(
            normalize_address(&long_local),
            Err(AddressError::Local(_))
        ));
        let long_node = format!("a@{}", "n".repeat(33));
        assert!(matches!(
            normalize_address(&long_node),
            Err(AddressError::Node(_))
        ));
    }

    #[test]
    fn lists_split_and_deduplicate() {
        let list = parse_address_list("Bob@n2, carol@n3; bob@n2\n dave@n1").unwrap();
        assert_eq!(list, ["bob@n2", "carol@n3", "dave@n1"]);
        assert!(parse_address_list("  ").unwrap().is_empty());
        assert!(parse_address_list("bob@n2, nope").is_err());
    }
}
