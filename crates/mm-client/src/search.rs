//! Turning what the user types into an FTS5 query.
//!
//! User input never reaches FTS5's query syntax directly: it is split into
//! words, each quoted and matched as a prefix, all words required. So
//! `bob plan` finds mail that mentions both a word starting with "bob" and
//! one starting with "plan", and stray quotes or operators cannot break the
//! query.

/// Most words taken from one search.
const MAX_TERMS: usize = 16;

/// The FTS5 MATCH expression for `input`, or `None` if it has no words.
pub(crate) fn fts_query(input: &str) -> Option<String> {
    let terms: Vec<String> = input
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .take(MAX_TERMS)
        .map(|t| format!("\"{}\"*", t.to_lowercase()))
        .collect();
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_become_quoted_prefix_terms() {
        assert_eq!(fts_query("Bob plan").as_deref(), Some("\"bob\"* \"plan\"*"));
        assert_eq!(
            fts_query("bob@node-b").as_deref(),
            Some("\"bob\"* \"node\"* \"b\"*")
        );
    }

    #[test]
    fn syntax_is_neutralised() {
        assert_eq!(
            fts_query("\" OR NEAR( * ^").as_deref(),
            Some("\"or\"* \"near\"*")
        );
        assert_eq!(fts_query("  ,;  "), None);
        assert_eq!(
            fts_query(&"w ".repeat(40)).unwrap().matches('*').count(),
            MAX_TERMS
        );
    }
}
