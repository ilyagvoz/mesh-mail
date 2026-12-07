//! Small display helpers.

/// `YYYY-MM-DD HH:MM` in UTC, from ms since the Unix epoch.
pub fn datetime(ms: u64) -> String {
    let secs = ms / 1000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60
    )
}

/// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A file size for people: bytes, KB or MB (powers of 1024).
pub fn size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    if bytes < KIB {
        format!("{bytes} bytes")
    } else if bytes < KIB * KIB {
        format!("{:.0} KB", bytes as f64 / KIB as f64)
    } else {
        format!("{:.1} MB", bytes as f64 / (KIB * KIB) as f64)
    }
}

/// A media type from a file name's extension; unknown ones are plain
/// bytes.
pub fn mime_for(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("txt") => "text/plain",
        Some("md") => "text/markdown",
        Some("csv") => "text/csv",
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("zip") => "application/zip",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    }
}

/// "Re: subject", without stacking prefixes.
pub fn reply_subject(subject: &str) -> String {
    let trimmed = subject.trim();
    if trimmed.len() >= 3 && trimmed[..3].eq_ignore_ascii_case("re:") {
        trimmed.to_owned()
    } else {
        format!("Re: {trimmed}")
    }
}

/// The original body, quoted for a reply.
pub fn quote(from: &str, date_ms: u64, body: &str) -> String {
    let mut out = format!("\n\nOn {} UTC, {from} wrote:\n", datetime(date_ms));
    for line in body.lines() {
        out.push_str("> ");
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// A sender's file name as shown: control and direction-changing
/// characters, which can make "x\u{202e}fdp.exe" read as "xexe.pdf", are
/// shown as "_".
pub fn shown_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                '_'
            } else {
                c
            }
        })
        .collect()
}

/// A sender's file name made safe to save under: its last part only, never
/// a path, with no control, direction or reserved characters, and not a
/// name Windows keeps for devices.
pub fn file_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = shown_name(last)
        .chars()
        .map(|c| {
            if matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .to_owned();
    let stem = cleaned.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if cleaned.is_empty() {
        "attachment".into()
    } else if reserved {
        format!("_{cleaned}")
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_dates_in_utc() {
        assert_eq!(datetime(0), "1970-01-01 00:00");
        assert_eq!(datetime(1_765_000_000_000), "2025-12-06 05:46");
        assert_eq!(datetime(951_782_400_000), "2000-02-29 00:00");
    }

    #[test]
    fn sender_file_names_are_made_safe() {
        assert_eq!(file_name("../../.bashrc"), "bashrc");
        assert_eq!(file_name("C:\\Windows\\x.dll"), "x.dll");
        assert_eq!(file_name("invoice\u{202e}fdp.exe"), "invoice_fdp.exe");
        assert_eq!(file_name("aux.txt"), "_aux.txt");
        assert_eq!(file_name("COM1"), "_COM1");
        assert_eq!(file_name("report.pdf:hidden"), "report.pdf_hidden");
        assert_eq!(file_name(" .. "), "attachment");
        assert_eq!(file_name("plan.pdf"), "plan.pdf");
        assert_eq!(shown_name("a\u{2067}b\n"), "a_b_");
    }

    #[test]
    fn reply_helpers() {
        assert_eq!(reply_subject("Plan"), "Re: Plan");
        assert_eq!(reply_subject("RE: Plan"), "RE: Plan");
        assert_eq!(
            quote("a@n", 0, "one\ntwo"),
            "\n\nOn 1970-01-01 00:00 UTC, a@n wrote:\n> one\n> two\n"
        );
    }
}
