//! Email-restricted quick tunnels: validation and normalization of the
//! `--allowed-mail` rules Cloudflare accepts, and the redaction helpers shared
//! with connector logs and diagnostics.
//!
//! Cloudflare quick tunnels support one-time PIN restrictions with
//! `--allowed-mail <rule>` (cloudflared 2026.9.2+, bundled 2026.12.2). Rules
//! are exact addresses (`alice@example.com`) or whole-domain wildcards
//! (`*@example.com`). Limits mirror cloudflared: at most 100 rules, each at
//! most 320 bytes, represented in ASCII punycode for domains.
//!
//! Recipient emails are personal data. They are never written to audit,
//! diagnostics, connector logs, or JSON files; the core holds them only in
//! memory and in the OS keychain for saved profiles that explicitly opt in.

/// Maximum number of `--allowed-mail` rules cloudflared accepts.
pub const MAX_MAIL_RULES: usize = 100;
/// Maximum bytes for one rule.
pub const MAX_RULE_BYTES: usize = 320;

/// Parses user input (comma and/or newline separated) into normalized rules.
///
/// Duplicates are removed case-insensitively while keeping order. Empty input
/// is an error: a restricted publication is never silently downgraded to a
/// public one.
pub fn parse_allowed_mails(input: &str) -> Result<Vec<String>, String> {
    let mut rules: Vec<String> = Vec::new();
    for raw in input.split(|c| c == ',' || c == '\n' || c == '\r' || c == ';') {
        let rule = normalize_rule(raw)?;
        let Some(rule) = rule else { continue };
        if rules
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&rule))
        {
            continue;
        }
        if rules.len() >= MAX_MAIL_RULES {
            return Err(format!(
                "Cloudflare allows at most {MAX_MAIL_RULES} email rules. Use one *@domain rule for a whole domain."
            ));
        }
        rules.push(rule);
    }
    if rules.is_empty() {
        return Err("Enter at least one email address or *@domain for the people who may open this link.".into());
    }
    Ok(rules)
}

/// Normalizes one rule. `Ok(None)` for an empty entry (trailing comma/newline).
fn normalize_rule(raw: &str) -> Result<Option<String>, String> {
    let entry = raw.trim();
    if entry.is_empty() {
        return Ok(None);
    }
    if entry.len() > MAX_RULE_BYTES {
        return Err("One email rule is too long. Use a normal email address or *@domain.".into());
    }
    let lower = entry.to_ascii_lowercase();
    if let Some(domain) = lower.strip_prefix("*@") {
        if !valid_domain(domain) {
            return Err(format!(
                "\"*@{domain}\" is not a valid domain rule. Use ASCII domain names like *@example.com."
            ));
        }
        return Ok(Some(format!("*@{domain}")));
    }
    let Some((local, domain)) = lower.split_once('@') else {
        return Err(format!(
            "\"{entry}\" is not a valid email address or *@domain."
        ));
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(format!(
            "\"{entry}\" is not a valid email address or *@domain."
        ));
    }
    if local.len() > 64 || local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err(format!(
            "\"{entry}\" is not a valid email address or *@domain."
        ));
    }
    if !local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
    {
        return Err(format!(
            "\"{entry}\" is not a valid email address or *@domain."
        ));
    }
    if !valid_domain(domain) {
        return Err(format!(
            "\"{entry}\" is not a valid email address or *@domain. Use ASCII domain names like example.com."
        ));
    }
    Ok(Some(format!("{local}@{domain}")))
}

/// ASCII domain rules matching Cloudflare's IDNA check: punycode required,
/// DNS label limits, no spaces or wildcard characters.
fn valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || domain.contains(' ') {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Joins rules back into a comma-separated list for storage in the keychain.
pub fn rules_to_storage(rules: &[String]) -> String {
    rules.join(",")
}

/// Parses rules read back from the keychain. A damaged stored list is an
/// error, never an empty/public fallback.
pub fn rules_from_storage(stored: &str) -> Result<Vec<String>, String> {
    parse_allowed_mails(stored).map_err(|_| {
        "The saved email list could not be read. Enter the email list again.".to_owned()
    })
}

/// Replaces anything that looks like an email address with `[email]`.
///
/// Used before connector log lines reach disk, diagnostics, or the UI.
pub fn redact_emails(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // ASCII bytes in `out` are one byte per char below 128; track positions on
    // a char-by-char walk instead of slicing `out` by byte guesses.
    let mut chars: Vec<(usize, char)> = text.char_indices().collect();
    chars.push((text.len(), '\0'));
    let mut idx = 0usize;
    while idx < chars.len() - 1 {
        let (_pos, ch) = chars[idx];
        if ch == '@' {
            let mut start = idx;
            if start > 0 && chars[start - 1].1 == '*' {
                // `*@domain` wildcard rule: redact the whole rule.
                start -= 1;
            } else {
                while start > 0 {
                    let prev = chars[start - 1].1;
                    if prev.is_ascii_alphanumeric()
                        || matches!(prev, '.' | '_' | '%' | '+' | '-')
                    {
                        start -= 1;
                    } else {
                        break;
                    }
                }
            }
            // Domain part: letters/digits, dots, hyphens after the @.
            let mut end = idx + 1;
            while end < chars.len() - 1 {
                let next = chars[end].1;
                if next.is_ascii_alphanumeric() || matches!(next, '.' | '-') {
                    end += 1;
                } else {
                    break;
                }
            }
            let domain_start = chars[idx].0 + 1;
            let domain_end = chars[end].0;
            let local_chars = idx.saturating_sub(start);
            let domain = &text[domain_start..domain_end];
            if local_chars > 0 && valid_domain(domain) && domain.contains('.') {
                // The local part (or the `*` of a wildcard) was already
                // appended to `out`; remove that many characters.
                for _ in 0..local_chars {
                    out.pop();
                }
                out.push_str("[email]");
                idx = end;
                continue;
            }
        }
        out.push(ch);
        idx += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_MAIL_RULES, parse_allowed_mails, redact_emails, rules_from_storage,
        rules_to_storage,
    };

    #[test]
    fn accepts_exact_addresses_and_domain_wildcards() {
        let rules = parse_allowed_mails(
            " Alice@Example.com, *@Example.org\nbob@example.com; alice@example.com ",
        )
        .expect("valid list");
        assert_eq!(
            rules,
            vec!["alice@example.com", "*@example.org", "bob@example.com"]
        );
        assert_eq!(
            rules_from_storage(&rules_to_storage(&rules)).unwrap(),
            rules
        );
    }

    #[test]
    fn rejects_empty_and_invalid_rules() {
        assert!(parse_allowed_mails("").is_err());
        assert!(parse_allowed_mails(" , \n ").is_err());
        for bad in [
            "not-an-email",
            "a@",
            "@example.com",
            "a@b@c.com",
            "a b@example.com",
            "alice@exa mple.com",
            "*@",
            "*@-bad.com",
            "*@*.example.com",
            "alice@bücher.example",
            "John <john@example.com>",
        ] {
            assert!(parse_allowed_mails(bad).is_err(), "should reject {bad}");
        }
        let too_long = format!("{}@example.com", "a".repeat(320));
        assert!(parse_allowed_mails(&too_long).is_err());
    }

    #[test]
    fn enforces_the_rule_limit() {
        let list: Vec<String> = (0..MAX_MAIL_RULES + 1)
            .map(|i| format!("user{i}@example.com"))
            .collect();
        assert!(parse_allowed_mails(&list.join(",")).is_err());
        let ok: Vec<String> = list[..MAX_MAIL_RULES].to_vec();
        assert_eq!(parse_allowed_mails(&ok.join(",")).unwrap().len(), MAX_MAIL_RULES);
    }

    #[test]
    fn redacts_email_addresses_but_keeps_other_text() {
        let line = "warn: allowed alice@example.com and *@example.org; port 5432 localhost";
        assert_eq!(
            redact_emails(line),
            "warn: allowed [email] and [email]; port 5432 localhost"
        );
        assert_eq!(redact_emails("no address here"), "no address here");
        assert_eq!(redact_emails("user@localhost"), "user@localhost");
    }
}
