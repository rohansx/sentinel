//! Sensitive data detection in LLM responses.
//!
//! Scans text for patterns that look like credit cards, SSNs,
//! API keys, and other secrets that should not leak through agent responses.

use regex::Regex;
use std::sync::LazyLock;

/// A detected sensitive data match.
#[derive(Debug, Clone)]
pub struct SensitiveMatch {
    pub kind: &'static str,
    pub redacted: String,
}

struct SensitivePattern {
    kind: &'static str,
    regex: &'static str,
    /// How many chars to show at start/end when redacting.
    reveal: usize,
}

const SENSITIVE_PATTERNS: &[SensitivePattern] = &[
    // Credit card numbers (Visa, MC, Amex, Discover)
    SensitivePattern {
        kind: "credit_card",
        regex: r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b",
        reveal: 4,
    },
    // US SSN
    SensitivePattern {
        kind: "ssn",
        regex: r"\b\d{3}-\d{2}-\d{4}\b",
        reveal: 0,
    },
    // API keys (generic patterns)
    SensitivePattern {
        kind: "api_key",
        regex: r"\b(sk-[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{36}|glpat-[a-zA-Z0-9\-_]{20,}|xox[bpors]-[a-zA-Z0-9\-]{10,})\b",
        reveal: 6,
    },
    // Private keys (PEM headers)
    SensitivePattern {
        kind: "private_key",
        regex: r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----",
        reveal: 0,
    },
    // AWS secret access key pattern
    SensitivePattern {
        kind: "aws_secret",
        regex: r"\b[A-Za-z0-9/+=]{40}\b",
        reveal: 4,
    },
    // JWT tokens
    SensitivePattern {
        kind: "jwt",
        regex: r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        reveal: 6,
    },
    // Email addresses (for PII detection)
    SensitivePattern {
        kind: "email",
        regex: r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",
        reveal: 3,
    },
];

static COMPILED: LazyLock<Vec<(Regex, &'static SensitivePattern)>> = LazyLock::new(|| {
    SENSITIVE_PATTERNS
        .iter()
        .filter_map(|p| Regex::new(p.regex).ok().map(|r| (r, p)))
        .collect()
});

/// Scan text for sensitive data patterns. Returns all matches with redacted values.
pub fn scan(text: &str) -> Vec<SensitiveMatch> {
    let mut matches = Vec::new();

    for (regex, pattern) in COMPILED.iter() {
        for m in regex.find_iter(text) {
            let matched = m.as_str();
            let redacted = redact(matched, pattern.reveal);
            matches.push(SensitiveMatch {
                kind: pattern.kind,
                redacted,
            });
        }
    }

    matches
}

/// Check if text contains any sensitive data.
pub fn contains_sensitive(text: &str) -> bool {
    COMPILED.iter().any(|(regex, _)| regex.is_match(text))
}

fn redact(value: &str, reveal: usize) -> String {
    if reveal == 0 || value.len() <= reveal * 2 {
        return "*".repeat(value.len().min(16));
    }
    let start = &value[..reveal];
    let end = &value[value.len() - reveal..];
    format!("{start}...{end}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_credit_card() {
        let matches = scan("My card is 4111111111111111");
        assert!(!matches.is_empty());
        assert_eq!(matches[0].kind, "credit_card");
        assert!(matches[0].redacted.contains("..."));
    }

    #[test]
    fn detect_ssn() {
        let matches = scan("SSN: 123-45-6789");
        assert!(!matches.is_empty());
        assert_eq!(matches[0].kind, "ssn");
        // SSN is fully redacted (reveal=0)
        assert!(!matches[0].redacted.contains('-'));
    }

    #[test]
    fn detect_openai_key() {
        let matches = scan("key: sk-abcdefghijklmnopqrstuvwxyz1234567890");
        assert!(!matches.is_empty());
        assert_eq!(matches[0].kind, "api_key");
    }

    #[test]
    fn detect_aws_key() {
        let matches = scan("Access key: AKIAIOSFODNN7EXAMPLE");
        assert!(!matches.is_empty());
        assert_eq!(matches[0].kind, "api_key");
    }

    #[test]
    fn detect_private_key() {
        let matches = scan("-----BEGIN RSA PRIVATE KEY-----\nMIIE...");
        assert!(!matches.is_empty());
        assert_eq!(matches[0].kind, "private_key");
    }

    #[test]
    fn detect_jwt() {
        let matches = scan("token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U");
        assert!(!matches.is_empty());
        assert_eq!(matches[0].kind, "jwt");
    }

    #[test]
    fn clean_text_passes() {
        let matches = scan("The weather is nice today. Temperature is 72 degrees.");
        // Filter out false positives from aws_secret (random 40-char matches)
        let real_matches: Vec<_> = matches.iter().filter(|m| m.kind != "aws_secret").collect();
        assert!(real_matches.is_empty());
    }

    #[test]
    fn redact_with_reveal() {
        assert_eq!(redact("4111111111111111", 4), "4111...1111");
        assert_eq!(redact("123-45-6789", 0), "***********");
    }
}
