use serde::{Deserialize, Serialize};

/// Privacy classification assigned locally *before* emitting any DHT lookup or publishing records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryPrivacyClass {
    /// Safe for public DHT keyword/semantic lookup and publishing verified public discoveries.
    Public,
    /// Contains likely PII, personal context, or secrets: never query the DHT and never publish.
    Sensitive,
    /// Explicitly local/private identifier (file path, localhost, private IP, bearer token).
    LocalOnly,
}

impl QueryPrivacyClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Sensitive => "sensitive",
            Self::LocalOnly => "local_only",
        }
    }

    /// Returns true only if the query is safe to look up against the public Vineyard DHT.
    pub fn allows_dht_lookup(self) -> bool {
        matches!(self, Self::Public)
    }

    /// Returns true only if verified public URLs from this search may be published to the DHT.
    pub fn allows_dht_publish(self) -> bool {
        matches!(self, Self::Public)
    }
}

/// Explanation of why a query received its privacy classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryPrivacyReport {
    pub class: QueryPrivacyClass,
    pub reasons: Vec<String>,
}

/// Deterministic local pre-flight privacy classifier.
///
/// Runs entirely on-device before any network or DHT call so personal queries, secrets,
/// file paths, email addresses, and internal addresses never leak into DHT lookups.
pub fn classify_query_privacy(query: &str) -> QueryPrivacyReport {
    let trimmed = query.trim();
    let lower = trimmed.to_ascii_lowercase();
    let mut reasons = Vec::new();
    let mut local_only = false;

    // 1. Secret / credential / API key prefixes
    for prefix in [
        "sk-",
        "sk_live_",
        "sk_test_",
        "tvly-",
        "ghp_",
        "gho_",
        "github_pat_",
        "akia",
        "xoxb-",
        "xoxp-",
        "eyj", // JWT header base64url
        "bearer ",
        "-----begin ",
    ] {
        if lower.contains(prefix) {
            local_only = true;
            reasons.push(format!("contains credential/token prefix '{prefix}'"));
        }
    }

    // 2. Local filesystem paths or loopback/private network literals
    if trimmed.contains("/Users/")
        || trimmed.contains("/home/")
        || trimmed.contains("C:\\")
        || trimmed.contains("\\\\")
        || lower.contains("localhost:")
        || lower.contains("127.0.0.1")
        || lower.contains("192.168.")
        || lower.contains("10.0.")
        || lower.contains(".internal")
        || lower.contains(".local/")
    {
        local_only = true;
        reasons.push("references local path or private/loopback network address".into());
    }

    // 3. Email addresses
    if looks_like_email(trimmed) {
        reasons.push("contains email address".into());
    }

    // 4. SSN / credit-card / phone-like digit sequences
    if contains_sensitive_digit_sequence(trimmed) {
        reasons.push("contains sensitive numeric identifier pattern".into());
    }

    // 5. Personal / private context phrases
    for phrase in [
        "my password",
        "my ssn",
        "my bank",
        "my medical",
        "my diagnosis",
        "my salary",
        "my tax return",
        "my address",
        "my phone number",
        "my passport",
        "private key",
        "seed phrase",
        "recovery phrase",
    ] {
        if lower.contains(phrase) {
            reasons.push(format!("contains personal/sensitive phrase '{phrase}'"));
        }
    }

    // 6. High-entropy long opaque token (e.g. 32+ mixed alphanumeric/symbol chars with no spaces)
    for token in trimmed.split_whitespace() {
        if token.len() >= 32
            && !token.starts_with("http://")
            && !token.starts_with("https://")
            && is_high_entropy_token(token)
        {
            local_only = true;
            reasons.push("contains high-entropy opaque token".into());
            break;
        }
    }

    let class = if local_only {
        QueryPrivacyClass::LocalOnly
    } else if !reasons.is_empty() {
        QueryPrivacyClass::Sensitive
    } else {
        QueryPrivacyClass::Public
    };

    QueryPrivacyReport { class, reasons }
}

fn looks_like_email(s: &str) -> bool {
    for tok in s.split_whitespace() {
        let cleaned = tok.trim_matches(|c: char| matches!(c, '<' | '>' | ',' | ';' | '"' | '\''));
        if let Some((local, domain)) = cleaned.split_once('@') {
            if !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !domain.contains('@')
            {
                return true;
            }
        }
    }
    false
}

fn contains_sensitive_digit_sequence(s: &str) -> bool {
    for tok in s.split_whitespace() {
        let digits: String = tok.chars().filter(|c| c.is_ascii_digit()).collect();
        // SSN pattern NNN-NN-NNNN
        if tok.len() == 11 {
            let bytes = tok.as_bytes();
            if bytes[3] == b'-'
                && bytes[6] == b'-'
                && digits.len() == 9
            {
                return true;
            }
        }
        // Payment card-like 13-19 digit string passing Luhn check
        if (13..=19).contains(&digits.len()) && luhn_valid(&digits) {
            return true;
        }
    }
    false
}

fn luhn_valid(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for ch in digits.chars().rev() {
        let Some(mut d) = ch.to_digit(10) else {
            return false;
        };
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum % 10 == 0
}

fn is_high_entropy_token(token: &str) -> bool {
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    for c in token.chars() {
        if c.is_ascii_uppercase() {
            has_upper = true;
        } else if c.is_ascii_lowercase() {
            has_lower = true;
        } else if c.is_ascii_digit() {
            has_digit = true;
        }
    }
    has_upper && has_lower && has_digit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_public_vs_sensitive_vs_local_queries() {
        assert_eq!(
            classify_query_privacy("rust wasi preview 2 component model").class,
            QueryPrivacyClass::Public
        );
        assert_eq!(
            classify_query_privacy("find records for alice@example.com").class,
            QueryPrivacyClass::Sensitive
        );
        assert_eq!(
            classify_query_privacy("my medical diagnosis chest pain").class,
            QueryPrivacyClass::Sensitive
        );
        assert_eq!(
            classify_query_privacy("debug tvly-dev-1234567890abcdef key").class,
            QueryPrivacyClass::LocalOnly
        );
        assert_eq!(
            classify_query_privacy("open /Users/tim/secrets.txt").class,
            QueryPrivacyClass::LocalOnly
        );
    }
}
