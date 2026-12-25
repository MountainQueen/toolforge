use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleCategory {
    Secret,
    Pii,
}

#[derive(Debug, Clone)]
pub struct DetectionRule {
    pub id: &'static str,
    pub label: &'static str,
    pub category: RuleCategory,
    pub regex: Regex,
    /// Optional capture group index containing ONLY the secret portion to replace (0 = full match)
    pub secret_group: usize,
    /// Optional Luhn validation (for credit cards)
    pub require_luhn: bool,
}

pub fn default_rules(mask_ipv4: bool) -> Vec<DetectionRule> {
    let mut rules = vec![
        DetectionRule {
            id: "SEC-AWS-KEY",
            label: "AWS_ACCESS_KEY",
            category: RuleCategory::Secret,
            regex: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap(),
            secret_group: 0,
            require_luhn: false,
        },
        DetectionRule {
            id: "SEC-GITHUB-TOKEN",
            label: "GITHUB_TOKEN",
            category: RuleCategory::Secret,
            regex: Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b").unwrap(),
            secret_group: 0,
            require_luhn: false,
        },
        DetectionRule {
            id: "SEC-SLACK-TOKEN",
            label: "SLACK_TOKEN",
            category: RuleCategory::Secret,
            regex: Regex::new(r"\bxox[baprs]-[0-9A-Za-z\-]{16,}\b").unwrap(),
            secret_group: 0,
            require_luhn: false,
        },
        DetectionRule {
            id: "SEC-API-KEY",
            label: "API_KEY",
            category: RuleCategory::Secret,
            regex: Regex::new(r"\bsk-(?:live-|test-|proj-)?[A-Za-z0-9_\-]{20,}\b").unwrap(),
            secret_group: 0,
            require_luhn: false,
        },
        DetectionRule {
            id: "SEC-JWT",
            label: "JWT",
            category: RuleCategory::Secret,
            regex: Regex::new(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b").unwrap(),
            secret_group: 0,
            require_luhn: false,
        },
        DetectionRule {
            id: "SEC-BEARER",
            label: "BEARER_TOKEN",
            category: RuleCategory::Secret,
            regex: Regex::new(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{12,}=*)").unwrap(),
            secret_group: 1,
            require_luhn: false,
        },
        DetectionRule {
            id: "SEC-PRIVATE-KEY",
            label: "PRIVATE_KEY",
            category: RuleCategory::Secret,
            regex: Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").unwrap(),
            secret_group: 0,
            require_luhn: false,
        },
        DetectionRule {
            id: "SEC-URI-PASSWORD",
            label: "URI_PASSWORD",
            category: RuleCategory::Secret,
            regex: Regex::new(r"(?i)(?:postgres|postgresql|mysql|mongodb|redis|amqp|https?)://[^:\s/@]+:([^@\s/]+)@").unwrap(),
            secret_group: 1,
            require_luhn: false,
        },
        DetectionRule {
            id: "SEC-KV-SECRET",
            label: "PASSWORD_OR_SECRET",
            category: RuleCategory::Secret,
            regex: Regex::new(r#"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[=:]\s*["']?([^\s;,'"\]]{4,})["']?"#).unwrap(),
            secret_group: 1,
            require_luhn: false,
        },
        DetectionRule {
            id: "PII-CREDIT-CARD",
            label: "CREDIT_CARD",
            category: RuleCategory::Pii,
            regex: Regex::new(r"\b(?:\d[ -]*?){13,19}\b").unwrap(),
            secret_group: 0,
            require_luhn: true,
        },
        DetectionRule {
            id: "PII-SSN",
            label: "SSN",
            category: RuleCategory::Pii,
            regex: Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap(),
            secret_group: 0,
            require_luhn: false,
        },
        DetectionRule {
            id: "PII-EMAIL",
            label: "EMAIL",
            category: RuleCategory::Pii,
            regex: Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b").unwrap(),
            secret_group: 0,
            require_luhn: false,
        },
    ];

    if mask_ipv4 {
        rules.push(DetectionRule {
            id: "PII-IPV4",
            label: "IPV4",
            category: RuleCategory::Pii,
            regex: Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b").unwrap(),
            secret_group: 0,
            require_luhn: false,
        });
    }

    rules
}

/// Validates a candidate card number using the Luhn checksum algorithm
/// to avoid false positives on random 16-digit numeric IDs.
pub fn passes_luhn(candidate: &str) -> bool {
    let digits: Vec<u32> = candidate.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = d;
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum % 10 == 0
}
