use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::rules::{default_rules, passes_luhn, DetectionRule, RuleCategory};

pub const TOOL_NAME: &str = "@toolforge/log-sanitizer";
pub const TOOL_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub rule_id: String,
    pub label: String,
    pub category: RuleCategory,
    pub masked_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizeOptions {
    pub hash_pseudonymize: bool,
    pub mask_ipv4: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub files_scanned: usize,
    pub lines_scanned: usize,
    pub total_findings: usize,
    pub secrets_count: usize,
    pub pii_count: usize,
    pub counts_by_rule: BTreeMap<String, usize>,
    pub findings: Vec<Finding>,
}

pub struct SanitizeOutcome {
    pub sanitized_text: String,
    pub findings: Vec<Finding>,
    pub lines_scanned: usize,
}

fn fnv1a_short_hash(value: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in value.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{:08x}", (hash & 0xffff_ffff) as u32)
}

fn mask_preview(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 6 {
        "••••••".into()
    } else {
        let head: String = chars[..2].iter().collect();
        let tail: String = chars[chars.len() - 2..].iter().collect();
        format!("{head}••••{tail}")
    }
}

fn make_replacement(label: &str, raw: &str, hash_mode: bool) -> String {
    if hash_mode {
        format!("[{label}:#{}]", fnv1a_short_hash(raw))
    } else {
        format!("[REDACTED:{label}]")
    }
}

pub fn sanitize_line(
    file: &str,
    line_num: usize,
    line: &str,
    rules: &[DetectionRule],
    opts: &SanitizeOptions,
) -> (String, Vec<Finding>) {
    let mut current = line.to_string();
    let mut findings = Vec::new();

    for rule in rules {
        // Collect byte spans to replace from right to left so offsets stay valid
        let mut replacements: Vec<(usize, usize, String, String)> = Vec::new();
        for caps in rule.regex.captures_iter(&current) {
            let Some(m) = caps.get(rule.secret_group) else {
                continue;
            };
            let raw = m.as_str();
            if raw.starts_with("[REDACTED:") || (raw.starts_with('[') && raw.contains(":#")) {
                continue;
            }
            if rule.require_luhn && !passes_luhn(raw) {
                continue;
            }
            let repl = make_replacement(rule.label, raw, opts.hash_pseudonymize);
            replacements.push((m.start(), m.end(), repl, raw.to_string()));
        }

        if replacements.is_empty() {
            continue;
        }

        for &(_, _, _, ref raw) in &replacements {
            findings.push(Finding {
                file: file.to_string(),
                line: line_num,
                rule_id: rule.id.to_string(),
                label: rule.label.to_string(),
                category: rule.category,
                masked_preview: mask_preview(raw),
            });
        }

        for (start, end, repl, _) in replacements.into_iter().rev() {
            current.replace_range(start..end, &repl);
        }
    }

    (current, findings)
}

pub fn sanitize_text(file: &str, text: &str, opts: &SanitizeOptions) -> SanitizeOutcome {
    let rules = default_rules(opts.mask_ipv4);
    let mut out_lines = Vec::new();
    let mut all_findings = Vec::new();
    let mut lines_scanned = 0usize;

    for (idx, line) in text.lines().enumerate() {
        lines_scanned += 1;
        let (clean, mut f) = sanitize_line(file, idx + 1, line, &rules, opts);
        out_lines.push(clean);
        all_findings.append(&mut f);
    }

    let mut sanitized_text = out_lines.join("\n");
    if text.ends_with('\n') {
        sanitized_text.push('\n');
    }

    SanitizeOutcome {
        sanitized_text,
        findings: all_findings,
        lines_scanned,
    }
}

pub fn build_report(files_scanned: usize, lines_scanned: usize, findings: Vec<Finding>) -> ScanReport {
    let mut counts_by_rule = BTreeMap::new();
    let mut secrets_count = 0usize;
    let mut pii_count = 0usize;

    for f in &findings {
        *counts_by_rule.entry(f.rule_id.clone()).or_insert(0) += 1;
        match f.category {
            RuleCategory::Secret => secrets_count += 1,
            RuleCategory::Pii => pii_count += 1,
        }
    }

    ScanReport {
        tool: TOOL_NAME.into(),
        version: TOOL_VERSION.into(),
        files_scanned,
        lines_scanned,
        total_findings: findings.len(),
        secrets_count,
        pii_count,
        counts_by_rule,
        findings,
    }
}
