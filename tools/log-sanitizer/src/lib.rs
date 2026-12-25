pub mod report;
pub mod rules;
pub mod sanitizer;

#[cfg(test)]
mod tests {
    use crate::rules::passes_luhn;
    use crate::sanitizer::{build_report, sanitize_text, SanitizeOptions};

    #[test]
    fn luhn_distinguishes_valid_card_from_random_digits() {
        assert!(passes_luhn("4532-0151-1283-0366"));
        assert!(!passes_luhn("4532-0151-1283-0367"));
        assert!(!passes_luhn("123456"));
    }

    #[test]
    fn sanitizes_secrets_and_pii_while_preserving_safe_log_context() {
        let log = "\
2026-12-25 INFO user=alice@example.com connected from 10.0.4.12
2026-12-25 WARN Authorization: Bearer SuperSecretBearerToken998877
2026-12-25 ERR  db=postgres://admin:ProdPass123!@db.internal:5432/app
2026-12-25 ERR  aws=AKIAIOSFODNN7EXAMPLE gh=ghp_abcdefghijklmnopqrstuvwxyz1234
2026-12-25 INFO card=4532-0151-1283-0366 order_id=1111222233334445
";

        let opts = SanitizeOptions {
            hash_pseudonymize: false,
            mask_ipv4: true,
        };
        let out = sanitize_text("app.log", log, &opts);

        assert!(!out.sanitized_text.contains("alice@example.com"));
        assert!(!out.sanitized_text.contains("SuperSecretBearerToken998877"));
        assert!(!out.sanitized_text.contains("ProdPass123!"));
        assert!(!out.sanitized_text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!out.sanitized_text.contains("ghp_abcdefghijklmnopqrstuvwxyz1234"));
        assert!(!out.sanitized_text.contains("4532-0151-1283-0366"));
        assert!(!out.sanitized_text.contains("10.0.4.12"));
        // Non-Luhn 16-digit order ID must NOT be false-positived!
        assert!(out.sanitized_text.contains("order_id=1111222233334445"));

        let rep = build_report(1, out.lines_scanned, out.findings);
        assert!(rep.secrets_count >= 4);
        assert!(rep.pii_count >= 3);
    }

    #[test]
    fn hash_pseudonymize_produces_consistent_tokens() {
        let opts = SanitizeOptions {
            hash_pseudonymize: true,
            mask_ipv4: false,
        };
        let out = sanitize_text("a.log", "email=bob@acme.io\nretry email=bob@acme.io\n", &opts);
        let lines: Vec<&str> = out.sanitized_text.lines().collect();
        let tok1 = lines[0].split('=').nth(1).unwrap();
        let tok2 = lines[1].split('=').nth(1).unwrap();
        assert_eq!(tok1, tok2);
        assert!(tok1.starts_with("[EMAIL:#"));
    }
}
