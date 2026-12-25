import tempfile
import unittest
from pathlib import Path

from config_diff.analyzer import compare_environments
from config_diff.cli import create_demo_configs, main
from config_diff.parsers import parse_config_text
from config_diff.reporters import render_html


class ConfigDiffTests(unittest.TestCase):
    def test_parsers_handle_env_json_toml_yaml(self) -> None:
        env = parse_config_text("PORT=3000\nDEBUG=true\nHOST='api.local'\n", ".env")
        self.assertEqual(env["PORT"], 3000)
        self.assertIs(env["DEBUG"], True)

        js = parse_config_text('{"db": {"host": "db.internal", "port": 5432}}', ".json")
        self.assertEqual(js["db.port"], 5432)

        tm = parse_config_text('[server]\nport = 8080\ntls = true\n', ".toml")
        self.assertEqual(tm["server.port"], 8080)
        self.assertIs(tm["server.tls"], True)

        ym = parse_config_text("app:\n  name: demo\n  workers: 4\n", ".yaml")
        self.assertEqual(ym["app.name"], "demo")
        self.assertEqual(ym["app.workers"], 4)

    def test_compare_environments_catches_drift_and_prod_security_bugs(self) -> None:
        report = compare_environments(create_demo_configs(), reveal_secrets=False)

        self.assertGreaterEqual(report.critical_findings, 4)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("CD-001", rule_ids)  # missing key in prod
        self.assertIn("CD-002", rule_ids)  # type mismatch PORT str vs int
        self.assertIn("CD-003", rule_ids)  # DEBUG=true in prod
        self.assertIn("CD-004", rule_ids)  # localhost in prod
        self.assertIn("CD-005", rule_ids)  # changeme placeholder secret
        self.assertIn("CD-006", rule_ids)  # dev secret reused in prod

        # Ensure secrets are masked by default
        jwt_row = next(r for r in report.rows if r.key == "JWT_SECRET")
        self.assertNotIn("shared-dev-secret", jwt_row.values["prod"] or "")

        html_out = render_html(report)
        self.assertIn("ConfigDiff Report", html_out)

    def test_cli_demo_fail_on_critical_and_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "diff.html"
            json_path = Path(tmp) / "diff.json"
            code = main(["--demo", "--no-color", "--fail-on-critical", "--html", str(html_path), "--json", str(json_path)])
            self.assertEqual(code, 1)
            self.assertTrue(html_path.exists())
            self.assertTrue(json_path.exists())


if __name__ == "__main__":
    unittest.main()
