import tempfile
import unittest
from pathlib import Path

from dependency_radar.advisories import scan_dependencies, version_matches_range
from dependency_radar.cli import demo_dependencies, main
from dependency_radar.parsers import discover_dependencies
from dependency_radar.reporters import render_html, render_sarif


class DependencyRadarTests(unittest.TestCase):
    def test_version_range_matching(self) -> None:
        self.assertTrue(version_matches_range("4.17.19", "< 4.17.21"))
        self.assertFalse(version_matches_range("4.17.21", "< 4.17.21"))
        self.assertTrue(version_matches_range("2.0.7", ">= 2.0.0, < 2.2.2"))
        self.assertFalse(version_matches_range("2.2.3", ">= 2.0.0, < 2.2.2"))

    def test_multi_ecosystem_manifest_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text('{"dependencies":{"lodash":"^4.17.19"}}', encoding="utf-8")
            (root / "requirements.txt").write_text("urllib3==2.0.7\n", encoding="utf-8")
            (root / "go.mod").write_text("module x\n\nrequire github.com/pkg/errors v0.9.1\n", encoding="utf-8")
            (root / "Cargo.toml").write_text('[dependencies]\nregex = "1.11.0"\n', encoding="utf-8")

            deps = discover_dependencies(root)
            ecos = {d.ecosystem for d in deps}
            self.assertEqual(ecos, {"npm", "pip", "go", "rust"})

    def test_demo_detects_vulns_typosquatting_and_exports_sarif(self) -> None:
        rep = scan_dependencies("demo", demo_dependencies(), use_live_api=False, mode="demo")
        ids = {a.id for a in rep.alerts}
        self.assertIn("GHSA-35jh-r3h4-6jhm", ids)
        self.assertIn("SUP-003", ids)  # expresss typosquatting
        self.assertIn("SUP-001", ids)  # wildcard version

        sarif = render_sarif(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 4)
        self.assertIn("DependencyRadar Report", render_html(rep))

    def test_cli_demo_fail_on_high(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sarif_p = Path(tmp) / "out.sarif"
            code = main(["--demo", "--no-color", "--fail-on", "high", "--sarif", str(sarif_p)])
            self.assertEqual(code, 1)
            self.assertTrue(sarif_p.exists())


if __name__ == "__main__":
    unittest.main()
