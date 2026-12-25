import unittest

from time_shift.runner import build_docker_command, render_html, run_demo
from time_shift.scenarios import SCENARIOS


class TimeShiftTests(unittest.TestCase):
    def test_demo_catches_leap_day_and_y2k38_bugs(self) -> None:
        rep = run_demo()
        self.assertEqual(rep.total_scenarios, len(SCENARIOS))
        failed_ids = {r.scenario_id for r in rep.results if not r.passed}
        self.assertIn("leap-day", failed_ids)
        self.assertIn("y2k38", failed_ids)
        self.assertIn("TimeShift Report", render_html(rep))

    def test_docker_command_builder_includes_faketime_and_tz(self) -> None:
        cmd = build_docker_command("my-img:latest", SCENARIOS["dst-spring-forward"], "pytest")
        self.assertIn("FAKETIME=", cmd)
        self.assertIn("America/New_York", cmd)
        self.assertIn("my-img:latest", cmd)


if __name__ == "__main__":
    unittest.main()
