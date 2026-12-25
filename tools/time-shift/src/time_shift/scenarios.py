from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TimeScenario:
    id: str
    name: str
    iso_utc: str
    faketime_spec: str
    tz: str
    description: str


SCENARIOS: dict[str, TimeScenario] = {
    "leap-day": TimeScenario(
        id="leap-day",
        name="Leap Day (Feb 29)",
        iso_utc="2028-02-29T23:59:55Z",
        faketime_spec="@2028-02-29 23:59:55",
        tz="UTC",
        description="Tests Feb 29 date arithmetic (e.g. naive year+1 crashes on non-leap years).",
    ),
    "y2k38": TimeScenario(
        id="y2k38",
        name="Y2K38 32-bit Epoch Overflow",
        iso_utc="2038-01-19T03:14:10Z",
        faketime_spec="@2038-01-19 03:14:10",
        tz="UTC",
        description="Tests Unix timestamps exceeding signed 32-bit INT_MAX (2147483647).",
    ),
    "dst-spring-forward": TimeScenario(
        id="dst-spring-forward",
        name="DST Spring-Forward Gap",
        iso_utc="2027-03-14T06:59:55Z",
        faketime_spec="@2027-03-14 06:59:55",
        tz="America/New_York",
        description="Tests nonexistent local clock hour (02:00-02:59 skipped in US Eastern).",
    ),
    "month-end-billing": TimeScenario(
        id="month-end-billing",
        name="Month-End Rollover (Jan 31)",
        iso_utc="2027-01-31T23:59:58Z",
        faketime_spec="@2027-01-31 23:59:58",
        tz="UTC",
        description="Tests subscription billing and calendar transitions from Jan 31 into February.",
    ),
    "year-end": TimeScenario(
        id="year-end",
        name="New Year & ISO Week Boundary",
        iso_utc="2026-12-31T23:59:58Z",
        faketime_spec="@2026-12-31 23:59:58",
        tz="UTC",
        description="Tests year rollover, fiscal calendars, and ISO week numbering.",
    ),
    "cert-expiry-future": TimeScenario(
        id="cert-expiry-future",
        name="Far Future (+2 Years Expiry)",
        iso_utc="2028-12-25T12:00:00Z",
        faketime_spec="@2028-12-25 12:00:00",
        tz="UTC",
        description="Tests long-lived token, license, and TLS/JWT expiration handling.",
    ),
}
