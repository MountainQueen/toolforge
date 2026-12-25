# TimeShift (`@toolforge/time-shift`)

A **Python + Docker (`libfaketime`)** time-travel test harness that runs your app or test suite against tricky calendar and clock edge cases: **Leap Day (Feb 29)**, **Y2K38 32-bit epoch overflow**, **DST Spring-Forward gaps**, **Month-End billing rollovers**, **Year-End boundaries**, and **Future Expiry windows**.

## Usage

```bash
# Built-in demo exposing real Leap Day & Y2K38 bugs
npm run demo:time-shift

# Run your test suite across all 6 shifted-clock scenarios
PYTHONPATH=tools/time-shift/src python3 -m time_shift --cmd "python3 my_tests.py" --html ./reports/timeshift.html

# Build & use the included libfaketime Docker image for any language
docker build -f tools/time-shift/Dockerfile.faketime -t toolforge/time-shift:latest tools/time-shift
PYTHONPATH=tools/time-shift/src python3 -m time_shift --docker --cmd "./my-binary"
```
