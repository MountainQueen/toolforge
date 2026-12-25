# BuildCarbon (`@toolforge/build-carbon`)

Zero-dependency **Go CLI** that estimates CPU/memory resource draw, electricity usage (`Wh` / `kWh`), and **CO2e carbon footprint** of **GitHub Actions** workflows and live historical CI runs, with concrete **Green CI** optimization advice.

## Usage

```bash
# Built-in heavy CI footprint demo
npm run demo:build-carbon

# Estimate carbon footprint of local .github/workflows/
./tools/build-carbon/dist/build-carbon --region eu-west --runs-per-month 400 .

# Measure actual historical runs via GitHub Actions API
./tools/build-carbon/dist/build-carbon --repo owner/repo --region us-east
```
