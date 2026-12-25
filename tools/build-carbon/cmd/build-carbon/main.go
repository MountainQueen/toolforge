package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/MountainQueen/toolforge/tools/build-carbon/internal/carbon"
)

const demoWorkflow = `name: Heavy Monorepo CI
on: [push, pull_request]
jobs:
  build-linux:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        node: [18, 20, 22]
    steps:
      - uses: actions/checkout@v4
      - run: npm install
      - run: npm run build
      - run: npm test
  build-windows:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - run: dotnet build
      - run: dotnet test
`

func main() {
	var (
		region       = flag.String("region", "global", "Grid region: global | us-east | us-west | eu-west | eu-north | ap-south")
		runsPerMonth = flag.Int("runs-per-month", 250, "Estimated monthly CI runs for projection")
		repo         = flag.String("repo", "", "Fetch live GitHub Actions runs for owner/repo")
		token        = flag.String("token", "", "Optional GitHub token")
		jsonOut      = flag.String("json", "", "Write JSON report")
		demo         = flag.Bool("demo", false, "Run built-in CI carbon footprint demo")
		showVer      = flag.Bool("version", false, "Print version")
	)
	flag.Parse()

	if *showVer {
		fmt.Println(carbon.ToolVersion)
		return
	}

	var rep *carbon.CarbonReport
	var err error

	if *demo {
		jobs, recs := carbon.AnalyzeWorkflowContent("demo/heavy-ci.yml", demoWorkflow, *region, *runsPerMonth)
		rep = carbon.BuildReport("demo", "demo/heavy-ci.yml", *region, *runsPerMonth, jobs, recs)
	} else if *repo != "" {
		rep, err = carbon.FetchGitHubActionsRuns(*repo, *region, *token)
	} else {
		target := "."
		if flag.NArg() > 0 {
			target = flag.Arg(0)
		}
		rep, err = carbon.AnalyzeWorkflowDirOrFile(target, *region, *runsPerMonth)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "[build-carbon] Error: %v\n", err)
		os.Exit(1)
	}

	printConsole(rep)
	if *jsonOut != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		_ = os.WriteFile(*jsonOut, b, 0o644)
		fmt.Fprintf(os.Stderr, "  [build-carbon] JSON report saved to %s\n", *jsonOut)
	}
}

func printConsole(r *carbon.CarbonReport) {
	fmt.Println("\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Printf("  BuildCarbon v%s (%s · region=%s · %.0f gCO2e/kWh)\n", r.Version, r.Mode, r.Region, r.GridIntensityGPerKWh)
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Printf("  Target        : %s\n", r.Target)
	fmt.Printf("  Per CI Run    : %.1f runner-min  |  %.2f Wh  |  %.2f g CO2e\n", r.TotalMinutesPerRun, r.TotalEnergyWhPerRun, r.TotalCO2GramsPerRun)
	fmt.Printf("  Monthly (%d) : %.3f kWh  |  %.3f kg CO2e  (~%.0f smartphone charges)\n\n", r.RunsPerMonthAssumed, r.MonthlyEnergyKWh, r.MonthlyCO2Kg, r.SmartphoneChargesEq)

	for _, j := range r.Jobs {
		fmt.Printf("  • %-18s [%s x%d]  %.1f min  %.2f Wh  %.2f gCO2e/run\n",
			j.JobName, j.Runner.Label, j.MatrixMultiplier, j.EstMinutesPerRun, j.EnergyWhPerRun, j.CO2GramsPerRun)
	}

	if len(r.Recommendations) > 0 {
		fmt.Println("\n  Green CI Recommendations:")
		for _, rec := range r.Recommendations {
			fmt.Printf("    • %s\n", rec)
		}
	}
	fmt.Println("\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
}
