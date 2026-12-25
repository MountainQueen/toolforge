package carbon_test

import (
	"testing"

	"github.com/MountainQueen/toolforge/tools/build-carbon/internal/carbon"
)

func TestAnalyzeWorkflowContent_CalculatesEnergyAndCO2(t *testing.T) {
	wf := `name: CI
on: [push]
jobs:
  build:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm install
      - run: npm test
`
	jobs, recs := carbon.AnalyzeWorkflowContent("ci.yml", wf, "global", 200)
	if len(jobs) != 1 {
		t.Fatalf("expected 1 job, got %d", len(jobs))
	}
	rep := carbon.BuildReport("workflow-estimate", "ci.yml", "global", 200, jobs, recs)
	if rep.TotalEnergyWhPerRun <= 0 || rep.TotalCO2GramsPerRun <= 0 {
		t.Fatalf("expected positive energy & CO2 estimates")
	}
	if len(rep.Recommendations) < 2 {
		t.Fatalf("expected green CI recommendations, got %d", len(rep.Recommendations))
	}

	// Verify ARM64 runner draws less power than Windows x64 runner
	arm := carbon.ComputeJobCarbon("ci.yml", "arm", "ubuntu-24.04-arm", 1, 10, 445, 100)
	win := carbon.ComputeJobCarbon("ci.yml", "win", "windows-latest", 1, 10, 445, 100)
	if arm.EnergyWhPerRun >= win.EnergyWhPerRun {
		t.Fatalf("expected ARM64 energy (%.2f) < Windows energy (%.2f)", arm.EnergyWhPerRun, win.EnergyWhPerRun)
	}
}
