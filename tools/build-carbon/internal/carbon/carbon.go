package carbon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	ToolName    = "@toolforge/build-carbon"
	ToolVersion = "1.0.0"
	DefaultPUE  = 1.18 // Hyperscale data center Power Usage Effectiveness
)

type RunnerProfile struct {
	Label      string  `json:"label"`
	VCPUs      int     `json:"vcpus"`
	MemoryGB   int     `json:"memoryGb"`
	WattsAvg   float64 `json:"wattsAvg"` // Estimated server share draw under CI load
}

// Grid carbon intensity (gCO2e per kWh) by region
var RegionCarbonIntensity = map[string]float64{
	"global":   445.0,
	"us-east":  379.0,
	"us-west":  210.0,
	"eu-west":  255.0,
	"eu-north": 48.0,
	"ap-south": 630.0,
}

func RunnerProfileFor(runsOn string) RunnerProfile {
	low := strings.ToLower(strings.TrimSpace(runsOn))
	switch {
	case strings.Contains(low, "macos") && strings.Contains(low, "large"):
		return RunnerProfile{Label: runsOn, VCPUs: 12, MemoryGB: 30, WattsAvg: 48}
	case strings.Contains(low, "macos"):
		return RunnerProfile{Label: runsOn, VCPUs: 4, MemoryGB: 14, WattsAvg: 24}
	case strings.Contains(low, "windows"):
		return RunnerProfile{Label: runsOn, VCPUs: 4, MemoryGB: 16, WattsAvg: 42}
	case strings.Contains(low, "arm64") || strings.Contains(low, "ubuntu-24.04-arm"):
		return RunnerProfile{Label: runsOn, VCPUs: 4, MemoryGB: 16, WattsAvg: 20}
	case strings.Contains(low, "16-core"):
		return RunnerProfile{Label: runsOn, VCPUs: 16, MemoryGB: 64, WattsAvg: 115}
	case strings.Contains(low, "8-core"):
		return RunnerProfile{Label: runsOn, VCPUs: 8, MemoryGB: 32, WattsAvg: 65}
	default:
		return RunnerProfile{Label: runsOn, VCPUs: 4, MemoryGB: 16, WattsAvg: 34}
	}
}

type JobCarbonEstimate struct {
	WorkflowFile     string        `json:"workflowFile"`
	JobName          string        `json:"jobName"`
	Runner           RunnerProfile `json:"runner"`
	MatrixMultiplier int           `json:"matrixMultiplier"`
	EstMinutesPerRun float64       `json:"estimatedMinutesPerRun"`
	EnergyWhPerRun   float64       `json:"energyWhPerRun"`
	CO2GramsPerRun   float64       `json:"co2GramsPerRun"`
	MonthlyCO2Kg     float64       `json:"monthlyCo2Kg"`
}

type CarbonReport struct {
	Tool                 string              `json:"tool"`
	Version              string              `json:"version"`
	Mode                 string              `json:"mode"` // workflow-estimate | github-runs | demo
	Target               string              `json:"target"`
	Region               string              `json:"region"`
	GridIntensityGPerKWh float64             `json:"gridIntensityGPerKwh"`
	RunsPerMonthAssumed  int                 `json:"runsPerMonthAssumed"`
	GeneratedAtUTC       time.Time           `json:"generatedAtUtc"`
	TotalMinutesPerRun   float64             `json:"totalMinutesPerRun"`
	TotalEnergyWhPerRun  float64             `json:"totalEnergyWhPerRun"`
	TotalCO2GramsPerRun  float64             `json:"totalCo2GramsPerRun"`
	MonthlyEnergyKWh     float64             `json:"monthlyEnergyKwh"`
	MonthlyCO2Kg         float64             `json:"monthlyCo2Kg"`
	SmartphoneChargesEq  float64             `json:"monthlySmartphoneChargesEq"`
	Jobs                 []JobCarbonEstimate `json:"jobs"`
	Recommendations      []string            `json:"recommendations"`
}

func ComputeJobCarbon(workflowFile, jobName, runsOn string, matrixMult int, minutes float64, gridIntensity float64, runsPerMonth int) JobCarbonEstimate {
	if matrixMult < 1 {
		matrixMult = 1
	}
	prof := RunnerProfileFor(runsOn)
	totalMin := minutes * float64(matrixMult)
	energyWh := (prof.WattsAvg * (totalMin / 60.0)) * DefaultPUE
	co2Grams := (energyWh / 1000.0) * gridIntensity
	monthlyKg := (co2Grams * float64(runsPerMonth)) / 1000.0
	return JobCarbonEstimate{
		WorkflowFile:     workflowFile,
		JobName:          jobName,
		Runner:           prof,
		MatrixMultiplier: matrixMult,
		EstMinutesPerRun: totalMin,
		EnergyWhPerRun:   round2(energyWh),
		CO2GramsPerRun:   round2(co2Grams),
		MonthlyCO2Kg:     round3(monthlyKg),
	}
}

var runsOnRe = regexp.MustCompile(`(?i)^\s*runs-on\s*:\s*(.+)$`)
var jobHeaderRe = regexp.MustCompile(`^  ([A-Za-z0-9_\-]+):\s*$`)

func AnalyzeWorkflowContent(filePath, content, region string, runsPerMonth int) ([]JobCarbonEstimate, []string) {
	intensity := RegionCarbonIntensity[region]
	if intensity == 0 {
		intensity = RegionCarbonIntensity["global"]
	}

	hasConcurrency := strings.Contains(content, "concurrency:") && strings.Contains(content, "cancel-in-progress")
	hasCache := strings.Contains(content, "cache:") || strings.Contains(content, "actions/cache")
	hasMatrix := strings.Contains(content, "matrix:")

	var recs []string
	if !hasConcurrency {
		recs = append(recs, "Add `concurrency: { cancel-in-progress: true }` to avoid wasting energy on superseded PR builds.")
	}
	if !hasCache {
		recs = append(recs, "Enable dependency caching (`cache: npm/pip/go` or `actions/cache`) to cut build duration & energy by 25–45%.")
	}

	var jobs []JobCarbonEstimate
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	inJobs := false
	curJob := ""
	curRunner := "ubuntu-latest"
	curSteps := 0
	curHasWindows := false

	flushJob := func() {
		if curJob == "" {
			return
		}
		estMin := 2.0 + float64(curSteps)*0.9
		if !hasCache {
			estMin *= 1.35
		}
		mult := 1
		if hasMatrix {
			mult = 3
		}
		jobs = append(jobs, ComputeJobCarbon(filePath, curJob, curRunner, mult, estMin, intensity, runsPerMonth))
		if curHasWindows {
			recs = append(recs, fmt.Sprintf("Job '%s' uses Windows runner — consider Linux ARM64 (`ubuntu-24.04-arm`) for cross-platform builds (~40%% lower power draw).", curJob))
		}
	}

	for _, raw := range lines {
		if strings.TrimSpace(raw) == "jobs:" {
			inJobs = true
			continue
		}
		if !inJobs {
			continue
		}
		if m := jobHeaderRe.FindStringSubmatch(raw); m != nil {
			flushJob()
			curJob = m[1]
			curRunner = "ubuntu-latest"
			curSteps = 0
			curHasWindows = false
			continue
		}
		if m := runsOnRe.FindStringSubmatch(raw); m != nil {
			curRunner = strings.Trim(strings.TrimSpace(m[1]), `"'`)
			if strings.Contains(strings.ToLower(curRunner), "windows") {
				curHasWindows = true
			}
		}
		if strings.HasPrefix(strings.TrimSpace(raw), "- ") {
			curSteps++
		}
	}
	flushJob()

	return jobs, dedupeStrings(recs)
}

func AnalyzeWorkflowDirOrFile(target, region string, runsPerMonth int) (*CarbonReport, error) {
	abs, err := filepath.Abs(target)
	if err != nil {
		return nil, err
	}
	stat, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}

	var files []string
	if !stat.IsDir() {
		files = []string{abs}
	} else {
		searchDir := abs
		ghDir := filepath.Join(abs, ".github", "workflows")
		if _, err := os.Stat(ghDir); err == nil {
			searchDir = ghDir
		}
		entries, err := os.ReadDir(searchDir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if !e.IsDir() && (strings.HasSuffix(e.Name(), ".yml") || strings.HasSuffix(e.Name(), ".yaml")) {
				files = append(files, filepath.Join(searchDir, e.Name()))
			}
		}
	}

	var allJobs []JobCarbonEstimate
	var allRecs []string
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		jobs, recs := AnalyzeWorkflowContent(f, string(data), region, runsPerMonth)
		allJobs = append(allJobs, jobs...)
		allRecs = append(allRecs, recs...)
	}

	return BuildReport("workflow-estimate", target, region, runsPerMonth, allJobs, dedupeStrings(allRecs)), nil
}

// FetchGitHubActionsRuns queries live GitHub Actions workflow runs for `owner/repo`
// and computes actual historical energy & CO2e footprint.
func FetchGitHubActionsRuns(repo, region, token string) (*CarbonReport, error) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/actions/runs?per_page=30", repo)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ToolForge-BuildCarbon/"+ToolVersion)
	if token == "" {
		token = os.Getenv("GITHUB_TOKEN")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("GitHub API returned HTTP %d for %s", resp.StatusCode, repo)
	}

	var payload struct {
		WorkflowRuns []struct {
			Name       string    `json:"name"`
			Conclusion string    `json:"conclusion"`
			CreatedAt  time.Time `json:"created_at"`
			UpdatedAt  time.Time `json:"updated_at"`
		} `json:"workflow_runs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}

	intensity := RegionCarbonIntensity[region]
	if intensity == 0 {
		intensity = RegionCarbonIntensity["global"]
	}

	var jobs []JobCarbonEstimate
	failedCount := 0
	for _, run := range payload.WorkflowRuns {
		mins := run.UpdatedAt.Sub(run.CreatedAt).Minutes()
		if mins <= 0 || mins > 180 {
			mins = 3.0
		}
		if run.Conclusion == "failure" || run.Conclusion == "cancelled" {
			failedCount++
		}
		jobs = append(jobs, ComputeJobCarbon(repo, run.Name, "ubuntu-latest", 1, mins, intensity, 1))
	}

	var recs []string
	if len(payload.WorkflowRuns) > 0 && failedCount*3 >= len(payload.WorkflowRuns) {
		recs = append(recs, fmt.Sprintf("%d/%d recent CI runs failed or were cancelled — add fast local pre-commit checks & cancel-in-progress to cut wasted compute.", failedCount, len(payload.WorkflowRuns)))
	}

	return BuildReport("github-runs", repo, region, 1, jobs, recs), nil
}

func BuildReport(mode, target, region string, runsPerMonth int, jobs []JobCarbonEstimate, recs []string) *CarbonReport {
	intensity := RegionCarbonIntensity[region]
	if intensity == 0 {
		region = "global"
		intensity = RegionCarbonIntensity["global"]
	}
	var totMin, totWh, totG float64
	for _, j := range jobs {
		totMin += j.EstMinutesPerRun
		totWh += j.EnergyWhPerRun
		totG += j.CO2GramsPerRun
	}
	monthlyKWh := (totWh * float64(runsPerMonth)) / 1000.0
	monthlyCO2Kg := (totG * float64(runsPerMonth)) / 1000.0
	// Average smartphone full charge ≈ 12 Wh (0.012 kWh)
	phoneCharges := monthlyKWh / 0.012

	return &CarbonReport{
		Tool:                 ToolName,
		Version:              ToolVersion,
		Mode:                 mode,
		Target:               target,
		Region:               region,
		GridIntensityGPerKWh: intensity,
		RunsPerMonthAssumed:  runsPerMonth,
		GeneratedAtUTC:       time.Now().UTC(),
		TotalMinutesPerRun:   round2(totMin),
		TotalEnergyWhPerRun:  round2(totWh),
		TotalCO2GramsPerRun:  round2(totG),
		MonthlyEnergyKWh:     round3(monthlyKWh),
		MonthlyCO2Kg:         round3(monthlyCO2Kg),
		SmartphoneChargesEq:  round2(phoneCharges),
		Jobs:                 jobs,
		Recommendations:      recs,
	}
}

func round2(v float64) float64 { return float64(int(v*100+0.5)) / 100 }
func round3(v float64) float64 { return float64(int(v*1000+0.5)) / 1000 }

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
