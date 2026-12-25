package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	ToolName    = "@toolforge/docker-slim"
	ToolVersion = "1.0.0"
)

type Finding struct {
	RuleID         string `json:"ruleId"`
	Category       string `json:"category"` // size | cache | security | best-practice
	Severity       string `json:"severity"` // critical | high | medium | low
	Line           int    `json:"line,omitempty"`
	Title          string `json:"title"`
	Detail         string `json:"detail"`
	Recommendation string `json:"recommendation"`
	EstSavingsMB   int    `json:"estimatedSavingsMb,omitempty"`
	ScoreImpact    int    `json:"scoreImpact"`
}

type LayerInfo struct {
	ID             string `json:"id"`
	Command        string `json:"command"`
	SizeBytes      int64  `json:"sizeBytes"`
	FileCount      int    `json:"fileCount,omitempty"`
	WhiteoutCount  int    `json:"whiteoutCount,omitempty"`
	DuplicateBytes int64  `json:"duplicateBytes,omitempty"`
}

type SlimReport struct {
	Tool              string      `json:"tool"`
	Version           string      `json:"version"`
	Mode              string      `json:"mode"` // dockerfile | image-tar | docker-daemon | demo
	Target            string      `json:"target"`
	AnalyzedAtUTC     time.Time   `json:"analyzedAtUtc"`
	Score             int         `json:"score"`
	Grade             string      `json:"grade"`
	StageCount        int         `json:"stageCount,omitempty"`
	TotalImageBytes   int64       `json:"totalImageBytes,omitempty"`
	WastedBytes       int64       `json:"wastedBytes,omitempty"`
	EstSavingsMB      int         `json:"estimatedSavingsMb"`
	Layers            []LayerInfo `json:"layers,omitempty"`
	Findings          []Finding   `json:"findings"`
}

type instruction struct {
	line int
	verb string
	args string
}

var secretEnvRe = regexp.MustCompile(`(?i)\b(PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_TOKEN|PRIVATE_KEY|AWS_SECRET)\s*=\s*\S+`)

func parseDockerfile(content string) []instruction {
	rawLines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var out []instruction

	var buf strings.Builder
	startLine := 0
	for idx, raw := range rawLines {
		trimmed := strings.TrimSpace(raw)
		if buf.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			startLine = idx + 1
		}
		if strings.HasSuffix(trimmed, "\\") {
			buf.WriteString(strings.TrimSuffix(trimmed, "\\"))
			buf.WriteByte(' ')
			continue
		}
		buf.WriteString(trimmed)
		full := strings.TrimSpace(buf.String())
		buf.Reset()
		if full == "" || strings.HasPrefix(full, "#") {
			continue
		}
		fields := strings.Fields(full)
		if len(fields) == 0 {
			continue
		}
		verb := strings.ToUpper(fields[0])
		args := strings.TrimSpace(strings.TrimPrefix(full, fields[0]))
		out = append(out, instruction{line: startLine, verb: verb, args: args})
	}
	return out
}

func AnalyzeDockerfileFile(filePath string) (*SlimReport, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(filePath)
	_, ignoreErr := os.Stat(filepath.Join(dir, ".dockerignore"))
	return AnalyzeDockerfileText(filePath, string(data), ignoreErr == nil, "dockerfile"), nil
}

func AnalyzeDockerfileText(target, content string, hasDockerignore bool, mode string) *SlimReport {
	insts := parseDockerfile(content)
	var findings []Finding

	stageCount := 0
	lastStageHasUser := false
	hasHealthcheck := false
	copiedDepManifest := false
	consecutiveRuns := 0
	aptUpdateSeparate := false
	hasBuildToolchain := false
	finalBaseImage := ""

	for _, ins := range insts {
		switch ins.verb {
		case "FROM":
			stageCount++
			lastStageHasUser = false
			copiedDepManifest = false
			consecutiveRuns = 0
			base := strings.Fields(ins.args)[0]
			if strings.HasPrefix(strings.ToLower(base), "--platform=") && len(strings.Fields(ins.args)) > 1 {
				base = strings.Fields(ins.args)[1]
			}
			finalBaseImage = base
			lowerBase := strings.ToLower(base)

			if lowerBase != "scratch" && (!strings.Contains(lowerBase, ":") || strings.HasSuffix(lowerBase, ":latest")) {
				findings = append(findings, Finding{
					RuleID:         "DS-001",
					Category:       "best-practice",
					Severity:       "medium",
					Line:           ins.line,
					Title:          fmt.Sprintf("Unpinned base image '%s'", base),
					Detail:         "Using `:latest` or omitting a tag breaks reproducible builds and can silently pull bloated or breaking updates.",
					Recommendation: "Pin an explicit version + slim/alpine variant (e.g. `node:22-alpine` or `golang:1.22-alpine`).",
					ScoreImpact:    7,
				})
			}

			if isHeavyBase(lowerBase) {
				hasBuildToolchain = true
				findings = append(findings, Finding{
					RuleID:         "DS-002",
					Category:       "size",
					Severity:       "high",
					Line:           ins.line,
					Title:          fmt.Sprintf("Heavy base image '%s'", base),
					Detail:         "Full Debian/Ubuntu runtime base images typically add 400–900 MB of compilers and unused packages.",
					Recommendation: "Use `-slim`, `-alpine`, or a multi-stage build copying compiled artifacts into `gcr.io/distroless/static` or `alpine`.",
					EstSavingsMB:   350,
					ScoreImpact:    14,
				})
			}

		case "RUN":
			consecutiveRuns++
			if consecutiveRuns == 2 {
				findings = append(findings, Finding{
					RuleID:         "DS-003",
					Category:       "size",
					Severity:       "medium",
					Line:           ins.line,
					Title:          "Multiple consecutive `RUN` layers",
					Detail:         "Chaining related setup commands into one `RUN` reduces layer count and prevents deleted temporary files from remaining in lower layers.",
					Recommendation: "Combine consecutive setup `RUN` commands with `&&` and clean caches in the same layer.",
					EstSavingsMB:   40,
					ScoreImpact:    6,
				})
			}

			lower := strings.ToLower(ins.args)
			if strings.Contains(lower, "apt-get update") && !strings.Contains(lower, "apt-get install") {
				aptUpdateSeparate = true
				findings = append(findings, Finding{
					RuleID:         "DS-004",
					Category:       "cache",
					Severity:       "medium",
					Line:           ins.line,
					Title:          "`apt-get update` separated from `apt-get install`",
					Detail:         "A standalone `RUN apt-get update` gets cached indefinitely and causes stale package index failures.",
					Recommendation: "Run `apt-get update && apt-get install -y --no-install-recommends ... && rm -rf /var/lib/apt/lists/*` in a single RUN.",
					ScoreImpact:    7,
				})
			}
			if strings.Contains(lower, "apt-get install") {
				if !strings.Contains(lower, "--no-install-recommends") {
					findings = append(findings, Finding{
						RuleID:         "DS-005",
						Category:       "size",
						Severity:       "medium",
						Line:           ins.line,
						Title:          "`apt-get install` missing `--no-install-recommends`",
						Detail:         "Installing recommended Debian packages often pulls in docs, fonts, and extra libraries.",
						Recommendation: "Add `--no-install-recommends` to `apt-get install`.",
						EstSavingsMB:   60,
						ScoreImpact:    6,
					})
				}
				if !strings.Contains(lower, "/var/lib/apt/lists") && !aptUpdateSeparate {
					findings = append(findings, Finding{
						RuleID:         "DS-006",
						Category:       "size",
						Severity:       "medium",
						Line:           ins.line,
						Title:          "APT package cache not cleaned in same layer",
						Detail:         "`/var/lib/apt/lists/*` remains baked into the image layer.",
						Recommendation: "Append `&& rm -rf /var/lib/apt/lists/*` at the end of the `RUN` instruction.",
						EstSavingsMB:   35,
						ScoreImpact:    6,
					})
				}
			}
			if strings.Contains(lower, "pip install") && !strings.Contains(lower, "--no-cache-dir") {
				findings = append(findings, Finding{
					RuleID:         "DS-007",
					Category:       "size",
					Severity:       "low",
					Line:           ins.line,
					Title:          "`pip install` without `--no-cache-dir`",
					Detail:         "Downloaded wheels stay inside `/root/.cache/pip` in the image layer.",
					Recommendation: "Use `pip install --no-cache-dir -r requirements.txt`.",
					EstSavingsMB:   50,
					ScoreImpact:    4,
				})
			}
			if strings.Contains(lower, "go build") || strings.Contains(lower, "cargo build") || strings.Contains(lower, "npm run build") || strings.Contains(lower, "dotnet publish") {
				hasBuildToolchain = true
			}

		case "COPY":
			consecutiveRuns = 0
			lower := strings.ToLower(ins.args)
			if strings.Contains(lower, "package.json") || strings.Contains(lower, "package*.json") || strings.Contains(lower, "go.mod") || strings.Contains(lower, "requirements.txt") || strings.Contains(lower, "cargo.toml") || strings.Contains(lower, ".csproj") {
				copiedDepManifest = true
			} else if (strings.HasPrefix(lower, ". ") || strings.HasPrefix(lower, "./ ")) && !copiedDepManifest && !strings.Contains(lower, "--from=") {
				findings = append(findings, Finding{
					RuleID:         "DS-008",
					Category:       "cache",
					Severity:       "medium",
					Line:           ins.line,
					Title:          "`COPY . .` before copying dependency manifest",
					Detail:         "Copying the entire source tree before installing dependencies invalidates the Docker layer cache on every code edit.",
					Recommendation: "Copy `package.json`/`go.mod`/`requirements.txt` first, run dependency install, then `COPY . .`.",
					ScoreImpact:    8,
				})
			}

		case "ADD":
			consecutiveRuns = 0
			if !strings.Contains(strings.ToLower(ins.args), "http://") && !strings.Contains(strings.ToLower(ins.args), "https://") && !strings.Contains(strings.ToLower(ins.args), ".tar") {
				findings = append(findings, Finding{
					RuleID:         "DS-009",
					Category:       "best-practice",
					Severity:       "low",
					Line:           ins.line,
					Title:          "Use `COPY` instead of `ADD` for local files",
					Detail:         "`ADD` has implicit archive extraction behavior; `COPY` is explicit and predictable.",
					Recommendation: "Replace `ADD` with `COPY` unless extracting a local tarball intentionally.",
					ScoreImpact:    3,
				})
			}

		case "USER":
			consecutiveRuns = 0
			user := strings.TrimSpace(strings.ToLower(ins.args))
			if user != "root" && user != "0" {
				lastStageHasUser = true
			}

		case "ENV", "ARG":
			consecutiveRuns = 0
			if secretEnvRe.MatchString(ins.args) {
				findings = append(findings, Finding{
					RuleID:         "DS-010",
					Category:       "security",
					Severity:       "critical",
					Line:           ins.line,
					Title:          fmt.Sprintf("Potential hardcoded secret in `%s`", ins.verb),
					Detail:         "Secrets set in `ENV` or `ARG` persist in image metadata and `docker history`.",
					Recommendation: "Use BuildKit `--mount=type=secret` during build or pass secrets via runtime env/secret managers.",
					ScoreImpact:    22,
				})
			}

		case "HEALTHCHECK":
			consecutiveRuns = 0
			hasHealthcheck = true

		default:
			consecutiveRuns = 0
		}
	}

	if stageCount == 1 && hasBuildToolchain && !strings.Contains(strings.ToLower(finalBaseImage), "distroless") && strings.ToLower(finalBaseImage) != "scratch" {
		findings = append(findings, Finding{
			RuleID:         "DS-011",
			Category:       "size",
			Severity:       "high",
			Title:          "Single-stage build ships compiler/build toolchain in final image",
			Detail:         "Build commands run in the same single stage that becomes the production runtime image.",
			Recommendation: "Adopt a multi-stage Dockerfile (`FROM ... AS builder` → `FROM alpine` / `distroless` + `COPY --from=builder`).",
			EstSavingsMB:   280,
			ScoreImpact:    14,
		})
	}

	if stageCount > 0 && !lastStageHasUser && strings.ToLower(finalBaseImage) != "scratch" {
		findings = append(findings, Finding{
			RuleID:         "DS-012",
			Category:       "security",
			Severity:       "high",
			Title:          "Final container stage runs as `root` (missing `USER`)",
			Detail:         "Running processes as UID 0 increases blast radius on container escape or RCE.",
			Recommendation: "Create and switch to a non-root user (`USER nonroot` or `USER 10001:10001`).",
			ScoreImpact:    12,
		})
	}

	if !hasDockerignore {
		findings = append(findings, Finding{
			RuleID:         "DS-013",
			Category:       "size",
			Severity:       "low",
			Title:          "Missing `.dockerignore` file",
			Detail:         "Without `.dockerignore`, `.git/`, `node_modules/`, and build artifacts bloat the build context and can leak into images.",
			Recommendation: "Add a `.dockerignore` excluding `.git`, `node_modules`, `dist`, `*.log`, and `.env`.",
			EstSavingsMB:   80,
			ScoreImpact:    4,
		})
	}

	if !hasHealthcheck && stageCount > 0 && strings.ToLower(finalBaseImage) != "scratch" {
		findings = append(findings, Finding{
			RuleID:         "DS-014",
			Category:       "best-practice",
			Severity:       "low",
			Title:          "No `HEALTHCHECK` instruction declared",
			Detail:         "Container orchestrators and Docker Desktop cannot detect unhealthy app processes automatically.",
			Recommendation: "Add a lightweight `HEALTHCHECK` probing your app's `/healthz` endpoint.",
			ScoreImpact:    2,
		})
	}

	return finalizeReport(mode, target, stageCount, 0, 0, nil, findings)
}

func isHeavyBase(lowerBase string) bool {
	if strings.Contains(lowerBase, "alpine") || strings.Contains(lowerBase, "slim") || strings.Contains(lowerBase, "distroless") || lowerBase == "scratch" {
		return false
	}
	heavyPrefixes := []string{"node:", "python:", "golang:", "rust:", "openjdk:", "maven:", "mcr.microsoft.com/dotnet/sdk:"}
	for _, p := range heavyPrefixes {
		if strings.HasPrefix(lowerBase, p) {
			return true
		}
	}
	return lowerBase == "node" || lowerBase == "python" || lowerBase == "golang" || lowerBase == "ubuntu" || strings.HasPrefix(lowerBase, "ubuntu:")
}

func finalizeReport(
	mode, target string,
	stageCount int,
	totalBytes, wastedBytes int64,
	layers []LayerInfo,
	findings []Finding,
) *SlimReport {
	score := 100
	estMB := int(wastedBytes / (1024 * 1024))
	for _, f := range findings {
		score -= f.ScoreImpact
		estMB += f.EstSavingsMB
	}
	if score < 0 {
		score = 0
	}

	return &SlimReport{
		Tool:            ToolName,
		Version:         ToolVersion,
		Mode:            mode,
		Target:          target,
		AnalyzedAtUTC:   time.Now().UTC(),
		Score:           score,
		Grade:           scoreToGrade(score),
		StageCount:      stageCount,
		TotalImageBytes: totalBytes,
		WastedBytes:     wastedBytes,
		EstSavingsMB:    estMB,
		Layers:          layers,
		Findings:        findings,
	}
}

func scoreToGrade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 65:
		return "C"
	case score >= 50:
		return "D"
	default:
		return "F"
	}
}
