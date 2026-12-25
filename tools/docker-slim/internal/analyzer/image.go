package analyzer

import (
	"archive/tar"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"strings"
)

type dockerSaveManifest struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

// AnalyzeImageTar inspects an offline `docker save` .tar archive:
// measures every layer, tracks files overwritten or deleted (.wh.*) in upper layers,
// and quantifies exact wasted bytes across layers.
func AnalyzeImageTar(tarPath string) (*SlimReport, error) {
	f, err := os.Open(tarPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Read manifest.json & buffer layer tar offsets/contents
	tr := tar.NewReader(f)
	var manifestBytes []byte
	layerBlobs := map[string][]byte{}

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading image tar: %w", err)
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		if name == "manifest.json" {
			manifestBytes, err = io.ReadAll(tr)
			if err != nil {
				return nil, err
			}
		} else if strings.HasSuffix(name, ".tar") || strings.Contains(name, "blobs/") {
			b, err := io.ReadAll(tr)
			if err != nil {
				return nil, err
			}
			layerBlobs[name] = b
		}
	}

	if len(manifestBytes) == 0 {
		return nil, fmt.Errorf("manifest.json not found in %s (expected `docker save` archive)", tarPath)
	}

	var manifests []dockerSaveManifest
	if err := json.Unmarshal(manifestBytes, &manifests); err != nil || len(manifests) == 0 {
		return nil, fmt.Errorf("invalid manifest.json in %s", tarPath)
	}

	m := manifests[0]
	seenFiles := map[string]int64{} // file path -> previous size in lower layer
	var layers []LayerInfo
	var totalBytes int64
	var wastedBytes int64
	totalWhiteouts := 0

	for idx, layerName := range m.Layers {
		cleanName := strings.TrimPrefix(layerName, "./")
		blob, ok := layerBlobs[cleanName]
		if !ok {
			continue
		}

		ltr := tar.NewReader(strings.NewReader(string(blob)))
		var layerSize int64
		var layerDup int64
		fileCount := 0
		whiteouts := 0

		for {
			lhdr, err := ltr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				break
			}
			p := path.Clean(strings.TrimPrefix(lhdr.Name, "./"))
			base := path.Base(p)
			if strings.HasPrefix(base, ".wh.") {
				whiteouts++
				totalWhiteouts++
				deletedPath := path.Join(path.Dir(p), strings.TrimPrefix(base, ".wh."))
				if prevSize, exists := seenFiles[deletedPath]; exists {
					wastedBytes += prevSize
					layerDup += prevSize
					delete(seenFiles, deletedPath)
				}
				continue
			}

			if lhdr.Typeflag == tar.TypeReg {
				fileCount++
				layerSize += lhdr.Size
				if prevSize, exists := seenFiles[p]; exists {
					// Overwritten file in upper layer means lower layer bytes are wasted
					wastedBytes += prevSize
					layerDup += prevSize
				}
				seenFiles[p] = lhdr.Size
			}
		}

		totalBytes += layerSize
		shortID := cleanName
		if len(shortID) > 24 {
			shortID = shortID[:24]
		}
		layers = append(layers, LayerInfo{
			ID:             fmt.Sprintf("layer-%d (%s)", idx+1, shortID),
			Command:        cleanName,
			SizeBytes:      layerSize,
			FileCount:      fileCount,
			WhiteoutCount:  whiteouts,
			DuplicateBytes: layerDup,
		})
	}

	var findings []Finding
	if wastedBytes > 0 {
		pct := 0.0
		if totalBytes > 0 {
			pct = float64(wastedBytes) / float64(totalBytes) * 100.0
		}
		sev := "medium"
		impact := 10
		if pct >= 20 {
			sev = "high"
			impact = 18
		}
		findings = append(findings, Finding{
			RuleID:         "IMG-001",
			Category:       "size",
			Severity:       sev,
			Title:          fmt.Sprintf("Wasted bytes across layers (%.1f%% of image)", pct),
			Detail:         fmt.Sprintf("%d bytes were overwritten or deleted via %d whiteout(s) in upper layers.", wastedBytes, totalWhiteouts),
			Recommendation: "Delete temporary build artifacts in the same `RUN` layer or use a multi-stage build.",
			ScoreImpact:    impact,
		})
	}

	if len(layers) > 15 {
		findings = append(findings, Finding{
			RuleID:         "IMG-002",
			Category:       "size",
			Severity:       "low",
			Title:          fmt.Sprintf("High layer count (%d layers)", len(layers)),
			Detail:         "Excessive layers increase pull/extract overhead and filesystem metadata.",
			Recommendation: "Combine related `RUN` instructions to keep layer count compact.",
			ScoreImpact:    5,
		})
	}

	target := tarPath
	if len(m.RepoTags) > 0 {
		target = fmt.Sprintf("%s (%s)", m.RepoTags[0], tarPath)
	}
	return finalizeReport("image-tar", target, 0, totalBytes, wastedBytes, layers, findings), nil
}

// AnalyzeLiveDockerImage inspects a local image via `docker history` when Docker CLI is available.
func AnalyzeLiveDockerImage(imageRef string) (*SlimReport, error) {
	cmd := exec.Command("docker", "history", "--no-trunc", "--format", "{{.ID}}\t{{.Size}}\t{{.CreatedBy}}", imageRef)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("failed running `docker history %s` (is Docker running?): %w", imageRef, err)
	}

	var layers []LayerInfo
	var totalBytes int64
	var findings []Finding

	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) < 3 {
			continue
		}
		sz := parseHumanBytes(parts[1])
		totalBytes += sz
		layers = append(layers, LayerInfo{
			ID:        parts[0],
			SizeBytes: sz,
			Command:   parts[2],
		})
		if sz > 150*1024*1024 {
			findings = append(findings, Finding{
				RuleID:         "IMG-003",
				Category:       "size",
				Severity:       "medium",
				Title:          fmt.Sprintf("Large layer (%s)", parts[1]),
				Detail:         "Command: " + truncateCmd(parts[2], 120),
				Recommendation: "Audit files added in this layer, clean caches in the same RUN, or move build tools to a builder stage.",
				ScoreImpact:    8,
			})
		}
	}

	return finalizeReport("docker-daemon", imageRef, 0, totalBytes, 0, layers, findings), nil
}

func parseHumanBytes(s string) int64 {
	s = strings.TrimSpace(strings.ToUpper(s))
	var val float64
	var unit string
	_, _ = fmt.Sscanf(s, "%f%s", &val, &unit)
	switch {
	case strings.HasPrefix(unit, "GB"):
		return int64(val * 1024 * 1024 * 1024)
	case strings.HasPrefix(unit, "MB"):
		return int64(val * 1024 * 1024)
	case strings.HasPrefix(unit, "KB"):
		return int64(val * 1024)
	default:
		return int64(val)
	}
}

func truncateCmd(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "…"
}
