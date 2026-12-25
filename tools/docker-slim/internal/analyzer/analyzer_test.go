package analyzer_test

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/MountainQueen/toolforge/tools/docker-slim/internal/analyzer"
	"github.com/MountainQueen/toolforge/tools/docker-slim/internal/report"
)

func TestAnalyzeDockerfile_BloatedVsOptimized(t *testing.T) {
	bloated := `FROM node:20
ENV PASSWORD=hardcoded
RUN apt-get update
RUN apt-get install -y curl
COPY . .
RUN npm run build`

	optimized := `FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:22-alpine
WORKDIR /app
COPY --from=builder /app/dist ./dist
USER node
HEALTHCHECK CMD wget -qO- http://localhost:3000/healthz || exit 1
CMD ["node", "dist/app.js"]`

	rBad := analyzer.AnalyzeDockerfileText("Dockerfile.bad", bloated, false, "dockerfile")
	rGood := analyzer.AnalyzeDockerfileText("Dockerfile.good", optimized, true, "dockerfile")

	if rGood.Score < 95 {
		t.Fatalf("expected optimized Dockerfile score >= 95, got %d", rGood.Score)
	}
	if rBad.Score >= 50 {
		t.Fatalf("expected bloated Dockerfile score < 50, got %d", rBad.Score)
	}
	if rBad.EstSavingsMB < 300 {
		t.Fatalf("expected substantial estimated savings, got %d MB", rBad.EstSavingsMB)
	}
}

func TestAnalyzeImageTar_DetectsWastedOverwrittenAndWhiteoutBytes(t *testing.T) {
	tmpDir := t.TempDir()
	tarPath := filepath.Join(tmpDir, "test-image.tar")

	layer1 := buildSubTar(t, map[string][]byte{
		"app/big.bin":  bytes.Repeat([]byte("A"), 2048),
		"app/keep.txt": []byte("hello"),
	})
	layer2 := buildSubTar(t, map[string][]byte{
		"app/.wh.big.bin": {}, // Deletes big.bin in upper layer -> 2048 bytes wasted!
		"app/new.txt":     []byte("world"),
	})

	manifest := `[{"Config":"cfg.json","RepoTags":["demo:v1"],"Layers":["l1/layer.tar","l2/layer.tar"]}]`
	outer := buildSubTar(t, map[string][]byte{
		"manifest.json": []byte(manifest),
		"l1/layer.tar":  layer1,
		"l2/layer.tar":  layer2,
	})
	if err := os.WriteFile(tarPath, outer, 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := analyzer.AnalyzeImageTar(tarPath)
	if err != nil {
		t.Fatalf("AnalyzeImageTar failed: %v", err)
	}
	if rep.WastedBytes != 2048 {
		t.Fatalf("expected 2048 wasted bytes, got %d", rep.WastedBytes)
	}
	if len(rep.Layers) != 2 {
		t.Fatalf("expected 2 layers, got %d", len(rep.Layers))
	}

	html := report.RenderHTML(rep)
	if len(html) < 200 {
		t.Fatalf("expected valid HTML output")
	}
}

func buildSubTar(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, content := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
