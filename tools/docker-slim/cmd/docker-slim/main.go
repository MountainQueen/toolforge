package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/MountainQueen/toolforge/tools/docker-slim/internal/analyzer"
	"github.com/MountainQueen/toolforge/tools/docker-slim/internal/report"
)

const demoBloatedDockerfile = `FROM node:20
WORKDIR /app
ENV API_KEY=prod_super_secret_12345
RUN apt-get update
RUN apt-get install -y curl vim git
COPY . .
RUN npm install
RUN npm run build
EXPOSE 3000
CMD ["node", "dist/index.js"]
`

const demoSlimDockerfile = `FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:22-alpine
WORKDIR /app
RUN addgroup -S app && adduser -S app -G app
COPY --from=builder --chown=app:app /app/dist ./dist
COPY --from=builder --chown=app:app /app/package.json ./
USER app
HEALTHCHECK --interval=30s CMD wget -qO- http://localhost:3000/healthz || exit 1
CMD ["node", "dist/index.js"]
`

func main() {
	var (
		htmlOut     = flag.String("html", "", "Write HTML report")
		jsonOut     = flag.String("json", "", "Write JSON report")
		failUnder   = flag.Int("fail-under", -1, "Exit 1 if score < threshold")
		noColor     = flag.Bool("no-color", false, "Disable ANSI colors")
		demoMode    = flag.Bool("demo", false, "Compare a bloated Dockerfile vs an optimized multi-stage Dockerfile")
		showVersion = flag.Bool("version", false, "Print version")
	)

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `DockerSlim v%s (ToolForge — Go / Docker)
Analyzes Dockerfiles, Docker images, and docker-save .tar archives for layer bloat,
wasted/overwritten bytes, cache-busting patterns, and container security issues.

USAGE:
  docker-slim dockerfile <path/to/Dockerfile> [flags]
  docker-slim tar <path/to/image.tar> [flags]
  docker-slim image <image:tag> [flags]
  docker-slim --demo [flags]

FLAGS:
`, analyzer.ToolVersion)
		flag.PrintDefaults()
	}

	flag.Parse()

	if *showVersion {
		fmt.Println(analyzer.ToolVersion)
		return
	}

	if *demoMode {
		slim := analyzer.AnalyzeDockerfileText("demo/Dockerfile.optimized", demoSlimDockerfile, true, "demo")
		bloated := analyzer.AnalyzeDockerfileText("demo/Dockerfile.bloated", demoBloatedDockerfile, false, "demo")
		fmt.Print(report.FormatConsole(slim, !*noColor))
		fmt.Print(report.FormatConsole(bloated, !*noColor))
		writeOutputs(bloated, *jsonOut, *htmlOut)
		return
	}

	args := flag.Args()
	if len(args) < 1 {
		flag.Usage()
		os.Exit(2)
	}

	var rep *analyzer.SlimReport
	var err error

	switch args[0] {
	case "dockerfile":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "[docker-slim] Missing Dockerfile path")
			os.Exit(2)
		}
		rep, err = analyzer.AnalyzeDockerfileFile(args[1])
	case "tar":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "[docker-slim] Missing image .tar path")
			os.Exit(2)
		}
		rep, err = analyzer.AnalyzeImageTar(args[1])
	case "image":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "[docker-slim] Missing image name")
			os.Exit(2)
		}
		rep, err = analyzer.AnalyzeLiveDockerImage(args[1])
	default:
		// Allow passing a Dockerfile path directly
		rep, err = analyzer.AnalyzeDockerfileFile(args[0])
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "[docker-slim] Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Print(report.FormatConsole(rep, !*noColor))
	writeOutputs(rep, *jsonOut, *htmlOut)

	if *failUnder >= 0 && rep.Score < *failUnder {
		os.Exit(1)
	}
}

func writeOutputs(rep *analyzer.SlimReport, jsonOut, htmlOut string) {
	if jsonOut != "" {
		if p, err := report.WriteJSON(rep, jsonOut); err == nil {
			fmt.Fprintf(os.Stderr, "  [docker-slim] JSON report saved to %s\n", p)
		}
	}
	if htmlOut != "" {
		if p, err := report.WriteHTML(rep, htmlOut); err == nil {
			fmt.Fprintf(os.Stderr, "  [docker-slim] HTML report saved to %s\n", p)
		}
	}
}
