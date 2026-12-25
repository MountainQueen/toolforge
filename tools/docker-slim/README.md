# DockerSlim (`@toolforge/docker-slim`)

Zero-dependency **Go CLI** analyzer for **Dockerfiles**, **live Docker images**, and offline **`docker save` `.tar` archives**.

## What It Detects

- **Dockerfile Size & Cache Optimization**: Heavy non-slim base images, missing multi-stage builds, unchained `RUN` layers, `apt-get update` split from `install`, missing `--no-install-recommends` / APT cleanup, `pip install` without `--no-cache-dir`, `COPY . .` cache-busting before dependency manifests, missing `.dockerignore`.
- **Container Security**: Hardcoded `ENV`/`ARG` secrets, running final stage as `root` (missing `USER`), unpinned `:latest` tags.
- **Layer Waste Analysis (`.tar` & `docker history`)**: Parses `manifest.json` + layer tarballs to calculate exact bytes wasted by overwritten files and `.wh.*` whiteout deletions across layers.

## Usage

```bash
# Built-in comparison demo (Optimized multi-stage vs Bloated Dockerfile)
npm run demo:docker-slim

# Audit a Dockerfile or offline docker-save archive
./tools/docker-slim/dist/docker-slim dockerfile ./Dockerfile --html ./reports/docker.html
./tools/docker-slim/dist/docker-slim tar ./my-image.tar
./tools/docker-slim/dist/docker-slim image my-app:latest
```
