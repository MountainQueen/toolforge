# NetChaos (`@toolforge/net-chaos`)

A programmable **Go** network chaos reverse proxy + **Tauri v2** desktop control panel for injecting real-time latency, jitter, packet drops, timeouts, bandwidth caps, and offline blackouts into any HTTP service.

## Usage

```bash
# Run self-contained local chaos simulation
npm run demo:net-chaos

# Start live chaos proxy + admin API (consumed by Tauri UI)
./tools/net-chaos/dist/net-chaos --target http://127.0.0.1:3000 --preset subway --listen 127.0.0.1:8888 --admin 127.0.0.1:8889
```
