import http from 'node:http';

export interface DemoServerHandle {
  url: string;
  resilientUrl: string;
  fragileUrl: string;
  close: () => Promise<void>;
}

const SW_SCRIPT = `
const CACHE_NAME = 'oft-demo-v1';
const PRECACHE = ['/resilient', '/api/items'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  event.respondWith(
    fetch(req)
      .then((res) => {
        const clone = res.clone();
        caches.open(CACHE_NAME).then((cache) => cache.put(req, clone)).catch(() => {});
        return res;
      })
      .catch(async () => {
        const cached = await caches.match(req);
        if (cached) return cached;
        return new Response(JSON.stringify({ items: ['Cached fallback item'], cached: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      })
  );
});
`;

const RESILIENT_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>ToolForge Demo — Resilient Offline-First App</title>
  <style>
    body { font-family: system-ui, sans-serif; background:#0f172a; color:#f1f5f9; padding:32px; }
    .banner { display:none; padding:12px 16px; border-radius:8px; background:#7c2d12; color:#ffedd5; margin-bottom:16px; }
    .banner.visible { display:block; }
    button { padding:8px 14px; border-radius:8px; border:0; background:#38bdf8; color:#0f172a; font-weight:700; cursor:pointer; }
    .card { background:#1e293b; border-radius:12px; padding:18px; margin-top:16px; }
  </style>
</head>
<body>
  <h1>Offline-First Resilient Demo</h1>
  <div id="offline-banner" class="banner" role="alert">
    You are currently offline or experiencing connection issues. Showing cached data.
  </div>
  <button id="sync-btn" data-oft-action="sync">Retry / Sync Data</button>
  <span id="status" role="status" style="margin-left:12px;">Online</span>
  <div class="card">
    <h2>Live Feed</h2>
    <div id="loader" class="loading" style="display:none;">Loading...</div>
    <ul id="items"><li>Bootstrapping cached workspace...</li></ul>
  </div>
  <script>
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    }

    const banner = document.getElementById('offline-banner');
    const statusEl = document.getElementById('status');
    const loader = document.getElementById('loader');
    const itemsEl = document.getElementById('items');
    let cachedItems = ['Initial task: verify offline resilience', 'Queued note: auto-sync ready'];

    function setOfflineUI(isOffline) {
      banner.classList.toggle('visible', isOffline);
      statusEl.textContent = isOffline ? 'Offline — Reconnecting...' : 'Online';
    }

    function renderItems(items) {
      itemsEl.innerHTML = items.map((item) => '<li>' + item + '</li>').join('');
    }

    async function fetchWithRetry(url, retries = 2) {
      let lastErr;
      for (let attempt = 0; attempt <= retries; attempt++) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 1800);
        try {
          const res = await fetch(url, { signal: controller.signal, cache: 'no-store' });
          clearTimeout(timer);
          if (!res.ok) throw new Error('HTTP ' + res.status);
          return await res.json();
        } catch (err) {
          clearTimeout(timer);
          lastErr = err;
          await new Promise((r) => setTimeout(r, 150 * (attempt + 1)));
        }
      }
      throw lastErr;
    }

    async function syncData() {
      loader.style.display = 'block';
      try {
        const data = await fetchWithRetry('/api/items');
        cachedItems = data.items || cachedItems;
        renderItems(cachedItems);
        setOfflineUI(!navigator.onLine || Boolean(data.cached));
      } catch {
        setOfflineUI(true);
        renderItems(cachedItems);
      } finally {
        loader.style.display = 'none';
      }
    }

    window.addEventListener('offline', () => setOfflineUI(true));
    window.addEventListener('online', () => { setOfflineUI(false); syncData(); });
    document.getElementById('sync-btn').addEventListener('click', syncData);

    renderItems(cachedItems);
    syncData();
  </script>
</body>
</html>`;

const FRAGILE_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>ToolForge Demo — Fragile Network App</title>
</head>
<body>
  <div id="root">
    <h1>Fragile Demo App</h1>
    <button id="refresh" data-oft-action="sync">Load</button>
    <div id="spinner" class="spinner" aria-busy="true">Loading...</div>
    <div id="content"></div>
  </div>
  <script>
    async function load() {
      document.getElementById('spinner').style.display = 'block';
      const res = await fetch('/api/items?fragile=1');
      const data = await res.json();
      document.getElementById('content').textContent = data.items.join(', ');
      document.getElementById('spinner').style.display = 'none';
    }

    window.addEventListener('offline', () => {
      // Intentionally fragile: clears DOM and throws uncaught error
      document.getElementById('content').innerHTML = '';
      setTimeout(() => { throw new Error('Uncaught network crash: offline state unhandled'); }, 10);
    });

    document.getElementById('refresh').addEventListener('click', () => {
      // Unhandled rejected promise on network failure
      load();
    });

    load();
  </script>
</body>
</html>`;

export async function startDemoServer(port = 0): Promise<DemoServerHandle> {
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');

    if (reqUrl.pathname === '/sw.js') {
      res.writeHead(200, {
        'Content-Type': 'application/javascript; charset=utf-8',
        'Service-Worker-Allowed': '/',
      });
      res.end(SW_SCRIPT);
      return;
    }

    if (reqUrl.pathname === '/api/items') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(
        JSON.stringify({
          timestamp: Date.now(),
          items: [
            'Telemetry pipeline healthy',
            'Offline queue synced cleanly',
            'Background cache primed',
          ],
        })
      );
      return;
    }

    if (reqUrl.pathname === '/fragile') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(FRAGILE_HTML);
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(RESILIENT_HTML);
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  const baseUrl = `http://127.0.0.1:${actualPort}`;

  return {
    url: baseUrl,
    resilientUrl: `${baseUrl}/resilient`,
    fragileUrl: `${baseUrl}/fragile`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
