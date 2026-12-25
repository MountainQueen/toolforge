import crypto from 'node:crypto';
import http from 'node:http';

export interface AuthDemoServer {
  hardenedBaseUrl: string;
  flawedBaseUrl: string;
  close: () => Promise<void>;
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

function createAuthHandler(flawed: boolean): http.RequestListener {
  const activeSessions = new Map<string, { username: string; role: 'user' | 'admin' }>();
  const users = new Map<string, { password: string; role: 'user' | 'admin' }>([
    ['alice', { password: 'Password123!', role: 'user' }],
    ['admin', { password: 'AdminPassword123!', role: 'admin' }],
  ]);

  return (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const cookies = parseCookies(req.headers.cookie);
    const sid = cookies['sid'];

    if (url.pathname === '/login' && req.method === 'GET') {
      const preSid = sid || `pre-${crypto.randomBytes(6).toString('hex')}`;
      const flags = flawed ? 'Path=/' : 'Path=/; HttpOnly; SameSite=Strict';
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Set-Cookie': `sid=${preSid}; ${flags}`,
      });
      res.end(`<!doctype html><html><body>
        <h1>${flawed ? 'Flawed' : 'Hardened'} Auth Demo</h1>
        <form method="POST" action="/login">
          <input name="username" type="text" />
          <input name="password" type="password" />
          <button type="submit">Sign In</button>
        </form>
      </body></html>`);
      return;
    }

    if (url.pathname === '/login' && req.method === 'POST') {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => {
        const params = new URLSearchParams(body);
        const username = params.get('username') || '';
        const password = params.get('password') || '';
        const user = users.get(username);
        if (!user || user.password !== password) {
          res.writeHead(401, { 'Content-Type': 'text/plain' });
          res.end('Invalid credentials');
          return;
        }
        // Hardened rotates session ID on login; flawed keeps pre-login sid (session fixation!)
        const newSid = flawed && sid ? sid : `sess-${crypto.randomBytes(12).toString('hex')}`;
        activeSessions.set(newSid, { username, role: user.role });
        const flags = flawed ? 'Path=/' : 'Path=/; HttpOnly; SameSite=Strict';
        res.writeHead(302, {
          Location: '/profile',
          'Set-Cookie': `sid=${newSid}; ${flags}`,
        });
        res.end();
      });
      return;
    }

    if (url.pathname === '/profile') {
      const session = sid ? activeSessions.get(sid) : undefined;
      if (!session) {
        res.writeHead(401, { 'Content-Type': 'text/plain' });
        res.end('Unauthorized');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<html><body><h1>Welcome, ${session.username}</h1><a href="/logout">Logout</a></body></html>`);
      return;
    }

    if (url.pathname === '/admin') {
      const session = sid ? activeSessions.get(sid) : undefined;
      if (!session) {
        res.writeHead(401, { 'Content-Type': 'text/plain' });
        res.end('Unauthorized');
        return;
      }
      // Flawed forgets to verify role === 'admin' (broken vertical RBAC!)
      if (!flawed && session.role !== 'admin') {
        res.writeHead(403, { 'Content-Type': 'text/plain' });
        res.end('Forbidden: admin role required');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><body><h1>Admin Control Panel</h1></body></html>');
      return;
    }

    if (url.pathname === '/logout') {
      // Hardened deletes session server-side; flawed only clears browser cookie without server invalidation!
      if (!flawed && sid) {
        activeSessions.delete(sid);
      }
      res.writeHead(302, {
        Location: '/login',
        'Set-Cookie': 'sid=; Path=/; Max-Age=0',
      });
      res.end();
      return;
    }

    res.writeHead(404);
    res.end('Not found');
  };
}

export async function startAuthDemoServers(): Promise<AuthDemoServer> {
  const s1 = http.createServer(createAuthHandler(false));
  const s2 = http.createServer(createAuthHandler(true));
  await Promise.all([
    new Promise<void>((r) => s1.listen(0, '127.0.0.1', () => r())),
    new Promise<void>((r) => s2.listen(0, '127.0.0.1', () => r())),
  ]);
  const p1 = (s1.address() as { port: number }).port;
  const p2 = (s2.address() as { port: number }).port;
  return {
    hardenedBaseUrl: `http://127.0.0.1:${p1}`,
    flawedBaseUrl: `http://127.0.0.1:${p2}`,
    close: async () => {
      await Promise.all([
        new Promise<void>((r) => s1.close(() => r())),
        new Promise<void>((r) => s2.close(() => r())),
      ]);
    },
  };
}
