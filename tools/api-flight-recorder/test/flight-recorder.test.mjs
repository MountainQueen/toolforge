import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { FlightStore, replayRecordedSession, startRecorderProxy } from '../dist/index.js';

test('API Flight Recorder records traffic into SQLite, redacts secrets/PII, and detects replay regressions', async () => {
  const v1 = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': 'sid=topsecret' });
    res.end(JSON.stringify({ email: 'user@example.com', ok: true }));
  });
  const v2 = http.createServer((req, res) => {
    res.writeHead(500, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'boom' }));
  });

  await Promise.all([
    new Promise((r) => v1.listen(0, '127.0.0.1', r)),
    new Promise((r) => v2.listen(0, '127.0.0.1', r)),
  ]);

  const v1Url = `http://127.0.0.1:${v1.address().port}`;
  const v2Url = `http://127.0.0.1:${v2.address().port}`;
  const store = new FlightStore(':memory:');
  const proxy = await startRecorderProxy(v1Url, store, 'test-sess');

  try {
    const resp = await fetch(`${proxy.proxyUrl}/api/profile`, {
      method: 'POST',
      headers: { Authorization: 'Bearer super_secret_token', 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'MyPassword123', email: 'alice@test.io' }),
    });
    assert.equal(resp.status, 200);

    const saved = store.listAll('test-sess');
    assert.equal(saved.length, 1);
    assert.equal(saved[0].requestHeaders['authorization'], '[REDACTED_HEADER]');
    assert.equal(saved[0].responseHeaders['set-cookie'], '[REDACTED_HEADER]');
    assert.ok(!saved[0].requestBody.includes('MyPassword123'));
    assert.ok(!saved[0].responseBody.includes('user@example.com'));
    assert.ok(saved[0].redactionsCount >= 4);

    // Replay against v1 passes; replay against v2 catches HTTP 500 regression
    const okReplay = await replayRecordedSession(store, v1Url, 'test-sess');
    assert.equal(okReplay.regressionCount, 0);

    const badReplay = await replayRecordedSession(store, v2Url, 'test-sess');
    assert.equal(badReplay.regressionCount, 1);
    assert.equal(badReplay.entries[0].actualStatus, 500);
  } finally {
    await proxy.close();
    store.close();
    await Promise.all([
      new Promise((r) => v1.close(r)),
      new Promise((r) => v2.close(r)),
    ]);
  }
});
