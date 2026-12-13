import { test } from 'node:test';
import assert from 'node:assert/strict';
import { askAssistant, buildContext, type ScanVuln } from './assistant';

const vuln = (id: string, risk: number | null): ScanVuln => ({
  vulnerabilityId: id, pkgName: 'openssl', installedVersion: '1.0', fixedVersion: '1.1', severity: 'HIGH',
  title: 't', riskScore: risk, riskReasons: ['No login needed'], attackType: 'Injection',
});

test('buildContext keeps the riskiest 25 plus any CVE named in the question', () => {
  const vulns = Array.from({ length: 40 }, (_, i) => vuln(`CVE-2024-${1000 + i}`, 1 - i / 100));
  const ctx = buildContext('nginx:1.21', vulns, 'what about cve-2024-1039?');

  assert.match(ctx, /Total vulnerabilities: 40 \(HIGH: 40\)/);
  assert.match(ctx, /CVE-2024-1000 \| openssl 1.0 -> 1.1 \| HIGH \| exploit risk 100% \| Injection/);
  assert.match(ctx, /CVE-2024-1024/); // 25th
  assert.doesNotMatch(ctx, /CVE-2024-1025/); // 26th, not named
  assert.match(ctx, /CVE-2024-1039/); // named in the question
});

test('askAssistant sends the chat to Gemini with its role names and returns the text', async (t) => {
  process.env.GEMINI_API_KEY = 'test-key';
  let body: { contents: { role: string }[] } = { contents: [] };
  t.mock.method(globalThis, 'fetch', async (_url: string, init: RequestInit) => {
    body = JSON.parse(String(init.body));
    return Response.json({ candidates: [{ content: { parts: [{ text: 'Upgrade openssl.' }] } }] });
  });

  const reply = await askAssistant('nginx:1.21', [vuln('CVE-1', 0.9)], [
    { role: 'user', content: 'hi' },
    { role: 'assistant', content: 'hello' },
    { role: 'user', content: 'what first?' },
  ]);

  assert.equal(reply, 'Upgrade openssl.');
  assert.deepEqual(body.contents.map((c) => c.role), ['user', 'model', 'user']);
});

test('askAssistant fails clearly without an API key', async () => {
  delete process.env.GEMINI_API_KEY;
  await assert.rejects(askAssistant('x', [], [{ role: 'user', content: 'hi' }]), /GEMINI_API_KEY/);
});
