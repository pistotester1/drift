import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startTestServer, waitFor, type TestServer } from './helpers/harness.js';
import { createLab, type Lab } from './helpers/lab.js';
import { hashToken, randomToken } from '../src/server/crypto.js';

let lab: Lab;
let outside: Lab;
let t: TestServer;
let taskId: string;
let token: string;
let projectId: string;

async function tool(name: string, args: Record<string, unknown> = {}): Promise<any> {
  const r = await t.request('POST', `/internal/agent/tools/${name}`, { taskId, role: 'assessment', toolName: name, args }, { token: null, headers: { 'x-agent-token': token } });
  assert.equal(r.status, 200);
  return r.data;
}

before(async () => {
  lab = createLab();
  outside = createLab();
  await lab.start();
  await outside.start();
  t = await startTestServer();
  const p = await t.api('POST', '/api/projects', { name: 'Browser Project' });
  projectId = p.id;
  const task = await t.api('POST', '/api/tasks', { projectId, title: 'Browser tool test', targets: [lab.url], authorized: true, authorizationNote: 'Owned local lab', allowStateChanges: false, maxTurns: 20 });
  taskId = task.id;
  t.platform.tasks.update(taskId, { status: 'running', phase: 'testing', startedAt: new Date().toISOString() });
  token = randomToken(24);
  t.platform.tasks.setAgentAuth(taskId, hashToken(token), 'assessment');
});
after(async () => {
  await t.close();
  await outside.close();
  await lab.close();
});

test('browser: real Chromium navigate/snapshot/fill/screenshot, scope-filtered subresources, approved click, out-of-scope block', async () => {
  const status = t.platform.browser.status();
  assert.equal(status.available, true, 'Chromium/Chrome must be available for browser tests');
  assert.equal(status.enabled, true);

  const nav = await tool('proofhound_browser', { action: 'navigate', url: lab.url });
  assert.equal(nav.ok, true, nav.text);
  assert.equal(nav.data.title, 'ProofHound Vulnerable Lab');
  assert.equal(nav.data.status, 200);
  await new Promise((r) => setTimeout(r, 500));
  // The page embeds an image pointing to 127.0.0.1:9 (not in scope); the request must be blocked and logged.
  const blocked = t.platform.browser.recentBlocked(taskId, 'assessment');
  assert.ok(blocked.some((b) => b.url.includes('127.0.0.1:9/blocked-tracker.png')), `expected blocked tracker request, got ${JSON.stringify(blocked)}`);
  assert.ok(blocked.some((b) => /Out of scope/.test(b.reason)));

  const snap = await tool('proofhound_browser', { action: 'snapshot' });
  assert.equal(snap.ok, true);
  assert.equal(snap.data.title, 'ProofHound Vulnerable Lab');
  assert.ok(snap.data.text.includes('Vulnerable Lab'));
  assert.equal(snap.data.forms.length, 1);
  assert.deepEqual(snap.data.forms[0].inputs.map((i: any) => i.name), ['q']);
  assert.ok(snap.data.forms[0].inputs[0].selector.includes('input[name="q"]'));

  const filled = await tool('proofhound_browser', { action: 'fill', selector: 'input[name="q"]', value: 'hello browser' });
  assert.equal(filled.ok, true);

  const shot = await tool('proofhound_browser', { action: 'screenshot', title: 'Lab home screenshot' });
  assert.equal(shot.ok, true);
  const artifactId = shot.data.artifact_id;
  assert.match(artifactId, /^art_/);
  const artifactRes = await fetch(`${t.baseUrl}/api/artifacts/${artifactId}/content`, { headers: { authorization: `Bearer ${t.token}` } });
  assert.equal(artifactRes.status, 200);
  assert.equal(artifactRes.headers.get('content-type'), 'image/png');
  const png = Buffer.from(await artifactRes.arrayBuffer());
  assert.deepEqual([...png.subarray(0, 4)], [0x89, 0x50, 0x4e, 0x47], 'valid PNG signature');
  assert.ok(png.length > 2000);
  const artifactRow = t.platform.tasks.getArtifactRow(artifactId)!;
  assert.equal(artifactRow.role, 'assessment');
  assert.ok(artifactRow.file_path && pathInside(t.platform.paths.evidenceDir, artifactRow.file_path) && fs.existsSync(artifactRow.file_path));

  // Clicking a submit button is state-changing and requires operator approval (task has no pre-approval).
  const clickPromise = tool('proofhound_browser', { action: 'click', selector: 'button[type="submit"]' });
  const approval = await waitFor(async () => {
    const list = await t.api('GET', `/api/approvals?task_id=${taskId}&status=pending`);
    return list[0] ?? null;
  }, { timeoutMs: 6000, intervalMs: 80, label: 'browser click approval' });
  assert.match(approval.action, /Browser click button\[type="submit"\]/);
  assert.equal((await t.api('GET', `/api/tasks/${taskId}`)).status, 'waiting_approval');
  await t.api('POST', `/api/approvals/${approval.id}/approve`, { note: 'Click allowed in lab' });
  const clicked = await clickPromise;
  assert.equal(clicked.ok, true, clicked.text);
  assert.match(clicked.data.url, /\/search\?q=hello/);
  const snap2 = await tool('proofhound_browser', { action: 'snapshot' });
  assert.match(snap2.data.text, /hello browser/);

  // JS evaluation also needs approval; out-of-scope navigation is blocked before any request.
  const evalPromise = tool('proofhound_browser', { action: 'evaluate_js', script: 'document.title' });
  const approval2 = await waitFor(async () => {
    const list = await t.api('GET', `/api/approvals?task_id=${taskId}&status=pending`);
    return list[0] ?? null;
  }, { timeoutMs: 6000, intervalMs: 80, label: 'evaluate_js approval' });
  assert.match(approval2.action, /Browser evaluate_js/);
  await t.api('POST', `/api/approvals/${approval2.id}/deny`, { note: 'No JS eval needed' });
  const evaluated = await evalPromise;
  assert.equal(evaluated.ok, false);
  assert.match(evaluated.text, /ACTION NOT EXECUTED/);

  const outsideBefore = outside.state.requests.length;
  const outNav = await tool('proofhound_browser', { action: 'navigate', url: `${outside.url}/secret` });
  assert.equal(outNav.ok, false);
  assert.match(outNav.text, /Scope violation/);
  assert.equal(outside.state.requests.length, outsideBefore);

  const cookies = await tool('proofhound_browser', { action: 'cookies' });
  assert.equal(cookies.ok, true);
  const closed = await tool('proofhound_browser', { action: 'close' });
  assert.equal(closed.ok, true);
  assert.equal(t.platform.browser.recentBlocked(taskId, 'assessment').length, 0, 'closed session cleared');

  // Browser tools can be disabled in settings
  await t.api('PUT', '/api/settings', { browserEnabled: false });
  const disabled = await tool('proofhound_browser', { action: 'navigate', url: lab.url });
  assert.equal(disabled.ok, false);
  assert.match(disabled.text, /disabled in settings/);
  await t.api('PUT', '/api/settings', { browserEnabled: true });

  // Events recorded browser activity and scope block
  const events = await t.api('GET', `/api/tasks/${taskId}/events?limit=300`);
  assert.ok(events.some((e: any) => e.source === 'assessment' && e.type === 'artifact_created'));
  assert.ok(events.some((e: any) => e.type === 'scope_violation' && /Browser blocked out-of-scope request/.test(e.message)));
});

function pathInside(parent: string, child: string): boolean {
  const rel = path.relative(path.resolve(parent), path.resolve(child));
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}
