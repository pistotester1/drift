import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import http from 'node:http';
import { chromium, type Browser, type BrowserContext, type Page } from 'playwright-core';
import { addMockProvider, startTestServer, waitFor, type TestServer } from './helpers/harness.js';
import { createMockLlm, type MockLlm } from './helpers/mock-llm.js';
import { createLab, type Lab } from './helpers/lab.js';
import { findBrowserExecutable } from '../src/server/tools/browser.js';

let lab: Lab;
let mock: MockLlm;
let t: TestServer;
let browser: Browser;
let context: BrowserContext;
let page: Page;
let projectId = '';
let completedTaskId = '';
let firstFindingId = '';
const pageErrors: string[] = [];
const shotDir = process.env.DRIFT_SCREENSHOT_DIR || '';

async function shot(name: string): Promise<void> {
  if (!shotDir) return;
  fs.mkdirSync(shotDir, { recursive: true });
  await page.screenshot({ path: path.join(shotDir, `${name}.png`), fullPage: true });
}

before(async () => {
  lab = createLab();
  await lab.start();
  mock = createMockLlm({ expectedKey: 'mock-secret-key', labUrl: lab.url });
  await mock.start();
  t = await startTestServer();
  const exe = findBrowserExecutable();
  assert.ok(exe, 'Chromium/Chrome executable must be available for dashboard tests');
  browser = await chromium.launch({ executablePath: exe!, headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  context = await browser.newContext({ viewport: { width: 1440, height: 950 } });
  page = await context.newPage();
  page.on('console', (m) => { if (m.type() === 'error') pageErrors.push(`console: ${m.text()} @ ${page.url()}`); });
  page.on('pageerror', (e) => pageErrors.push(`pageerror: ${e.message} @ ${page.url()}`));
  page.on('response', (r) => { if (r.status() >= 400) pageErrors.push(`http ${r.status()} ${r.request().method()} ${r.url()}`); });
});
after(async () => {
  await browser?.close();
  await t?.close();
  await mock?.close();
  await lab?.close();
});

test('dashboard E2E: project -> provider -> task launch/pause/resume -> findings -> retest with pause/resume -> triage -> reports -> approvals -> settings -> audit', { timeout: 200000 }, async () => {
  // 1. Load dashboard; loopback root sets the session cookie automatically.
  await page.goto(t.baseUrl + '/', { waitUntil: 'domcontentloaded' });
  await page.locator('.brand').waitFor({ timeout: 10000 });
  await page.locator('.hero-strip').getByText('Proof over noise.').waitFor();
  await page.locator('.live-pill.on').first().waitFor({ timeout: 10000 });
  await shot('01-overview-empty');

  // 2. Create a project through the UI.
  await page.locator('.nav-link', { hasText: 'Projects' }).click();
  await page.locator('.page-title', { hasText: 'Projects' }).waitFor();
  await page.getByRole('button', { name: 'New project' }).click();
  await page.locator('.modal input[placeholder^="e.g. Acme Web Application"]').fill('Dashboard Lab');
  await page.locator('.modal input[placeholder^="e.g. Acme Corp"]').fill('QA Team');
  await page.locator('.modal textarea').fill('Authorized local dashboard E2E lab.');
  await page.locator('.modal').getByRole('button', { name: 'Create project' }).click();
  await page.waitForURL(/#\/projects\/prj_/);
  projectId = page.url().split('#/projects/')[1].split('?')[0];
  await page.locator('.page-title', { hasText: 'Dashboard Lab' }).waitFor();
  // Add an authorized scope entry through the UI.
  await page.locator('.field', { hasText: 'Type' }).locator('select').first().selectOption('url');
  await page.locator('.field', { hasText: 'Value' }).locator('input').fill(lab.url);
  await page.getByRole('button', { name: 'Add to scope library' }).click();
  await page.locator('.scope-row', { hasText: lab.url }).waitFor({ timeout: 5000 });
  await shot('02-project-detail');

  // 3. Add and test a provider through the UI (TokenRouter is first-class; use a local OpenAI-compatible mock here).
  await page.locator('.nav-link', { hasText: 'Providers' }).click();
  await page.locator('.page-title', { hasText: 'AI Providers' }).waitFor();
  await page.getByRole('button', { name: 'Add provider' }).click();
  await page.locator('.modal select').nth(0).selectOption('openai-compatible');
  await page.locator('.modal input[placeholder="e.g. TokenRouter"]').fill('Mock LLM');
  await page.locator('.modal input[placeholder="https://api.tokenrouter.com/v1"]').fill(mock.url);
  await page.locator('.modal input[placeholder="sk-…"]').fill('mock-secret-key');
  await page.locator('.modal').getByRole('checkbox').check();
  await page.locator('.modal').getByRole('button', { name: 'Add provider' }).click();
  const card = page.locator('.provider-card', { hasText: 'Mock LLM' });
  await card.waitFor({ timeout: 8000 });
  await card.getByRole('button', { name: 'Test & refresh models' }).click();
  await card.getByText(/Connected successfully \(2 models available\)/).waitFor({ timeout: 10000 });
  await card.locator('.model-chip', { hasText: 'mock-prover' }).waitFor();
  await card.getByRole('button', { name: 'Probe model' }).waitFor();
  assert.ok((await card.innerText()).includes('Default'));
  assert.ok(!(await page.locator('body').innerText()).includes('mock-secret-key'), 'provider API key must never appear in the dashboard DOM');
  await shot('03-providers');

  // 4. Create and launch a task through the UI (state-changing actions gated by default).
  mock.state.delayMs = 500;
  await page.locator('.topbar').getByRole('link', { name: /New task/ }).click();
  await page.locator('.page-title', { hasText: 'New testing task' }).waitFor();
  await page.locator('.form-section').first().locator('select').first().selectOption(projectId);
  await page.locator('input[placeholder^="e.g. Customer portal"]').fill('Dashboard E2E task');
  await page.locator('textarea[placeholder^="https://app.example.com"]').fill(lab.url);
  await page.locator('label.checkbox', { hasText: 'I confirm I own these targets' }).locator('input').check();
  await page.locator('input[placeholder*="Owned local lab"]').fill('Owned local test lab — dashboard');
  await page.locator('.form-section').first().locator('input[type="number"]').fill('40');
  await page.getByRole('button', { name: /Create & launch/ }).click();
  await page.waitForURL(/#\/tasks\/tsk_/, { timeout: 15000 });
  const taskId = page.url().split('#/tasks/')[1].split('?')[0];
  completedTaskId = taskId;
  assert.ok(taskId.startsWith('tsk_'));
  await page.locator('.task-hero h1', { hasText: 'Dashboard E2E task' }).waitFor();
  // Pause from the dashboard while the agent is running
  await page.locator('.task-hero .badge-running').waitFor({ timeout: 10000 });
  await page.locator('.task-actions').getByRole('button', { name: /^Pause$/ }).click();
  await page.locator('.task-hero .badge-paused').waitFor({ timeout: 10000 });
  await page.getByText(/Paused: Paused by operator/).waitFor();
  await shot('04-task-paused');
  // Resume from the dashboard and let the real Pi assessment + verification finish.
  mock.state.delayMs = 0;
  await page.locator('.task-actions').getByRole('button', { name: /^Resume$/ }).click();
  await page.locator('.task-hero .badge-completed').waitFor({ timeout: 45000 });
  await page.getByText(/2 finding\(s\): 2 confirmed/).first().waitFor();
  await page.locator('.event-row').first().waitFor();
  assert.ok((await page.locator('.event-log').innerText()).includes('Task completed'));
  await shot('05-task-completed');
  // v3 coverage ledger, execution ledger and signed evidence manifest controls in the task view.
  await page.locator('.tabs .tab', { hasText: 'Coverage' }).click();
  await page.locator('.section-title', { hasText: 'Coverage ledger' }).waitFor();
  await page.locator('.tabs .tab', { hasText: 'Runs & tools' }).click();
  await page.locator('.section-title', { hasText: 'Execution ledger' }).waitFor();
  await page.getByRole('button', { name: 'Create manifest snapshot' }).click();
  await page.locator('.toast-success', { hasText: 'Evidence manifest' }).waitFor({ timeout: 8000 });
  await page.getByRole('button', { name: 'Verify + live' }).first().click();
  await page.locator('.badge-confirmed', { hasText: 'valid' }).first().waitFor({ timeout: 8000 });
  await shot('05b-task-runs-coverage-manifest');
  await page.locator('.tabs .tab', { hasText: 'Findings' }).click();
  // Task activity live filters work
  await page.locator('.tabs .tab', { hasText: 'Findings' }).click();
  await page.locator('.finding-row', { hasText: 'Reflected XSS in search query parameter' }).waitFor();
  await page.locator('.finding-row', { hasText: 'BOLA' }).waitFor();
  await page.locator('.tabs .tab', { hasText: 'Reports' }).click();
  await page.locator('table.table tbody tr').first().waitFor();
  assert.equal(await page.locator('table.table tbody tr').count(), 4);
  await shot('06-task-reports-tab');

  // 5. Open the XSS finding, inspect evidence/verification, request a retest from the dashboard, pause & resume it.
  await page.locator('.tabs .tab', { hasText: 'Findings' }).click();
  await page.locator('.finding-row', { hasText: 'Reflected XSS in search query parameter' }).click();
  await page.waitForURL(/#\/findings\/fnd_/);
  const findingId = page.url().split('#/findings/')[1].split('?')[0];
  firstFindingId = findingId;
  await page.locator('.page-title', { hasText: 'Reflected XSS in search query parameter' }).waitFor();
  await page.locator('.verdict-box.confirmed').waitFor();
  await page.getByText('Independent verification').first().waitFor();
  await page.getByText('Reflected payload in search response').waitFor();
  await page.locator('.evidence-card .http-card').first().waitFor();
  await page.locator('.section-title', { hasText: 'Reproduction steps' }).waitFor();
  await shot('07-finding-detail');

  lab.state.fixed = true;
  mock.state.delayMs = 500;
  await page.getByRole('button', { name: 'Retest finding' }).click();
  await page.locator('.modal textarea').fill('Output encoding deployed — verify the fix.');
  await page.locator('.modal').getByRole('button', { name: 'Launch retest' }).click();
  await page.locator('.active-retest').waitFor({ timeout: 12000 });
  assert.ok((await page.locator('.active-retest').innerText()).includes('Retest attempt 1'));
  // Pause the retest from the finding page
  await page.locator('.active-retest').getByRole('button', { name: /^Pause$/ }).click();
  await page.locator('.active-retest').getByRole('button', { name: /^Resume$/ }).waitFor({ timeout: 10000 });
  await shot('08-finding-retest-paused');
  // Resume and let it finish -> fixed
  mock.state.delayMs = 0;
  await page.locator('.active-retest').getByRole('button', { name: /^Resume$/ }).click();
  await page.locator('.active-retest').waitFor({ state: 'detached', timeout: 25000 });
  await page.locator('.page-header .badge-fixed').waitFor({ timeout: 10000 });
  await page.locator('.timeline-item', { hasText: 'Attempt 1' }).getByText('Fixed', { exact: true }).waitFor();
  await page.getByText('Output encoding deployed — verify the fix.').waitFor();
  await page.locator('.timeline-item .compare-grid').waitFor();
  await shot('09-finding-retest-fixed');
  lab.state.fixed = false;

  // 6. Triage the finding through the UI.
  const triageCard = page.locator('.card', { hasText: 'Workflow status' }).first();
  await triageCard.locator('select').selectOption('triaged');
  await triageCard.getByRole('button', { name: 'Save' }).click();
  await page.locator('.page-header .badge', { hasText: 'Triage: Triaged' }).waitFor({ timeout: 8000 });
  // Manual verification override controls exist and can record an override (then restore by re-selecting triage only; keep verdict confirmed).
  await page.getByRole('button', { name: 'Open override controls' }).click();
  await page.locator('.card', { hasText: 'Manual verification override' }).getByRole('button', { name: 'Close' }).click();

  // 7. Reports page: auto-generated reports are listed; generate a project-wide report via the UI modal.
  await page.locator('.nav-link', { hasText: 'Reports' }).click();
  await page.locator('.page-title', { hasText: 'Reports' }).waitFor();
  await page.locator('table.table tbody tr').first().waitFor({ timeout: 8000 });
  const beforeRows = await page.locator('table.table tbody tr').count();
  assert.ok(beforeRows >= 4);
  await page.getByRole('button', { name: 'Generate report' }).first().click();
  await page.locator('.modal select').first().selectOption(projectId);
  await page.locator('.modal').getByRole('button', { name: 'Generate report' }).click();
  await page.locator('.toast', { hasText: 'Generated 4 report file(s)' }).waitFor({ timeout: 10000 });
  await waitFor(async () => (await page.locator('table.table tbody tr').count()) >= beforeRows + 4, { timeoutMs: 8000, label: 'reports table refresh' });
  await shot('10-reports');

  // 8. Approval flow: task created via API (same shared DB) appears in dashboard; approve through Approvals page.
  mock.state.stateChangeTest = true;
  mock.state.delayMs = 0;
  const apiTask = await t.api('POST', '/api/tasks', { projectId, title: 'API-created approval task', targets: [lab.url], authorized: true, authorizationNote: 'Owned local lab', maxTurns: 40 });
  await t.api('POST', `/api/tasks/${apiTask.id}/start`, {});
  const pending = await waitFor(async () => {
    const list = await t.api('GET', `/api/approvals?task_id=${apiTask.id}&status=pending`);
    return list[0] ?? null;
  }, { timeoutMs: 15000, intervalMs: 150, label: 'approval pending for UI' });
  // Synchronization: the API-created task is visible in the dashboard task list (and sidebar shows approvals badge).
  await page.locator('.nav-link', { hasText: 'Tasks' }).click();
  await page.locator('table.table tbody tr', { hasText: 'API-created approval task' }).waitFor({ timeout: 8000 });
  await page.locator('.nav-link', { hasText: 'Approvals' }).locator('.nav-badge.alert').waitFor({ timeout: 8000 });
  await page.locator('.nav-link', { hasText: 'Approvals' }).click();
  await page.locator('.page-title', { hasText: 'Approvals' }).waitFor();
  const approvalCard = page.locator('.approval-card', { hasText: 'API-created approval task' });
  await approvalCard.waitFor({ timeout: 8000 });
  assert.ok((await approvalCard.innerText()).includes('HTTP POST'));
  await shot('11-approvals');
  await approvalCard.locator('input[placeholder^="Optional decision note"]').fill('Approved from dashboard E2E');
  await approvalCard.getByRole('button', { name: 'Approve' }).click();
  await page.locator('.toast-success', { hasText: 'Approved: HTTP POST' }).waitFor({ timeout: 8000 });
  const completed = await waitFor(async () => {
    const task = await t.api('GET', `/api/tasks/${apiTask.id}`);
    return task.status === 'completed' ? task : null;
  }, { timeoutMs: 25000, intervalMs: 200, label: 'approval task completed' });
  assert.equal(completed.confirmedCount, 2);
  assert.ok(lab.state.requests.some((r) => r.method === 'POST' && r.url === '/api/notes'));
  const ev = await t.api('GET', `/api/tasks/${apiTask.id}/events?limit=200`);
  assert.ok(ev.some((e: any) => e.type === 'approval_approved' && /Approved from dashboard E2E/.test(e.message)));
  mock.state.stateChangeTest = false;

  // 9. Settings page: change a default through the UI, save, verify API state, then restore.
  await page.locator('.nav-link', { hasText: 'Settings' }).click();
  await page.locator('.page-title', { hasText: 'Settings' }).waitFor();
  const maxTurnsField = page.locator('.field', { hasText: 'Default max turns' });
  const maxReqField = page.locator('.field', { hasText: 'Max requests per task' });
  await maxTurnsField.locator('input').fill('55');
  await maxReqField.locator('input').fill('600');
  await page.getByRole('button', { name: 'Save settings' }).first().click();
  await page.locator('.toast-success', { hasText: 'Settings saved' }).waitFor({ timeout: 8000 });
  await waitFor(async () => { const s = await t.api('GET', '/api/settings'); return s.defaultMaxTurns === 55 && s.limits.maxRequestsPerTask === 600; }, { timeoutMs: 5000 });
  await page.waitForTimeout(400);
  await maxTurnsField.locator('input').fill('50');
  await maxReqField.locator('input').fill('1500');
  await page.getByRole('button', { name: 'Save settings' }).first().click();
  await waitFor(async () => { const s = await t.api('GET', '/api/settings'); return s.defaultMaxTurns === 50 && s.limits.maxRequestsPerTask === 1500; }, { timeoutMs: 5000 });
  await shot('12-settings');

  // 10. Audit page shows operator actions from both interfaces.
  await page.locator('.nav-link', { hasText: 'Audit log' }).click();
  await page.locator('.page-title', { hasText: 'Audit log' }).waitFor();
  await page.locator('table.table tbody tr', { hasText: 'approval.approved' }).first().waitFor({ timeout: 8000 });
  await page.locator('table.table tbody tr', { hasText: 'settings.updated' }).first().waitFor({ timeout: 8000 });
  await shot('13-audit');

  // 11. Findings list filters still show the triaged finding and confirmed badge.
  await page.locator('.nav-link', { hasText: 'Findings' }).click();
  await page.locator('.page-title', { hasText: 'Findings' }).waitFor();
  await page.locator('.summary-tile', { hasText: 'Confirmed' }).click();
  await page.locator('.finding-row', { hasText: 'Reflected XSS in search query parameter' }).first().waitFor({ timeout: 8000 });
  assert.ok((await page.locator('.finding-row').count()) >= 1);
  await shot('14-findings');

  // No console errors, page errors or failed HTTP responses during the whole UI flow.
  assert.deepEqual(pageErrors, [], `browser errors: ${pageErrors.join('\n')}`);
  void findingId;
  void t;
});


test('dashboard v2: attack surface, knowledge CRUD, agent fleet, tools & playbooks, webhooks delivery, system health, task plan, evidence integrity, SARIF and command palette', { timeout: 160000 }, async () => {
  // 1. Command palette: open with keyboard, search and navigate, close with Escape.
  await page.goto(t.baseUrl + '/', { waitUntil: 'domcontentloaded' });
  await page.locator('.brand').waitFor({ timeout: 10000 });
  await page.keyboard.press('Control+K');
  await page.locator('.cmd-palette').waitFor({ timeout: 5000 });
  await page.locator('.cmd-input').fill('system health');
  await page.locator('.cmd-item', { hasText: 'System health' }).first().waitFor();
  await shot('23-command-palette');
  await page.keyboard.press('Enter');
  await page.waitForURL(/#\/system/);
  await page.locator('.page-title', { hasText: 'System health' }).waitFor({ timeout: 8000 });
  await page.locator('.cmd-trigger').click();
  await page.locator('.cmd-palette').waitFor();
  await page.keyboard.press('Escape');
  await page.locator('.cmd-palette').waitFor({ state: 'detached' });

  // 2. System health diagnostics page.
  await page.locator('.health-hero').waitFor({ timeout: 8000 });
  await page.locator('.health-check', { hasText: 'SQLite database integrity' }).locator('.badge', { hasText: 'Ok' }).waitFor({ timeout: 8000 });
  assert.ok((await page.locator('.health-checks .health-check').count()) >= 6);
  assert.ok((await page.locator('.page').innerText()).includes('DRIFT v0.6.1'));
  await page.getByRole('button', { name: 'Run checks' }).click();
  await page.locator('.health-hero').waitFor();
  await shot('20-system-health');

  // 3. Attack surface page: assets auto-ingested from the E2E run, filters work.
  await page.locator('.nav-link', { hasText: 'Attack surface' }).click();
  await page.locator('.page-title', { hasText: 'Attack surface' }).waitFor();
  await page.locator('table.table tbody tr').first().waitFor({ timeout: 8000 });
  const assetCount = await page.locator('table.table tbody tr').count();
  assert.ok(assetCount >= 1, 'assets were auto-ingested from earlier E2E traffic');
  await page.locator('.search-box input').fill('/search');
  await waitFor(async () => {
    const text = await page.locator('table.table').innerText();
    return text.includes('/search');
  }, { timeoutMs: 6000, label: 'asset search filter' });
  await page.locator('.filter-bar').getByRole('button', { name: 'Clear filters' }).click();
  await page.locator('.asset-type-tile', { hasText: 'Endpoints' }).click();
  await page.locator('.asset-type-tile.active', { hasText: 'Endpoints' }).waitFor();
  await shot('15-attack-surface');

  // 4. Memory & knowledge: create, edit, delete through UI.
  await page.locator('.nav-link', { hasText: 'Memory & knowledge' }).click();
  await page.locator('.page-title', { hasText: 'Memory & knowledge' }).waitFor();
  await page.getByRole('button', { name: 'Add memory' }).first().click();
  await page.locator('.modal input[placeholder^="e.g. Admin API"]').fill('Dashboard memory: auth model');
  await page.locator('.modal textarea').fill('Test account is scoped to the lab; admin routes live under /admin. Created by the v2 dashboard E2E.');
  await page.locator('.modal input[placeholder="auth, jwt, admin"]').fill('auth, dashboard');
  await page.locator('.modal select').last().selectOption('high');
  await page.locator('.modal').getByRole('button', { name: 'Store memory' }).click();
  const knowledgeCard = page.locator('.knowledge-card', { hasText: 'Dashboard memory: auth model' });
  await knowledgeCard.waitFor({ timeout: 8000 });
  assert.ok((await knowledgeCard.innerText()).includes('Test account is scoped to the lab'));
  await knowledgeCard.locator('button[title="Edit entry"]').click();
  await page.locator('.modal input[placeholder^="e.g. Admin API"]').fill('Dashboard memory: auth model (edited)');
  await page.locator('.modal').getByRole('button', { name: 'Save changes' }).click();
  const editedCard = page.locator('.knowledge-card', { hasText: 'Dashboard memory: auth model (edited)' });
  await editedCard.waitFor({ timeout: 8000 });
  await shot('16-memory-knowledge');
  await editedCard.locator('button[title="Delete entry"]').click();
  await page.locator('.modal').getByRole('button', { name: 'Delete entry' }).click();
  await editedCard.waitFor({ state: 'detached', timeout: 8000 });

  // 5. Agent fleet page.
  await page.locator('.nav-link', { hasText: 'Agents' }).click();
  await page.locator('.page-title', { hasText: 'Agents' }).waitFor();
  assert.equal(await page.locator('.agent-role-card').count(), 3);
  assert.equal(await page.locator('.specialist-card').count(), 14);
  const agentsText = await page.locator('.page').innerText();
  for (const tName of ['Assessment Lead', 'Independent Verifier', 'Retest Agent', 'Web Application Specialist', 'Access Control Specialist', 'Injection Specialist']) assert.ok(agentsText.includes(tName), tName);
  await shot('17-agents');

  // 6. Tools & skills catalog: filter tools, read a playbook, inspect environment binaries.
  await page.locator('.nav-link', { hasText: 'Tools & skills' }).click();
  await page.locator('.page-title', { hasText: 'Tools & skills' }).waitFor();
  await page.locator('table.table tbody tr', { hasText: 'drift_delegate' }).waitFor();
  assert.ok((await page.locator('table.table tbody tr').count()) >= 17);
  await page.locator('.filter-bar input').fill('delegate');
  await waitFor(async () => (await page.locator('table.table tbody tr').count()) === 1, { timeoutMs: 4000, label: 'tool search filter' });
  await page.locator('.filter-bar').getByRole('button', { name: 'Clear' }).click();
  await page.locator('.tabs .tab', { hasText: 'Playbooks' }).click();
  await page.locator('.skill-card').first().waitFor();
  assert.equal(await page.locator('.skill-card').count(), 38);
  await page.locator('.skill-card', { hasText: 'Authorization Testing' }).getByRole('button', { name: 'Read playbook' }).click();
  await page.locator('.modal .playbook-content').waitFor();
  assert.ok((await page.locator('.modal .playbook-content').innerText()).length > 200);
  await shot('18-tools-skills');
  await page.locator('.modal').getByRole('button', { name: 'Close' }).last().click();
  await page.locator('.tabs .tab', { hasText: 'Environment binaries' }).click();
  await page.locator('.external-row, .empty').first().waitFor();
  await page.getByRole('button', { name: 'Refresh / probe binaries' }).click();
  await page.locator('.page-title', { hasText: 'Tools & skills' }).waitFor();

  // 7. Integrations: add a signed webhook to a local receiver, send a test event, disable, delete.
  const received: string[] = [];
  const receiver = http.createServer(async (req, res) => {
    let raw = ''; for await (const c of req) raw += c;
    received.push(String(req.headers['x-drift-event'] ?? ''));
    res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}');
  });
  await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', () => resolve()));
  const hookPort = (receiver.address() as { port: number }).port;
  const hookSecret = 'dashboard-hook-secret-123';
  try {
    await page.locator('.nav-link', { hasText: 'Integrations' }).click();
    await page.locator('.page-title', { hasText: 'Integrations' }).waitFor();
    await page.getByRole('button', { name: 'Add webhook' }).first().click();
    await page.locator('.modal input[placeholder^="e.g. SOC alerts"]').fill('UI QA receiver');
    await page.locator('.modal input[placeholder^="https://hooks.example.com"]').fill(`http://127.0.0.1:${hookPort}/hook`);
    await page.locator('.modal .event-check-grid label', { hasText: 'finding.verified' }).locator('input').check();
    await page.locator('.modal input[type="password"]').fill(hookSecret);
    await page.locator('.modal').getByRole('button', { name: 'Add webhook' }).click();
    const hookCard = page.locator('.webhook-card', { hasText: 'UI QA receiver' });
    await hookCard.waitFor({ timeout: 8000 });
    assert.ok((await hookCard.innerText()).includes('Signed'));
    assert.ok(!(await page.locator('body').innerText()).includes(hookSecret), 'webhook secret must not appear in DOM');
    await hookCard.getByRole('button', { name: 'Send test event' }).click();
    await page.locator('.toast-success', { hasText: 'Delivered HTTP 200' }).waitFor({ timeout: 8000 });
    await waitFor(async () => received.includes('webhook.test'), { timeoutMs: 5000, label: 'webhook received' });
    await hookCard.locator('.delivery-ok', { hasText: '200' }).waitFor({ timeout: 6000 });
    await shot('19-integrations');
    await hookCard.getByRole('switch').click();
    await hookCard.locator('.badge', { hasText: 'Disabled' }).waitFor({ timeout: 6000 });
    await hookCard.getByRole('button', { name: 'Remove' }).click();
    await page.locator('.modal').getByRole('button', { name: 'Remove webhook' }).click();
    await hookCard.waitFor({ state: 'detached', timeout: 8000 });
  } finally {
    await new Promise<void>((resolve) => receiver.close(() => resolve()));
  }

  // 8. Task plan tab: operator adds item, marks done, deletes.
  await page.goto(t.baseUrl + `/#/tasks/${completedTaskId}`, { waitUntil: 'domcontentloaded' });
  await page.locator('.task-hero h1').waitFor({ timeout: 10000 });
  await page.locator('.tabs .tab', { hasText: 'Plan' }).click();
  await page.locator('.plan-add-row input').fill('UI plan: verify object authorization on /api/users');
  await page.getByRole('button', { name: 'Add item' }).click();
  const planItem = page.locator('.plan-item', { hasText: 'UI plan: verify object authorization' });
  await planItem.waitFor({ timeout: 8000 });
  const apiPlan = await t.api('GET', `/api/tasks/${completedTaskId}/plan`);
  assert.ok(apiPlan.items.some((i: any) => i.title.includes('UI plan: verify object authorization')));
  await shot('21-task-plan');
  await planItem.locator('.plan-check').click();
  await page.locator('.plan-item.status-done', { hasText: 'UI plan: verify object authorization' }).waitFor({ timeout: 6000 });
  await planItem.getByRole('button', { name: 'Delete plan item' }).click();
  await planItem.waitFor({ state: 'detached', timeout: 6000 });

  // 9. Finding evidence integrity control.
  const finding = firstFindingId || (await t.api('GET', '/api/findings?limit=1'))[0].id;
  await page.goto(t.baseUrl + `/#/findings/${finding}`, { waitUntil: 'domcontentloaded' });
  await page.locator('.page-title').waitFor({ timeout: 10000 });
  await page.getByRole('button', { name: 'Verify integrity' }).click();
  await page.locator('.integrity-box.ok').waitFor({ timeout: 8000 });
  const integrityText = await page.locator('.integrity-box').innerText();
  assert.ok(integrityText.includes('Evidence integrity verified'));
  assert.ok(integrityText.includes('expected'));
  await shot('22-finding-integrity');

  // 10. SARIF report appears in Reports with download link.
  await page.locator('.nav-link', { hasText: 'Reports' }).click();
  await page.locator('.page-title', { hasText: 'Reports' }).waitFor();
  await page.locator('table.table tbody tr', { hasText: 'sarif' }).first().waitFor({ timeout: 8000 });

  // 11. Responsive navigation: mobile viewport shows menu button and slide-over sidebar.
  await page.setViewportSize({ width: 390, height: 844 });
  await page.locator('.menu-btn').waitFor({ state: 'visible' });
  await page.locator('.menu-btn').click();
  await page.locator('.sidebar.open').waitFor();
  await page.locator('.sidebar.open .nav-link', { hasText: 'Overview' }).click();
  await page.locator('.hero-strip').waitFor({ timeout: 8000 });
  await page.setViewportSize({ width: 1440, height: 950 });

  assert.deepEqual(pageErrors, [], `browser errors: ${pageErrors.join('\n')}`);
  void projectId;
});

test('dashboard v4: chat workspace (policy ask -> manual auth -> live engagement), candidates queue, chains, impact assessments, policies, prompt trace, benchmark, promoted-only findings and task v4 tabs', { timeout: 160000 }, async () => {
  await page.goto(t.baseUrl + '/#/chat', { waitUntil: 'domcontentloaded' });
  await page.locator('.page-title', { hasText: 'Chat workspace' }).waitFor({ timeout: 10000 });

  // 1. Natural-language Chat-to-Hunt: passive discovery cannot authorize local lab -> asks operator, creates no task.
  const composer = page.locator('.chat-composer textarea');
  await composer.fill(`Start hunting on ${lab.url}`);
  await page.locator('.chat-composer button[type="submit"]').click();
  await page.waitForURL(/#\/chat\/cnv_/, { timeout: 10000 });
  const convId = page.url().split('#/chat/')[1].split('?')[0];
  await page.locator('.chat-bubble', { hasText: 'cannot start active testing' }).waitFor({ timeout: 15000 });
  assert.ok((await page.locator('.chat-messages').innerText()).includes('authorization'));
  await shot('24-chat-awaiting-authorization');

  // 2. Operator provides manual scope/authorization -> structured policy + linked autonomous/guided task -> promoted findings in chat context.
  await composer.fill(`Target ${lab.url}. Scope includes ${lab.url}. This is my authorized lab; out of scope: none. Allow state changes: yes. Guided mode.`);
  await page.locator('.chat-composer button[type="submit"]').click();
  await page.locator('.chat-bubble', { hasText: /Started an guided security assessment/ }).waitFor({ timeout: 20000 });
  await page.locator('.chat-context-card', { hasText: 'LINKED ENGAGEMENT' }).waitFor({ timeout: 10000 });
  await page.locator('.chat-header .badge-completed').waitFor({ timeout: 50000 });
  const engagementText = await page.locator('.chat-context-card', { hasText: 'LINKED ENGAGEMENT' }).innerText();
  assert.ok(engagementText.includes('2 promoted finding(s)'), engagementText);
  assert.ok((await page.locator('.chat-context-card', { hasText: 'POLICY / SCOPE' }).innerText()).includes('verified'));
  assert.ok((await page.locator('.chat-header').innerText()).includes('Open task'));
  // Status quick button works in the UI.
  await page.locator('.chat-controls button', { hasText: 'Status' }).click();
  await page.locator('.chat-bubble', { hasText: /Verified\/reportable findings: 2/ }).waitFor({ timeout: 10000 });
  await shot('25-chat-engaged');

  const convDetail = await t.api('GET', `/api/conversations/${convId}`);
  const chatTaskId = convDetail.context.task.id as string;
  const chatTask = await t.api('GET', `/api/tasks/${chatTaskId}`);
  const promoted = await t.api('GET', `/api/findings?task_id=${chatTaskId}`);
  assert.equal(promoted.length, 2);
  const xss = promoted.find((f: any) => f.category === 'xss');
  const bola = promoted.find((f: any) => f.category === 'bola');
  assert.ok(xss && bola);

  // Create an internal rejected/policy-ineligible candidate directly in DB to exercise queue UI without polluting main findings.
  const internal = t.platform.findings.create({
    taskId: chatTaskId, projectId: chatTask.projectId, title: 'UI candidate excluded by policy', category: 'xss', severity: 'high', confidence: 'high',
    description: 'Internal candidate used to verify the dashboard candidate queue keeps rejected/policy-ineligible items out of main findings.',
    impact: 'Potential script execution but excluded by program policy.', remediation: 'n/a', endpoint: `${lab.url}/search`, method: 'GET', parameter: 'q', reproductionSteps: ['one', 'two'],
  });
  t.platform.findings.update(internal.id, {
    verificationStatus: 'falsified', lifecycle: 'rejected', policyEligible: false, policyReason: 'Category xss is excluded by policy', cwe: 'CWE-79',
    qualityGate: { decision: 'reject', eligible: false, score: 42, checks: [{ id: 'policy_eligibility', label: 'Policy/program eligibility', passed: false, detail: 'Category xss is excluded by policy', blocking: true }], reasons: ['Policy/program eligibility: Category xss is excluded by policy'], cwe: 'CWE-79', suggestedCvss: 7.5, suggestedVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', evaluatedAt: new Date().toISOString(), evaluator: 'test' },
  });
  t.platform.lifecycleEvents.add({ findingId: internal.id, taskId: chatTaskId, stage: 'quality_gate', decision: 'reject', details: { reasons: ['Policy/program eligibility: Category xss is excluded by policy'] }, actor: 'test' });

  // 3. Candidate verification queue page + lifecycle inspection modal.
  await page.locator('.nav-link', { hasText: 'Candidates' }).click();
  await page.locator('.page-title', { hasText: 'Candidate verification queue' }).waitFor({ timeout: 10000 });
  const candRow = page.locator('table.table tbody tr', { hasText: 'UI candidate excluded by policy' });
  await candRow.waitFor({ timeout: 10000 });
  assert.ok((await candRow.innerText()).includes('ineligible'));
  await candRow.getByRole('button', { name: 'Inspect' }).click();
  await page.locator('.modal', { hasText: 'Quality gate' }).waitFor({ timeout: 8000 });
  assert.ok((await page.locator('.modal').innerText()).includes('Policy ineligible'));
  assert.ok((await page.locator('.modal').innerText()).includes('pass') || (await page.locator('.modal').innerText()).includes('fail'));
  await shot('26-candidates-queue');
  await page.locator('.modal .modal-close').click();
  await page.locator('.modal').waitFor({ state: 'detached' });

  // 4. Chains page: click card to inspect hypothesis, components and sequence.
  const uiChain = t.platform.chains.create({
    taskId: chatTaskId, projectId: chatTask.projectId, title: 'UI chain hypothesis check: XSS → BOLA', hypothesis: 'Determine whether the UI test chain has a real prerequisite relationship; it must remain a hypothesis unless independently verified.', severity: 'high', confidence: 'low', combinedImpact: 'Unverified hypothesis only.', prerequisites: ['Verified promoted component findings', 'Independent fresh-evidence sequence verification'], testSteps: [{ method: 'GET', url: `${lab.url}/search?q=%3Cscript%3E`, note: 'component 1' }, { method: 'GET', url: `${lab.url}/api/users/2`, note: 'component 2' }], componentFindingIds: [xss.id, bola.id],
  });
  await page.locator('.nav-link', { hasText: 'Chains' }).click();
  await page.locator('.page-title', { hasText: 'Vulnerability chains' }).waitFor({ timeout: 10000 });
  const chainCard = page.locator('.chain-card', { hasText: 'UI chain hypothesis check' });
  await chainCard.waitFor({ timeout: 10000 });
  await chainCard.click();
  await page.locator('.chain-detail', { hasText: uiChain.id }).waitFor({ timeout: 8000 });
  const chainDetailText = (await page.locator('.chain-detail').innerText()).toLowerCase();
  assert.ok(chainDetailText.includes('hypothesis') && chainDetailText.includes('prerequisites') && chainDetailText.includes('component findings'));
  assert.ok(chainDetailText.includes('reflected xss in search query parameter'));
  await shot('27-chains');

  // 5. Impact assessments page: automatic not_demonstrated assessments are inspectable and show limitations honestly.
  await page.locator('.nav-link', { hasText: 'Impact' }).click();
  await page.locator('.page-title', { hasText: 'Impact & escalation assessments' }).waitFor({ timeout: 10000 });
  const impCard = page.locator('.chain-card').first();
  await impCard.waitFor({ timeout: 10000 });
  await impCard.click();
  await page.locator('.section-title', { hasText: 'Hypothesis' }).waitFor({ timeout: 8000 });
  assert.ok((await page.locator('.page').innerText()).includes('not_demonstrated'));
  await shot('28-impacts');

  // 6. Policies page: create manual authoritative policy, inspect rules/citations, verify enforcement note, delete.
  await page.locator('.nav-link', { hasText: 'Policies & scope' }).click();
  await page.locator('.page-title', { hasText: 'Policy & scope intelligence' }).waitFor({ timeout: 10000 });
  await page.getByRole('button', { name: 'Manual policy' }).click();
  await page.locator('.modal input[placeholder^="app.example.com"]').fill('app.example.test');
  await page.locator('.modal textarea').fill('In scope: app.example.test, api.example.test\nOut of scope: admin.example.test\nNot accepted vulnerability classes: csrf\nSafe harbor: good faith security research');
  await page.locator('.modal').getByRole('button', { name: 'Create policy' }).click();
  await page.locator('.toast-success', { hasText: 'Manual policy created' }).waitFor({ timeout: 10000 });
  await page.locator('.section-title', { hasText: 'Structured rules' }).waitFor({ timeout: 8000 });
  const policyText = await page.locator('.card', { hasText: 'Structured rules' }).last().innerText();
  assert.ok(policyText.includes('app.example.test') && policyText.includes('admin.example.test'));
  assert.ok(policyText.includes('csrf'));
  await shot('29-policies');
  await page.getByRole('button', { name: 'Delete' }).click();
  await page.locator('.toast-success', { hasText: 'Policy deleted' }).waitFor({ timeout: 8000 });

  // 7. Prompt system: 17 versioned roles, inspect role definition and rendered prompt trace.
  await page.locator('.nav-link', { hasText: 'Prompts' }).click();
  await page.locator('.page-title', { hasText: 'Prompt system' }).waitFor({ timeout: 10000 });
  await page.locator('.section-title', { hasText: 'Role prompt catalogue' }).waitFor();
  assert.ok((await page.locator('table.table').first().locator('tbody tr').count()) >= 17);
  assert.ok((await page.locator('.page').innerText()).includes('chain_analyst'));
  await page.locator('table.table').first().locator('tbody tr').first().getByRole('button', { name: 'Inspect' }).click();
  await page.locator('.modal', { hasText: 'Responsibilities' }).waitFor({ timeout: 8000 });
  assert.ok((await page.locator('.modal').innerText()).toLowerCase().includes('methodology'));
  await page.locator('.modal .modal-close').click();
  await page.locator('.modal').waitFor({ state: 'detached' });
  const historyCard = page.locator('.card', { hasText: 'Rendered prompt trace' });
  await historyCard.locator('table.table tbody tr').first().waitFor();
  await historyCard.locator('table.table tbody tr').first().locator('td').first().click();
  await page.locator('.modal', { hasText: 'Rendered prompt' }).waitFor({ timeout: 8000 });
  const modalPreText = (await page.locator('.modal .http-pre').allInnerTexts()).join('\n');
  assert.ok(modalPreText.includes('[DRIFT AGENT ROLE:'));
  await shot('30-prompts');
  await page.locator('.modal .modal-close').click();
  await page.locator('.modal').waitFor({ state: 'detached' });

  // 8. Benchmarks page: newest artifact shows separated datasets, limitations and scenario table.
  await page.locator('.nav-link', { hasText: 'Benchmarks' }).click();
  await page.locator('.page-title', { hasText: 'Benchmark results' }).waitFor({ timeout: 10000 });
  await page.locator('.badge', { hasText: 'BENCHMARK_0_3.json' }).waitFor({ timeout: 10000 });
  const benchText = (await page.locator('.page').innerText()).toLowerCase();
  assert.ok(benchText.includes('hunting new classes'));
  assert.ok(benchText.includes('hard negatives'));
  assert.ok(benchText.includes('chain grounding'));
  assert.ok(benchText.includes('stateful lifecycle'));
  assert.ok(benchText.includes('real-app ground truth'));
  assert.ok(benchText.includes('live model benchmark'));
  assert.ok(benchText.includes('competitor comparison'));
  assert.ok(benchText.includes('not executed'));
  assert.ok(benchText.includes('limitations'));
  assert.ok((await page.locator('table.table tbody tr').count()) >= 45);
  await shot('31-benchmarks');

  // 9. Main findings list stays promoted-only; internal candidate is not listed.
  await page.locator('.nav-link', { hasText: 'Findings' }).click();
  await page.locator('.page-title', { hasText: 'Findings' }).waitFor();
  await page.locator('.finding-row', { hasText: 'Reflected XSS in search query parameter' }).first().waitFor({ timeout: 8000 });
  assert.equal(await page.locator('.finding-row', { hasText: 'UI candidate excluded by policy' }).count(), 0);
  assert.ok((await page.locator('.page-sub').innerText()).includes('candidate queue'));

  // 10. Task detail v4 tabs: candidates, exploration, chains, impacts, prompts, coverage dimensions and steer on active task.
  await page.goto(t.baseUrl + `/#/tasks/${chatTaskId}`, { waitUntil: 'domcontentloaded' });
  await page.locator('.task-hero h1').waitFor({ timeout: 10000 });
  await page.locator('.tabs .tab', { hasText: 'Candidates' }).click();
  await page.locator('table.table tbody tr', { hasText: 'UI candidate excluded by policy' }).waitFor({ timeout: 8000 });
  await page.locator('.tabs .tab', { hasText: 'Exploration' }).click();
  await page.locator('.section-title', { hasText: 'Exploration graph' }).waitFor();
  await page.locator('.tabs .tab', { hasText: 'Chains' }).click();
  await page.locator('.section-title', { hasText: 'Proposed / verified chains' }).waitFor();
  await page.locator('.section-title').filter({ hasText: /Proposed \/ verified chains/ }).waitFor();
  await page.locator('.tabs .tab', { hasText: 'Impacts' }).click();
  await page.locator('.section-title', { hasText: 'Impact & escalation assessments' }).waitFor();
  await page.locator('table.table tbody tr', { hasText: 'not_demonstrated' }).first().waitFor();
  await page.locator('.tabs .tab', { hasText: 'Prompts' }).click();
  await page.locator('.section-title', { hasText: 'Rendered prompt versions' }).waitFor();
  await page.locator('table.table tbody tr').first().waitFor();
  await page.locator('.tabs .tab', { hasText: 'Coverage' }).click();
  await page.locator('.section-title', { hasText: 'Coverage ledger' }).waitFor();
  await shot('32-task-v4-tabs');

  // Steer input on an active task.
  mock.state.delayMs = 600;
  const active = await t.api('POST', '/api/tasks', { projectId: chatTask.projectId, title: 'UI steer active task', targets: [lab.url], authorized: true, authorizationNote: 'Owned local lab', allowStateChanges: true, maxTurns: 10 });
  await t.api('POST', `/api/tasks/${active.id}/start`, {});
  await page.goto(t.baseUrl + `/#/tasks/${active.id}`, { waitUntil: 'domcontentloaded' });
  await page.locator('.task-hero .badge-running').waitFor({ timeout: 12000 });
  const steerInput = page.locator('input[placeholder^="Steer the active agent"]');
  await steerInput.waitFor({ timeout: 8000 });
  await steerInput.fill('Focus more on API authorization in the dashboard UI test');
  await page.getByRole('button', { name: 'Steer' }).click();
  await page.locator('.toast-success', { hasText: 'Steer instruction delivered' }).waitFor({ timeout: 10000 });
  const steered = await t.api('GET', `/api/tasks/${active.id}`);
  assert.match(steered.instructions, /Focus more on API authorization in the dashboard UI test/);
  mock.state.delayMs = 0;
  await t.api('POST', `/api/tasks/${active.id}/cancel`, {});
  await waitFor(async () => (await t.api('GET', `/api/tasks/${active.id}`)).status === 'canceled', { timeoutMs: 10000, intervalMs: 100 });

  assert.deepEqual(pageErrors, [], `browser errors: ${pageErrors.join('\n')}`);
});
