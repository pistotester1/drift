import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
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
const pageErrors: string[] = [];
const shotDir = process.env.PROOFHOUND_SCREENSHOT_DIR || '';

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
  // Task activity live filters work
  await page.locator('.tabs .tab', { hasText: 'Findings' }).click();
  await page.locator('.finding-row', { hasText: 'Reflected XSS in search query parameter' }).waitFor();
  await page.locator('.finding-row', { hasText: 'BOLA' }).waitFor();
  await page.locator('.tabs .tab', { hasText: 'Reports' }).click();
  await page.locator('table.table tbody tr').first().waitFor();
  assert.equal(await page.locator('table.table tbody tr').count(), 3);
  await shot('06-task-reports-tab');

  // 5. Open the XSS finding, inspect evidence/verification, request a retest from the dashboard, pause & resume it.
  await page.locator('.tabs .tab', { hasText: 'Findings' }).click();
  await page.locator('.finding-row', { hasText: 'Reflected XSS in search query parameter' }).click();
  await page.waitForURL(/#\/findings\/fnd_/);
  const findingId = page.url().split('#/findings/')[1].split('?')[0];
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
  assert.ok(beforeRows >= 3);
  await page.getByRole('button', { name: 'Generate report' }).first().click();
  await page.locator('.modal select').first().selectOption(projectId);
  await page.locator('.modal').getByRole('button', { name: 'Generate report' }).click();
  await page.locator('.toast', { hasText: 'Generated 3 report file(s)' }).waitFor({ timeout: 10000 });
  await waitFor(async () => (await page.locator('table.table tbody tr').count()) >= beforeRows + 3, { timeoutMs: 8000, label: 'reports table refresh' });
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
  await maxTurnsField.locator('input').fill('55');
  await page.getByRole('button', { name: 'Save settings' }).first().click();
  await page.locator('.toast-success', { hasText: 'Settings saved' }).waitFor({ timeout: 8000 });
  assert.equal((await t.api('GET', '/api/settings')).defaultMaxTurns, 55);
  await maxTurnsField.locator('input').fill('50');
  await page.getByRole('button', { name: 'Save settings' }).first().click();
  await waitFor(async () => (await t.api('GET', '/api/settings')).defaultMaxTurns === 50, { timeoutMs: 5000 });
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
