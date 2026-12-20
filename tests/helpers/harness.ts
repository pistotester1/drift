import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { createPlatform, type Platform } from '../../src/server/platform.js';
import { startServer, type RunningServer } from '../../src/server/api/server.js';

export interface TestServer {
  platform: Platform;
  server: RunningServer;
  dataDir: string;
  baseUrl: string;
  token: string;
  request<T = any>(method: string, apiPath: string, body?: unknown, opts?: { token?: string | null; headers?: Record<string, string>; raw?: boolean; timeoutMs?: number }): Promise<{ status: number; data: T; headers: Headers; text: string }>;
  api<T = any>(method: string, apiPath: string, body?: unknown): Promise<T>;
  close(opts?: { keepFiles?: boolean }): Promise<void>;
}

export function makeTempDir(prefix = 'proofhound-test-'): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export async function startTestServer(opts: { dataDir?: string; host?: string; port?: number } = {}): Promise<TestServer> {
  const dataDir = opts.dataDir ?? makeTempDir();
  const host = opts.host ?? '127.0.0.1';
  const platform = createPlatform({ dataDir, host, port: opts.port ?? 0 });
  platform.orchestrator.recoverAfterRestart();
  const server = await startServer(platform, { host, port: opts.port ?? 0 });
  const baseUrl = server.url;
  const token = platform.apiToken;
  const request: TestServer['request'] = async (method, apiPath, body, reqOpts = {}) => {
    const headers: Record<string, string> = { accept: 'application/json', ...(reqOpts.headers ?? {}) };
    if (reqOpts.token === undefined) headers.authorization = `Bearer ${token}`;
    else if (reqOpts.token) headers.authorization = `Bearer ${reqOpts.token}`;
    let payload: string | undefined;
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    const res = await fetch(`${baseUrl}${apiPath}`, { method, headers, body: payload, signal: AbortSignal.timeout(reqOpts.timeoutMs ?? 30000) });
    const text = await res.text();
    let data: any = text;
    if (!reqOpts.raw) {
      try { data = text ? JSON.parse(text) : null; } catch { /* keep text */ }
    }
    return { status: res.status, data, headers: res.headers, text };
  };
  const api = async <T = any>(method: string, apiPath: string, body?: unknown): Promise<T> => {
    const r = await request<T>(method, apiPath, body);
    if (r.status >= 400) throw new Error(`${method} ${apiPath} failed (${r.status}): ${JSON.stringify(r.data)}`);
    return r.data;
  };
  return {
    platform,
    server,
    dataDir,
    baseUrl,
    token,
    request,
    api,
    async close(closeOpts = {}) {
      await server.close();
      try { await platform.close(); } catch { /* already closed */ }
      if (!closeOpts.keepFiles) {
        try { fs.rmSync(dataDir, { recursive: true, force: true }); } catch { /* ignore */ }
      }
    },
  };
}

export async function waitFor<T>(fn: () => Promise<T | null | undefined | false> | T | null | undefined | false, opts: { timeoutMs?: number; intervalMs?: number; label?: string } = {}): Promise<T> {
  const timeoutMs = opts.timeoutMs ?? 30000;
  const intervalMs = opts.intervalMs ?? 120;
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value as T;
    } catch (err) {
      lastError = err;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`waitFor timed out after ${timeoutMs}ms${opts.label ? ` (${opts.label})` : ''}${lastError ? `: ${(lastError as Error).message}` : ''}`);
}

export async function freePort(): Promise<number> {
  const net = await import('node:net');
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const p = (s.address() as AddressInfo).port;
      s.close(() => resolve(p));
    });
  });
}

export const MockProviderDefaults = { key: 'mock-secret-key', model: 'mock-prover' };

export async function addMockProvider(t: TestServer, mockUrl: string, opts: { name?: string; key?: string; defaultModel?: string; makeDefault?: boolean } = {}): Promise<any> {
  const provider = await t.api('POST', '/api/providers', {
    name: opts.name ?? 'Mock LLM',
    kind: 'openai-compatible',
    baseUrl: mockUrl,
    apiKey: opts.key ?? MockProviderDefaults.key,
    defaultModel: opts.defaultModel ?? MockProviderDefaults.model,
    isDefault: opts.makeDefault ?? true,
  });
  return provider;
}
