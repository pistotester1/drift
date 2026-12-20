import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

/** Resolve the package root for both src (tsx) and dist builds. */
export function packageRoot(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  // src/server -> ../.. ; dist/src/server -> ../../..
  const candidates = [path.resolve(here, '../..'), path.resolve(here, '../../..')];
  for (const c of candidates) {
    if (fs.existsSync(path.join(c, 'package.json')) && fs.existsSync(path.join(c, 'src', 'agent', 'extension.mjs'))) return c;
  }
  return candidates[candidates.length - 1];
}

export function defaultDataDir(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform, homedir = os.homedir()): string {
  if (env.DRIFT_HOME) return path.resolve(env.DRIFT_HOME);
  if (platform === 'win32') {
    return path.join(env.LOCALAPPDATA || path.join(homedir, 'AppData', 'Local'), 'DRIFT');
  }
  if (platform === 'darwin') {
    return path.join(homedir, 'Library', 'Application Support', 'DRIFT');
  }
  return path.join(env.XDG_DATA_HOME || path.join(homedir, '.local', 'share'), 'drift');
}

export interface ServerConfig {
  host: string;
  port: number;
  dataDir: string;
  piCliPath: string;
  extensionPath: string;
  /** Port actually bound (resolved after listen when port was 0). */
  baseUrl: string;
  isLoopbackHost: boolean;
}

export const DEFAULT_HOST = '127.0.0.1';
export const DEFAULT_PORT = 4310;

export function piCliPath(): string {
  const root = packageRoot();
  return path.join(root, 'node_modules', '@earendil-works', 'pi-coding-agent', 'dist', 'bundle', 'cli.js');
}

export function extensionPath(): string {
  return path.join(packageRoot(), 'src', 'agent', 'extension.mjs');
}

export function webDistDir(): string {
  return path.join(packageRoot(), 'web', 'dist');
}

export function skillsDir(): string {
  return path.join(packageRoot(), 'skills');
}

export function isLoopback(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '0:0:0:0:0:0:0:1';
}

export interface RuntimePaths {
  dataDir: string;
  dbFile: string;
  masterKeyFile: string;
  apiTokenFile: string;
  pidFile: string;
  serverInfoFile: string;
  evidenceDir: string;
  reportsDir: string;
  workspaceDir: string;
  logsDir: string;
  tasksDir: string;
  tmpDir: string;
  browserProfilesDir: string;
}

export function runtimePaths(dataDir: string): RuntimePaths {
  return {
    dataDir,
    dbFile: path.join(dataDir, 'drift.db'),
    masterKeyFile: path.join(dataDir, 'master.key'),
    apiTokenFile: path.join(dataDir, 'api-token'),
    pidFile: path.join(dataDir, 'server.pid'),
    serverInfoFile: path.join(dataDir, 'server.json'),
    evidenceDir: path.join(dataDir, 'evidence'),
    reportsDir: path.join(dataDir, 'reports'),
    workspaceDir: path.join(dataDir, 'workspaces'),
    logsDir: path.join(dataDir, 'logs'),
    tasksDir: path.join(dataDir, 'tasks'),
    tmpDir: path.join(dataDir, 'tmp'),
    browserProfilesDir: path.join(dataDir, 'browser-profiles'),
  };
}

export function ensureRuntimeDirs(paths: RuntimePaths): void {
  for (const dir of [paths.dataDir, paths.evidenceDir, paths.reportsDir, paths.workspaceDir, paths.logsDir, paths.tasksDir, paths.tmpDir, paths.browserProfilesDir]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  // Tighten permissions on POSIX (no-op semantics on Windows).
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(paths.dataDir, 0o700);
    } catch {
      /* best effort */
    }
  }
}

export function envInt(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) ? n : fallback;
}
