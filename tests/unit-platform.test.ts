import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { defaultDataDir, isLoopback, packageRoot, runtimePaths, webDistDir, piCliPath, extensionPath } from '../src/server/config.js';
import { browserCandidates } from '../src/server/tools/browser.js';

test('platform: data directory resolution for Windows, macOS and Linux environments', () => {
  assert.equal(defaultDataDir({ PROOFHOUND_HOME: '/custom/ph' }, 'linux', '/home/u'), path.resolve('/custom/ph'));
  assert.equal(defaultDataDir({ LOCALAPPDATA: 'C:\\Users\\alice\\AppData\\Local' }, 'win32', 'C:\\Users\\alice'), path.join('C:\\Users\\alice\\AppData\\Local', 'ProofHound'));
  assert.equal(defaultDataDir({ LOCALAPPDATA: '', USERPROFILE: 'C:\\Users\\bob' }, 'win32', 'C:\\Users\\bob'), path.join('C:\\Users\\bob', 'AppData', 'Local', 'ProofHound'));
  assert.equal(defaultDataDir({ XDG_DATA_HOME: '/x/data' }, 'linux', '/home/u'), path.join('/x/data', 'proofhound'));
  assert.equal(defaultDataDir({}, 'linux', '/home/u'), path.join('/home/u', '.local', 'share', 'proofhound'));
  assert.equal(defaultDataDir({}, 'darwin', '/Users/u'), path.join('/Users/u', 'Library', 'Application Support', 'ProofHound'));
  const paths = runtimePaths('/data/ph');
  for (const key of ['dbFile', 'masterKeyFile', 'apiTokenFile', 'pidFile', 'serverInfoFile'] as const) {
    assert.ok(paths[key].startsWith(path.resolve('/data/ph')), `${key} stays inside data dir`);
  }
  assert.ok(paths.evidenceDir.endsWith('evidence'));
  assert.ok(paths.browserProfilesDir.endsWith('browser-profiles'));
});

test('platform: loopback detection and browser discovery on Linux, Windows and macOS', () => {
  for (const h of ['127.0.0.1', 'localhost', '::1', '[::1]', 'LOCALHOST']) assert.equal(isLoopback(h), true, h);
  for (const h of ['0.0.0.0', '192.168.1.4', 'example.com', '::']) assert.equal(isLoopback(h), false, h);
  const win = browserCandidates({ LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local', PROGRAMFILES: 'C:\\Program Files', 'PROGRAMFILES(X86)': 'C:\\Program Files (x86)' }, 'win32');
  assert.ok(win.some((p) => p.includes('Google') && p.endsWith('chrome.exe')));
  assert.ok(win.some((p) => p.includes('Microsoft') && p.endsWith('msedge.exe')));
  const custom = browserCandidates({ PROOFHOUND_BROWSER_PATH: '/custom/chrome' }, 'linux');
  assert.equal(custom[0], '/custom/chrome');
  assert.ok(custom.some((p) => p === '/usr/bin/chromium' || p.includes('chromium') || p.includes('chrome')));
  const mac = browserCandidates({}, 'darwin');
  assert.ok(mac.some((p) => p.includes('Google Chrome.app') || p.includes('Chromium.app')));
});

test('platform: package layout paths exist for the Pi harness and gateway extension (no shell assumptions)', () => {
  const root = packageRoot();
  assert.ok(root.length > 0);
  assert.equal(path.isAbsolute(piCliPath()), true);
  assert.equal(path.isAbsolute(extensionPath()), true);
  assert.ok(piCliPath().includes(path.join('@earendil-works', 'pi-coding-agent', 'dist', 'bundle', 'cli.js')));
  assert.ok(extensionPath().endsWith(path.join('src', 'agent', 'extension.mjs')));
  assert.ok(webDistDir().endsWith(path.join('web', 'dist')));
});
