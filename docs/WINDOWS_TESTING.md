# DRIFT Windows Compatibility & Validation (v3–v5)

DRIFT targets Windows, Linux and macOS from the same Node.js codebase. This page records what is implemented, what was validated with real win32 Node under Wine, how to reproduce it, and what remains untested on native Windows.

## Validation environment

- Host: Linux sandbox (no native Windows VM/ISO, no hosted CI run available for this delivery).
- Compatibility layer: **Wine 10.0** (`wine64`).
- Windows runtime: official **Node.js v22.23.3 win-x64** (`node.exe`), reporting `process.platform === "win32"`, `process.arch === "x64"`.
- Setup notes: Windows paths map through Wine's `Z:` drive (`Z:\data\workspace\drift`). Wine console pipe behavior can produce Node `EBADF` on stderr, so the automated Wine test redirects stdout/stderr to files; normal Windows consoles/pipes are unaffected.

```bash
mkdir -p /var/tmp/win && cd /var/tmp/win
curl -fsSL -o node.zip https://nodejs.org/dist/v22.23.3/node-v22.23.3-win-x64.zip
unzip -q node.zip
WINEPREFIX=/var/tmp/win/prefix /usr/lib/wine/wine64 \
  'Z:\var\tmp\win\node-v22.23.3-win-x64\node.exe' --version   # v22.23.3
```

## Windows-specific implementation points

| Area | Implementation |
| --- | --- |
| Node/SQLite | Requires Node ≥ 22.19; built-in `node:sqlite` avoids native compilation/prebuild issues |
| Data directory | `%LOCALAPPDATA%\DRIFT` by default (or `DRIFT_HOME` / `--data-dir`); POSIX chmod hardening skipped on win32 |
| CLI launcher | `bin/drift.js` uses Node + dynamic import; works via `node bin\drift.js`, `npm link`/bin shims, or `npx` |
| Daemon start | `child_process.spawn(process.execPath, [bin, 'serve', ...], { detached: true, windowsHide: true, stdio: ['ignore', logFd, logFd] })`, readiness polling |
| Daemon stop | Authenticated `POST /api/system/shutdown` (pauses/checkpoints tasks, closes browser/server/DB); no POSIX signals required |
| Pi agent process | Spawns `process.execPath` with Pi RPC bundle + `path.join` extension path; scrubbed env preserves `SystemRoot`, `ComSpec`, `PATHEXT`, `APPDATA`, `LOCALAPPDATA`, `TEMP`, `TMP`, `USERPROFILE`; `windowsHide: true` |
| Process control | Pause/cancel use Pi RPC `abort` + `stdin.end()` + `child.kill(...)`; resume waits for cleanup before launching session resume; specialist aux runs killed/cleaned with primary |
| Paths/containment | `node:path` everywhere; per-task agent/session/workspace/browser-profile dirs; report/evidence paths DB-contained; `path.relative` checks work across separators |
| Browser discovery | `DRIFT_BROWSER_PATH`, Playwright cache, then `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`, `%LOCALAPPDATA%` Chrome/Edge/Chromium paths |
| Fonts/dashboard | Fonts bundled under `web/dist/fonts` (no network font fetch); Vite output loads identically on Windows |
| Scripts | `npm install`, `npm run build`, `npm run test:*`, `npm run typecheck` are plain cross-platform Node/npm commands |

## Automated win32 test

`tests/windows-wine.test.ts` (skipped unless explicitly enabled) runs the Windows `node.exe` CLI against live local lab + mock LLM servers and executes:

1. `doctor --json` → `platform: win32`, core checks pass, Pi bundle + extension found under Windows paths.
2. `start --json` → detached Windows Node daemon becomes healthy; `status --json` reports `win32`, `v22.23.3`.
3. `providers add` + `providers test --json` → key encrypted, connection OK, 2 models refreshed.
4. `projects create`.
5. `tasks create ... --start` + `tasks watch --json` → real Windows Node spawns Pi child processes; assessment through gateway; independent verifier confirms 2 findings with fresh verifier traffic; auto-generated reports in **Markdown, HTML, JSON and SARIF**.
6. `reports download --out Z:\...` writes Markdown on Windows layout; content includes the XSS finding.
7. Lab fix toggled; `findings retest` + `tasks watch --json` → retest submits `fixed` with fresh evidence; retest record completed.
8. **v2/v3 CLI parity on win32:** `agents` (8 specialists), `tools` (includes `drift_delegate`, `drift_test`, `drift_tool`), `skills show authz-testing`, `assets summary/list`, `knowledge add/update/delete`, `plan add/update/delete`, `findings integrity`, `reports create --format sarif` + show/download; v3: `settings set --max-requests-per-task/--max-tool-calls`, `tasks runs/traffic/coverage`, `evidence create/list/verify --live`, `adapters list`, `assets edges`, `system health` governor/adapters/version 3.0.0.
9. Pause/resume on Windows with slow mock → `paused`, `resume`, `watch` → completes with 2 confirmed findings.
10. `stop`, `start` again → completed task history and encrypted provider key persist across daemon restart; `stop` again → health unreachable.

Run it:

```bash
npm run build:server
DRIFT_WINE_TEST=1 \
DRIFT_WINE_PREFIX=/var/tmp/win/prefix \
DRIFT_WIN_NODE='Z:\var\tmp\win\node-v22.23.3-win-x64\node.exe' \
npm run test:wine
```

Optional env: `DRIFT_WINE_BIN` (default `/usr/lib/wine/wine64`), `DRIFT_WIN_NODE_VERSION` (default `v22.23.3`), `DRIFT_WINE_KEEP=1` to preserve temp dirs for inspection.

**Latest result (2026-12-21, product 0.3.0 / schema v5):** **1 passed, 0 failed, 0 skipped** on win32 Node v22.23.3 / Wine 10.0 (~122.4s final run; timings vary under host load, earlier 0.2.1/0.3.0 runs passed ~61–83s; an initial 0.2.1 run hit the 60s `tasks watch --json` harness timeout under load and watch timeouts were raised to 90s without changing assertions). Revalidates the full flow (0.2.0: 1 passed ~82.5s; 0.1.2: 1 passed ~73.9s; 0.1.1: 1 passed ~74.3s), including CLI parity, evidence manifests, coverage/runs/traffic ledgers, limits, adapters catalogue, health and SARIF. See [TEST_REPORT.md](TEST_REPORT.md). Historical v3 result (2026-12-20): same automated flow passed. See [TEST_REPORT.md](TEST_REPORT.md).

## Windows browser validation status

- Browser discovery/path logic for Chrome/Edge/Chromium on Windows is unit-tested (`browserCandidates(..., 'win32')`).
- Actual headless Chromium browser-tool execution and the dashboard Playwright E2E (including all v2 pages, command palette and responsive checks) were validated on **Linux** with `/usr/bin/chromium` only. No Windows Chrome/Edge executable was installed inside the Wine prefix, so browser tools reported unavailable in the Windows runtime (`doctor` optional check false) and were not exercised under win32.
- The dashboard itself was manually loaded against the Windows Node daemon in earlier validation (overview live SSE, Windows-created task/finding, zero console/page/HTTP errors). The final v3 UI E2E (24 screenshots) ran on Linux only.

## Not tested on native Windows

- Native Windows 10/11 OS behavior (Wine is a compatibility layer, not a Windows kernel).
- Native `windows-latest` GitHub Actions run: workflow is provided at `docs/ci-example.yml` (identical local file at `.github/workflows/ci.yml`) including Ubuntu + Windows matrix, typecheck, full tests, benchmark and doctor. It was not executed/uploaded in this environment: no hosted run, and pushing `workflow` files requires a GitHub token with `workflow` scope (current OAuth scopes: `gist, read:org, repo`; run `gh auth refresh -h github.com -s workflow` then commit/push the file).
- NTFS ACL hardening of data directory/master key (default user-profile permissions apply), Defender/firewall interactions, native ConPTY hidden prompt behavior, process-tree termination semantics beyond Node `child.kill` under Wine.
- Windows GUI desktop browser tests (see above).

If you have a native Windows machine:

```powershell
npm install
npm run build
npm run typecheck
npm test
```

This runs the same suite (unit, API, gateway, browser, real-Pi E2E + delegation, lifecycle, CLI v2, dashboard E2E, v2 capabilities) on native Windows. Report any platform-specific failure with `drift doctor --json`, `drift system health --json` and the test log.


## v5 Windows/Wine validation result (2026-12-21)

Executed against real Windows Node under Wine in this environment (not skipped):

```bash
DRIFT_WINE_TEST=1 \
DRIFT_WINE_PREFIX=/var/tmp/win/prefix \
DRIFT_WIN_NODE=/var/tmp/win/node-v22.23.3-win-x64/node.exe \
DRIFT_WINE_BIN=/usr/lib/wine/wine64 \
DRIFT_WIN_NODE_VERSION=v22.23.3 \
node --test --test-concurrency=1 dist/tests/windows-wine.test.js
```

Result: **PASS** (1 test, 0 failed, ~150.5s). The test exercised daemon start/persist/restart/stop, encrypted provider add/test, real Pi assessment + mandatory validator/verifier/automatic retest + 4 reports, retest fixed, v2/v3 CLI parity, pause/resume, graceful stop, and Windows health/version `5.0.0` with 38 playbooks. Caveat: Wine is a compatibility layer, not native Windows hardware or hosted Windows CI; native Windows CI remains unexecuted because hosted Actions could not be triggered (token lacks `workflow` scope).
