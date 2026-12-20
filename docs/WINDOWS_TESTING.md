# Windows Compatibility & Validation

ProofHound targets Windows, Linux and macOS with the same Node.js codebase. This page records exactly what was implemented, what was tested, how to reproduce it, and what remains untested.

## Environment used for validation

- Host: Linux sandbox (no native Windows VM/ISO available, no `gh` credentials for a hosted Windows runner).
- Compatibility layer: **Wine 10.0** (`wine64`).
- Windows runtime: **Node.js v22.23.3 win-x64** (`node.exe` from the official nodejs.org zip), executing inside Wine. Node reports `process.platform === "win32"` and `process.arch === "x64"`.
- Reproduce setup (Linux host with Wine installed):

```bash
mkdir -p /var/tmp/win && cd /var/tmp/win
curl -fsSL -o node.zip https://nodejs.org/dist/v22.23.3/node-v22.23.3-win-x64.zip
unzip -q node.zip
WINEPREFIX=/var/tmp/win/prefix /usr/lib/wine/wine64 \
  'Z:\var\tmp\win\node-v22.23.3-win-x64\node.exe' --version   # v22.23.3
```

Windows paths map through Wine's `Z:` drive (`Z:\data\workspace\proofhound`).

## Windows-specific implementation points

| Area | Implementation |
| --- | --- |
| Node version | Requires Node ≥ 22.19; built-in `node:sqlite` avoids native compilation/prebuild issues on Windows |
| Data directory | `%LOCALAPPDATA%\ProofHound` by default (or `PROOFHOUND_HOME` / `--data-dir`); `fs.chmodSync` hardening is skipped on win32 |
| CLI launcher | `bin/proofhound.js` uses `node` + dynamic import; works via `node bin\proofhound.js`, `npm link`/npm bin shims, or `npx` |
| Daemon start | `child_process.spawn(process.execPath, [bin, 'serve', ...], {detached:true, windowsHide:true, stdio:['ignore', logFd, logFd]})`, log file under data dir, readiness polling |
| Daemon stop | Authenticated `POST /api/system/shutdown` (graceful task checkpointing, browser close, server close, DB close) instead of POSIX signals; start/stop/restart verified on win32 |
| Pi agent process | Spawns `process.execPath` (Windows `node.exe`) with the Pi RPC bundle and an extension path built by `path.join`; environment scrubbing preserves `SystemRoot`, `ComSpec`, `PATHEXT`, `APPDATA`, `LOCALAPPDATA`, `TEMP`, `TMP`, `USERPROFILE`, etc.; `windowsHide: true` |
| Process control | Pause/cancel use Pi RPC `abort` + `stdin.end()` + `child.kill('SIGTERM'/'SIGKILL')` (Node emulates termination on Windows); resume waits for old process cleanup before launching the next process with the same session file |
| Paths | All internal paths use `node:path`; per-task agent/session/workspace/browser-profile paths work with backslashes; reports/evidence use DB-contained paths; `path.relative` containment checks work across separators |
| Browser discovery | `browserCandidates()` checks `PROOFHOUND_BROWSER_PATH`, Playwright cache, then `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`, `%LOCALAPPDATA%` paths for Chrome, Edge and Chromium (`chrome.exe`, `msedge.exe`) |
| Terminal behavior | CLI uses ANSI colors via picocolors (NO_COLOR-aware), tables with plain text widths, hidden secret prompt uses raw TTY mode (or `--key-stdin` in non-TTY), REPL uses Node readline. In the Wine validation console we redirected stdout/stderr to files because Wine's pipe handles occasionally produce Node `EBADF` on stderr; normal Windows consoles/pipes are not affected by Wine's limitation |
| Scripts | `npm install`, `npm run build`, `npm run test:*` are plain cross-platform Node/npm commands (no bash-only build steps) |

## Automated win32 test

`tests/windows-wine.test.ts` (skipped unless explicitly enabled) runs the Windows `node.exe` CLI against live local lab + mock LLM servers and executes:

1. `doctor --json` → `platform: win32`, core checks pass, Pi bundle + extension found under Windows paths.
2. `start --json` → detached Windows Node daemon becomes healthy; `status --json` reports `win32`, `v22.23.3`.
3. `providers add` + `providers test --json` → key encrypted, connection test OK, 2 models refreshed.
4. `projects create`.
5. `tasks create ... --start` + `tasks watch --json` → real Windows Node spawns Pi child processes; assessment agent calls scope/http/recon/save tools through the gateway; independent verifier confirms 2 findings with fresh verifier traffic; auto reports (Markdown/HTML/JSON) generated.
6. `reports download --out Z:\...` writes report on Windows layout; content includes the XSS finding.
7. Lab remediation toggled; `findings retest` + `tasks watch --json` → retest agent submits `fixed` with fresh evidence; retest record shows `fixed`/`completed`.
8. Real pause/resume on Windows: slow mock → `tasks pause` (`paused`), `tasks resume`, `tasks watch` → completes with 2 confirmed findings.
9. `stop`, `start` again → completed task history and encrypted provider key persist across daemon restart; `stop` again → health unreachable.

Run it:

```bash
npm run build:server
PH_WINE_TEST=1 \
PH_WINE_PREFIX=/var/tmp/win/prefix \
PH_WIN_NODE='Z:\var\tmp\win\node-v22.23.3-win-x64\node.exe' \
npm run test:wine
```

Result on 2026-12-20: **pass** (1/1 test, 0 fail), plus manual checks of:

- `doctor` (win32/x64), `status`, `providers`, `projects`, `tasks`, `findings`, `retests`, `reports`, daemon `stop`
- Dashboard/HTTP/SSE served by the Windows Node daemon and loaded by a browser: overview live indicator connected, Windows-created task/finding visible, zero console/page/HTTP errors
- UI paths served from Windows layout (`logs`, reports, workspace/session files)

## Windows browser validation status

- Browser discovery and path logic for Chrome/Edge/Chromium on Windows is unit-tested (`browserCandidates(..., 'win32')`).
- Actual headless Chromium browser-tool execution and the dashboard Playwright E2E were validated on **Linux** with `/usr/bin/chromium` only. No Windows Chrome/Edge executable was installed inside the Wine prefix, so browser tools were reported as unavailable in the Windows runtime (`doctor` optional check false) and were not exercised under win32.

## Not tested

- Native Windows 10/11 (Wine is a compatibility layer, not a Windows kernel). An example GitHub Actions workflow for native `windows-latest` and `ubuntu-latest` builds/tests is provided at `docs/ci-example.yml` (copy it to `.github/workflows/ci.yml` to enable CI; it was **not executed** for this delivery — no hosted CI run was available, and the OAuth token used for the initial push lacked the `workflow` scope needed to upload workflow files).
- NTFS ACL behavior of the data directory/master key (default user-profile directory permissions apply), Windows Defender/firewall interactions, PowerShell/taskkill process-tree termination, native ConPTY behavior of the REPL hidden-prompt.
- Windows GUI desktop browser tests (see above).

If you have a native Windows machine, run:

```powershell
npm install
npm run build
npm test
```

This runs the same test-suite (unit, API, gateway, browser, agent E2E, lifecycle, CLI, dashboard) on native Windows; report any platform-specific failure with `proofhound doctor --json` and the test log.
