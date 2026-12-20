import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

type SqlValue = string | number | null | Uint8Array;

/**
 * Thin synchronous wrapper around Node's built-in SQLite (no native dependency,
 * works identically on Linux, Windows and macOS with Node >= 22.5).
 */
export class Database {
  readonly raw: DatabaseSync;

  constructor(file: string) {
    if (file !== ':memory:') fs.mkdirSync(path.dirname(file), { recursive: true });
    this.raw = new DatabaseSync(file);
    this.raw.exec('PRAGMA foreign_keys = ON;');
    if (file !== ':memory:') {
      this.raw.exec('PRAGMA journal_mode = WAL;');
      this.raw.exec('PRAGMA synchronous = NORMAL;');
    }
    this.raw.exec('PRAGMA busy_timeout = 5000;');
  }

  close(): void {
    try {
      this.raw.close();
    } catch {
      /* already closed */
    }
  }

  exec(sql: string): void {
    this.raw.exec(sql);
  }

  run(sql: string, ...params: SqlValue[]): { changes: number; lastInsertRowid: number } {
    const r = this.raw.prepare(sql).run(...params);
    return { changes: Number(r.changes), lastInsertRowid: Number(r.lastInsertRowid) };
  }

  get<T = Record<string, unknown>>(sql: string, ...params: SqlValue[]): T | undefined {
    const row = this.raw.prepare(sql).get(...params) as Record<string, unknown> | undefined;
    return row ? ({ ...row } as T) : undefined;
  }

  all<T = Record<string, unknown>>(sql: string, ...params: SqlValue[]): T[] {
    const rows = this.raw.prepare(sql).all(...params) as Record<string, unknown>[];
    return rows.map((r) => ({ ...r }) as T);
  }

  transaction<T>(fn: () => T): T {
    this.raw.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.raw.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.raw.exec('ROLLBACK');
      } catch {
        /* ignore */
      }
      throw err;
    }
  }

  columnNames(table: string): string[] {
    try {
      return this.all<{ name: string }>(`PRAGMA table_info(${table})`).map((r) => String(r.name));
    } catch {
      return [];
    }
  }

  ensureColumn(table: string, column: string, definition: string): void {
    if (!this.columnNames(table).includes(column)) {
      this.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition};`);
    }
  }

  migrate(): void {
    this.exec(`
      CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);

      CREATE TABLE IF NOT EXISTS providers (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        base_url TEXT NOT NULL,
        api_type TEXT NOT NULL,
        api_key_encrypted TEXT,
        key_hint TEXT NOT NULL DEFAULT '',
        models_json TEXT NOT NULL DEFAULT '[]',
        default_model TEXT NOT NULL DEFAULT '',
        is_default INTEGER NOT NULL DEFAULT 0,
        last_tested_at TEXT,
        last_test_ok INTEGER,
        last_test_message TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS projects (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        client TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS scopes (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        type TEXT NOT NULL,
        value TEXT NOT NULL,
        allow_subdomains INTEGER NOT NULL DEFAULT 0,
        ports TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tasks (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
        kind TEXT NOT NULL DEFAULT 'assessment',
        restart_of TEXT,
        finding_id TEXT,
        retest_id TEXT,
        title TEXT NOT NULL,
        goal TEXT NOT NULL DEFAULT '',
        target TEXT NOT NULL DEFAULT '',
        instructions TEXT NOT NULL DEFAULT '',
        profile TEXT NOT NULL DEFAULT 'full',
        scope_json TEXT NOT NULL DEFAULT '[]',
        authorized INTEGER NOT NULL DEFAULT 0,
        authorization_note TEXT NOT NULL DEFAULT '',
        allow_destructive INTEGER NOT NULL DEFAULT 0,
        max_turns INTEGER NOT NULL DEFAULT 50,
        timeout_seconds INTEGER NOT NULL DEFAULT 3600,
        status TEXT NOT NULL,
        previous_status TEXT,
        phase TEXT NOT NULL DEFAULT 'planning',
        progress INTEGER NOT NULL DEFAULT 0,
        progress_note TEXT NOT NULL DEFAULT '',
        provider_id TEXT,
        model TEXT NOT NULL DEFAULT '',
        verifier_provider_id TEXT,
        verifier_model TEXT NOT NULL DEFAULT '',
        thinking TEXT NOT NULL DEFAULT 'medium',
        current_agent TEXT NOT NULL DEFAULT '',
        agent_role TEXT NOT NULL DEFAULT '',
        agent_token_hash TEXT,
        turns INTEGER NOT NULL DEFAULT 0,
        tokens_in INTEGER NOT NULL DEFAULT 0,
        tokens_out INTEGER NOT NULL DEFAULT 0,
        cost REAL NOT NULL DEFAULT 0,
        session_file TEXT,
        finish_called INTEGER NOT NULL DEFAULT 0,
        finish_summary TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT '',
        pause_reason TEXT NOT NULL DEFAULT '',
        stop_requested INTEGER NOT NULL DEFAULT 0,
        run_state_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        started_at TEXT,
        updated_at TEXT NOT NULL,
        paused_at TEXT,
        ended_at TEXT,
        last_heartbeat TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_tasks_project ON tasks(project_id);
      CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);

      CREATE TABLE IF NOT EXISTS task_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        ts TEXT NOT NULL,
        type TEXT NOT NULL,
        level TEXT NOT NULL DEFAULT 'info',
        source TEXT NOT NULL DEFAULT 'system',
        message TEXT NOT NULL,
        data_json TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_task_events_task ON task_events(task_id, id);

      CREATE TABLE IF NOT EXISTS task_checkpoints (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        state_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS task_artifacts (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'assessment',
        title TEXT NOT NULL,
        content_type TEXT NOT NULL,
        file_path TEXT,
        content_text TEXT,
        sha256 TEXT NOT NULL,
        size INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS http_traffic (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        role TEXT NOT NULL DEFAULT 'agent',
        method TEXT NOT NULL,
        url TEXT NOT NULL,
        request_headers_json TEXT NOT NULL DEFAULT '{}',
        request_body TEXT,
        status INTEGER,
        response_headers_json TEXT NOT NULL DEFAULT '{}',
        response_body TEXT,
        response_truncated INTEGER NOT NULL DEFAULT 0,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        error TEXT,
        ts TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_traffic_task ON http_traffic(task_id, ts);

      CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence TEXT NOT NULL DEFAULT 'medium',
        verification_status TEXT NOT NULL DEFAULT 'pending',
        status TEXT NOT NULL DEFAULT 'new',
        retest_state TEXT NOT NULL DEFAULT 'none',
        description TEXT NOT NULL,
        impact TEXT NOT NULL DEFAULT '',
        remediation TEXT NOT NULL DEFAULT '',
        endpoint TEXT NOT NULL DEFAULT '',
        method TEXT NOT NULL DEFAULT 'GET',
        parameter TEXT NOT NULL DEFAULT '',
        cvss_vector TEXT NOT NULL DEFAULT '',
        cvss_score REAL,
        reproduction_steps_json TEXT NOT NULL DEFAULT '[]',
        evidence_json TEXT NOT NULL DEFAULT '[]',
        request_json TEXT,
        response_json TEXT,
        verification_json TEXT,
        fingerprint TEXT NOT NULL,
        duplicate_of TEXT,
        source TEXT NOT NULL DEFAULT 'agent',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        verified_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
      CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(task_id);
      CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);

      CREATE TABLE IF NOT EXISTS finding_evidence (
        id TEXT PRIMARY KEY,
        finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
        task_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        title TEXT NOT NULL,
        content_type TEXT NOT NULL DEFAULT 'text/plain',
        traffic_id TEXT,
        artifact_id TEXT,
        content_text TEXT,
        file_path TEXT,
        sha256 TEXT NOT NULL DEFAULT '',
        size INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_finding_evidence_finding ON finding_evidence(finding_id);

      CREATE TABLE IF NOT EXISTS finding_verifications (
        id TEXT PRIMARY KEY,
        finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
        task_id TEXT,
        round INTEGER NOT NULL DEFAULT 1,
        kind TEXT NOT NULL DEFAULT 'initial',
        verdict TEXT NOT NULL,
        confidence TEXT NOT NULL DEFAULT 'medium',
        reasoning TEXT NOT NULL DEFAULT '',
        evidence_json TEXT NOT NULL DEFAULT '{}',
        traffic_ids_json TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS retests (
        id TEXT PRIMARY KEY,
        finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
        task_id TEXT NOT NULL,
        attempt INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'queued',
        verdict TEXT,
        summary TEXT NOT NULL DEFAULT '',
        reasoning TEXT NOT NULL DEFAULT '',
        evidence_json TEXT NOT NULL DEFAULT '{}',
        comparison_json TEXT,
        requested_by TEXT NOT NULL DEFAULT 'operator',
        notes TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        started_at TEXT,
        ended_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_retests_finding ON retests(finding_id);

      CREATE TABLE IF NOT EXISTS approvals (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        action TEXT NOT NULL,
        reason TEXT NOT NULL,
        details_json TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        decision_note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        decided_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_approvals_task ON approvals(task_id, status);

      CREATE TABLE IF NOT EXISTS reports (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
        title TEXT NOT NULL,
        format TEXT NOT NULL,
        file_path TEXT NOT NULL,
        sha256 TEXT NOT NULL DEFAULT '',
        finding_count INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        entity_type TEXT NOT NULL DEFAULT '',
        entity_id TEXT NOT NULL DEFAULT '',
        detail_json TEXT
      );

      CREATE TABLE IF NOT EXISTS agent_sessions (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        role TEXT NOT NULL,
        name TEXT NOT NULL DEFAULT '',
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        revoked_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_agent_sessions_task ON agent_sessions(task_id, revoked_at);

      CREATE TABLE IF NOT EXISTS knowledge_entries (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        task_id TEXT,
        category TEXT NOT NULL,
        key TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        tags_json TEXT NOT NULL DEFAULT '[]',
        confidence TEXT NOT NULL DEFAULT 'medium',
        source TEXT NOT NULL DEFAULT 'assessment',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE UNIQUE INDEX IF NOT EXISTS idx_knowledge_unique ON knowledge_entries(project_id, category, key) WHERE key != '';
      CREATE INDEX IF NOT EXISTS idx_knowledge_project ON knowledge_entries(project_id, updated_at);

      CREATE TABLE IF NOT EXISTS assets (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        type TEXT NOT NULL,
        value TEXT NOT NULL,
        normalized TEXT NOT NULL,
        name TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT '',
        metadata_json TEXT NOT NULL DEFAULT '{}',
        first_task_id TEXT,
        last_task_id TEXT,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        UNIQUE(project_id, type, normalized)
      );
      CREATE INDEX IF NOT EXISTS idx_assets_project ON assets(project_id, type);

      CREATE TABLE IF NOT EXISTS asset_edges (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        from_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
        to_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
        relation TEXT NOT NULL,
        task_id TEXT,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        UNIQUE(project_id, from_asset_id, to_asset_id, relation)
      );
      CREATE INDEX IF NOT EXISTS idx_asset_edges_project ON asset_edges(project_id, relation);

      CREATE TABLE IF NOT EXISTS task_plan_items (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        phase TEXT NOT NULL DEFAULT 'testing',
        title TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        priority INTEGER NOT NULL DEFAULT 2,
        notes TEXT NOT NULL DEFAULT '',
        position INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_plan_task ON task_plan_items(task_id, position);

      CREATE TABLE IF NOT EXISTS webhooks (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        url TEXT NOT NULL,
        events_json TEXT NOT NULL DEFAULT '[]',
        enabled INTEGER NOT NULL DEFAULT 1,
        secret_encrypted TEXT,
        secret_hint TEXT NOT NULL DEFAULT '',
        last_status INTEGER,
        last_message TEXT NOT NULL DEFAULT '',
        last_triggered_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS task_runs (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        role TEXT NOT NULL,
        agent_name TEXT NOT NULL DEFAULT '',
        specialist_type TEXT NOT NULL DEFAULT '',
        finding_id TEXT,
        provider_id TEXT,
        model TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'running',
        started_at TEXT NOT NULL,
        ended_at TEXT,
        turns INTEGER NOT NULL DEFAULT 0,
        tokens_in INTEGER NOT NULL DEFAULT 0,
        tokens_out INTEGER NOT NULL DEFAULT 0,
        tokens_cache_read INTEGER NOT NULL DEFAULT 0,
        tokens_cache_write INTEGER NOT NULL DEFAULT 0,
        cost REAL NOT NULL DEFAULT 0,
        cost_basis TEXT NOT NULL DEFAULT 'unknown',
        error TEXT NOT NULL DEFAULT '',
        metadata_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE INDEX IF NOT EXISTS idx_task_runs_task ON task_runs(task_id, started_at);

      CREATE TABLE IF NOT EXISTS test_coverage (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        run_id TEXT,
        endpoint TEXT NOT NULL,
        method TEXT NOT NULL DEFAULT 'GET',
        vuln_class TEXT NOT NULL DEFAULT 'general',
        identity TEXT NOT NULL DEFAULT 'default',
        status TEXT NOT NULL DEFAULT 'tested',
        result TEXT NOT NULL DEFAULT 'observed',
        notes TEXT NOT NULL DEFAULT '',
        evidence_traffic_ids_json TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(task_id, endpoint, method, vuln_class, identity)
      );
      CREATE INDEX IF NOT EXISTS idx_coverage_task ON test_coverage(task_id, updated_at);

      CREATE TABLE IF NOT EXISTS tool_executions (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        tool_name TEXT NOT NULL,
        action TEXT NOT NULL DEFAULT '',
        command_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL DEFAULT 'running',
        exit_code INTEGER,
        started_at TEXT NOT NULL,
        ended_at TEXT,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        error TEXT NOT NULL DEFAULT '',
        output_json TEXT,
        artifact_id TEXT,
        created_by_role TEXT NOT NULL DEFAULT '',
        agent_name TEXT NOT NULL DEFAULT '',
        run_id TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_tool_exec_task ON tool_executions(task_id, started_at);

      CREATE TABLE IF NOT EXISTS evidence_manifests (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        project_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        digest TEXT NOT NULL,
        previous_digest TEXT,
        algorithm TEXT NOT NULL DEFAULT 'sha256',
        signature TEXT NOT NULL,
        created_by TEXT NOT NULL DEFAULT 'operator',
        created_at TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        UNIQUE(task_id, seq)
      );
      CREATE INDEX IF NOT EXISTS idx_manifests_task ON evidence_manifests(task_id, seq);
    `);
    // v3 additive migrations (idempotent for existing v2 databases).
    this.ensureColumn('http_traffic', 'agent_name', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('http_traffic', 'session_id', 'TEXT');
    this.ensureColumn('http_traffic', 'run_id', 'TEXT');
    this.ensureColumn('http_traffic', 'tool_name', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('task_artifacts', 'agent_name', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('task_artifacts', 'session_id', 'TEXT');
    this.ensureColumn('task_artifacts', 'run_id', 'TEXT');
    this.ensureColumn('finding_evidence', 'provenance_json', "TEXT NOT NULL DEFAULT '{}'");
    this.ensureColumn('tasks', 'tokens_cache_read', 'INTEGER NOT NULL DEFAULT 0');
    this.ensureColumn('tasks', 'tokens_cache_write', 'INTEGER NOT NULL DEFAULT 0');
    this.ensureColumn('tasks', 'cost_basis', "TEXT NOT NULL DEFAULT 'unknown'");
    this.ensureColumn('agent_sessions', 'run_id', 'TEXT');
    this.ensureColumn('agent_sessions', 'finding_id', 'TEXT');
    this.exec(`INSERT INTO schema_meta(key, value) VALUES ('schema_version', '3') ON CONFLICT(key) DO UPDATE SET value = excluded.value;`);
  }
}
