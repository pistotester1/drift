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
        identity_fp TEXT NOT NULL DEFAULT '',
        asset TEXT NOT NULL DEFAULT '',
        parameter TEXT NOT NULL DEFAULT '',
        location TEXT NOT NULL DEFAULT '',
        auth_state TEXT NOT NULL DEFAULT 'anonymous',
        role TEXT NOT NULL DEFAULT '',
        methodology TEXT NOT NULL DEFAULT '',
        verification_state TEXT NOT NULL DEFAULT 'unverified',
        status TEXT NOT NULL DEFAULT 'tested',
        result TEXT NOT NULL DEFAULT 'observed',
        notes TEXT NOT NULL DEFAULT '',
        waiver_reason TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT '',
        evidence_traffic_ids_json TEXT NOT NULL DEFAULT '[]',
        evidence_artifact_ids_json TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(task_id, endpoint, method, vuln_class, identity, identity_fp, parameter, location, auth_state, role, methodology)
      );
      CREATE INDEX IF NOT EXISTS idx_coverage_task ON test_coverage(task_id, updated_at);
      CREATE TABLE IF NOT EXISTS endpoint_parameters (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        endpoint TEXT NOT NULL,
        method TEXT NOT NULL DEFAULT 'GET',
        parameter TEXT NOT NULL,
        location TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT '',
        required INTEGER NOT NULL DEFAULT 0,
        notes TEXT NOT NULL DEFAULT '',
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(task_id, endpoint, method, parameter, location)
      );
      CREATE INDEX IF NOT EXISTS idx_endpoint_parameters_task ON endpoint_parameters(task_id, endpoint, method);

      CREATE TABLE IF NOT EXISTS task_identities (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'custom_headers',
        auth_state TEXT NOT NULL DEFAULT 'authenticated',
        role TEXT NOT NULL DEFAULT '',
        tenant TEXT NOT NULL DEFAULT '',
        object_scope TEXT NOT NULL DEFAULT '',
        safe_headers_json TEXT NOT NULL DEFAULT '{}',
        secret_encrypted TEXT,
        secret_hint TEXT NOT NULL DEFAULT '',
        refresh_encrypted TEXT,
        last_refresh_at TEXT,
        refresh_status TEXT NOT NULL DEFAULT 'never',
        refresh_error TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        revoked_at TEXT,
        UNIQUE(task_id, name)
      );
      CREATE INDEX IF NOT EXISTS idx_task_identities_task ON task_identities(task_id, revoked_at);

      CREATE TABLE IF NOT EXISTS oast_tokens (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        token TEXT NOT NULL UNIQUE,
        vuln_class TEXT NOT NULL DEFAULT 'ssrf',
        endpoint TEXT NOT NULL DEFAULT '',
        method TEXT NOT NULL DEFAULT 'GET',
        parameter TEXT NOT NULL DEFAULT '',
        location TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        created_by_role TEXT NOT NULL DEFAULT '',
        created_by_session TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_oast_tokens_task ON oast_tokens(task_id, revoked_at);
      CREATE TABLE IF NOT EXISTS oast_interactions (
        id TEXT PRIMARY KEY,
        token_id TEXT NOT NULL REFERENCES oast_tokens(id) ON DELETE CASCADE,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        token TEXT NOT NULL,
        method TEXT NOT NULL DEFAULT 'GET',
        path TEXT NOT NULL DEFAULT '/',
        query TEXT NOT NULL DEFAULT '',
        headers_json TEXT NOT NULL DEFAULT '{}',
        body_preview TEXT NOT NULL DEFAULT '',
        content_type TEXT NOT NULL DEFAULT '',
        remote_address TEXT NOT NULL DEFAULT '',
        user_agent TEXT NOT NULL DEFAULT '',
        received_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_oast_interactions_token ON oast_interactions(token_id, received_at);
      CREATE INDEX IF NOT EXISTS idx_oast_interactions_task ON oast_interactions(task_id, received_at);
      CREATE TABLE IF NOT EXISTS oast_receipts (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        token_id TEXT NOT NULL REFERENCES oast_tokens(id) ON DELETE CASCADE,
        token TEXT NOT NULL,
        interaction_ids_json TEXT NOT NULL DEFAULT '[]',
        payload_json TEXT NOT NULL DEFAULT '{}',
        digest TEXT NOT NULL DEFAULT '',
        signature TEXT NOT NULL,
        artifact_id TEXT,
        created_by_role TEXT NOT NULL DEFAULT '',
        created_by_session TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_oast_receipts_task ON oast_receipts(task_id, created_at);
      CREATE TABLE IF NOT EXISTS analysis_cache (
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        cache_key TEXT NOT NULL,
        input_hash TEXT NOT NULL DEFAULT '',
        result_json TEXT NOT NULL DEFAULT '{}',
        updated_at TEXT NOT NULL,
        PRIMARY KEY(task_id, cache_key)
      );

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

      -- v4: prompt traceability, exploration graph, worker collaboration, promotion, chains, impact, chat, policies
      CREATE TABLE IF NOT EXISTS prompt_versions (
        id TEXT PRIMARY KEY,
        task_id TEXT,
        run_id TEXT,
        agent_role TEXT NOT NULL,
        version TEXT NOT NULL,
        hash TEXT NOT NULL,
        system_prompt TEXT NOT NULL,
        user_prompt TEXT NOT NULL DEFAULT '',
        context_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_prompt_versions_task ON prompt_versions(task_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_prompt_versions_role ON prompt_versions(agent_role, created_at);

      CREATE TABLE IF NOT EXISTS exploration_nodes (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        kind TEXT NOT NULL DEFAULT 'hypothesis',
        title TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'open',
        priority INTEGER NOT NULL DEFAULT 2,
        parent_id TEXT,
        target TEXT NOT NULL DEFAULT '',
        vuln_class TEXT NOT NULL DEFAULT '',
        specialist TEXT NOT NULL DEFAULT '',
        skill_names_json TEXT NOT NULL DEFAULT '[]',
        expected_evidence TEXT NOT NULL DEFAULT '',
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_by TEXT NOT NULL DEFAULT 'planner',
        assigned_to TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_exploration_task ON exploration_nodes(task_id, status, priority);

      CREATE TABLE IF NOT EXISTS exploration_edges (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        from_node_id TEXT NOT NULL,
        to_node_id TEXT NOT NULL,
        relation TEXT NOT NULL DEFAULT 'depends_on',
        created_at TEXT NOT NULL,
        UNIQUE(task_id, from_node_id, to_node_id, relation)
      );

      CREATE TABLE IF NOT EXISTS collab_messages (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        from_agent TEXT NOT NULL,
        to_agent TEXT NOT NULL DEFAULT 'all',
        kind TEXT NOT NULL DEFAULT 'observation',
        content TEXT NOT NULL,
        refs_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_collab_task ON collab_messages(task_id, created_at);

      CREATE TABLE IF NOT EXISTS promotion_retests (
        id TEXT PRIMARY KEY,
        finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        attempt INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL DEFAULT 'running',
        verdict TEXT,
        summary TEXT NOT NULL DEFAULT '',
        reasoning TEXT NOT NULL DEFAULT '',
        evidence_json TEXT NOT NULL DEFAULT '{}',
        comparison_json TEXT,
        session_id TEXT,
        run_id TEXT,
        error TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        completed_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_promo_retest_finding ON promotion_retests(finding_id, attempt);

      CREATE TABLE IF NOT EXISTS finding_lifecycle_events (
        id TEXT PRIMARY KEY,
        finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
        task_id TEXT NOT NULL,
        stage TEXT NOT NULL,
        decision TEXT NOT NULL,
        details_json TEXT NOT NULL DEFAULT '{}',
        actor TEXT NOT NULL DEFAULT 'system',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_lifecycle_finding ON finding_lifecycle_events(finding_id, created_at);

      CREATE TABLE IF NOT EXISTS chains (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        project_id TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        hypothesis TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'proposed',
        severity TEXT NOT NULL DEFAULT 'high',
        confidence TEXT NOT NULL DEFAULT 'medium',
        combined_impact TEXT NOT NULL DEFAULT '',
        prerequisites_json TEXT NOT NULL DEFAULT '[]',
        sequence_json TEXT NOT NULL DEFAULT '[]',
        test_steps_json TEXT NOT NULL DEFAULT '[]',
        evidence_json TEXT NOT NULL DEFAULT '{}',
        verification_session_id TEXT,
        reasoning TEXT NOT NULL DEFAULT '',
        limitations TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        verified_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_chains_task ON chains(task_id, status);

      CREATE TABLE IF NOT EXISTS chain_components (
        chain_id TEXT NOT NULL REFERENCES chains(id) ON DELETE CASCADE,
        finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
        role_in_chain TEXT NOT NULL DEFAULT 'component',
        sequence_order INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (chain_id, finding_id)
      );

      CREATE TABLE IF NOT EXISTS impact_assessments (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        project_id TEXT NOT NULL,
        finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
        chain_id TEXT,
        escalation_type TEXT NOT NULL DEFAULT 'generic',
        hypothesis TEXT NOT NULL DEFAULT '',
        suggested_steps_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL DEFAULT 'proposed',
        tested_path_json TEXT,
        demonstrated_impact TEXT NOT NULL DEFAULT '',
        additional_severity TEXT,
        reasoning TEXT NOT NULL DEFAULT '',
        limitations TEXT NOT NULL DEFAULT '',
        evidence_json TEXT NOT NULL DEFAULT '{}',
        verification_session_id TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_impact_finding ON impact_assessments(finding_id, created_at);

      CREATE TABLE IF NOT EXISTS conversations (
        id TEXT PRIMARY KEY,
        project_id TEXT,
        title TEXT NOT NULL DEFAULT 'New conversation',
        task_id TEXT,
        policy_id TEXT,
        status TEXT NOT NULL DEFAULT 'idle',
        context_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        last_message_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_conversations_updated ON conversations(updated_at);

      CREATE TABLE IF NOT EXISTS conversation_messages (
        id TEXT PRIMARY KEY,
        conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
        role TEXT NOT NULL,
        content TEXT NOT NULL,
        data_json TEXT,
        task_id TEXT,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_conv_messages ON conversation_messages(conversation_id, created_at);

      CREATE TABLE IF NOT EXISTS policies (
        id TEXT PRIMARY KEY,
        project_id TEXT,
        target TEXT NOT NULL DEFAULT '',
        source_type TEXT NOT NULL DEFAULT 'manual',
        source_url TEXT NOT NULL DEFAULT '',
        source_title TEXT NOT NULL DEFAULT '',
        retrieved_at TEXT NOT NULL,
        version TEXT NOT NULL DEFAULT '1',
        raw_text TEXT NOT NULL DEFAULT '',
        rules_json TEXT NOT NULL DEFAULT '{}',
        status TEXT NOT NULL DEFAULT 'unverified',
        hash TEXT NOT NULL DEFAULT '',
        citations_json TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_policies_project ON policies(project_id, created_at);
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
    // v4 schema migration (idempotent for existing v3 databases).
    this.ensureColumn('findings', 'lifecycle', "TEXT NOT NULL DEFAULT 'candidate'");
    this.ensureColumn('findings', 'cwe', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('findings', 'quality_gate_json', 'TEXT');
    this.ensureColumn('findings', 'policy_eligible', 'INTEGER NOT NULL DEFAULT 1');
    this.ensureColumn('findings', 'policy_reason', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('findings', 'promoted_at', 'TEXT');
    this.ensureColumn('findings', 'chain_ids_json', "TEXT NOT NULL DEFAULT '[]'");
    this.ensureColumn('tasks', 'autonomy', "TEXT NOT NULL DEFAULT 'guided'");
    this.ensureColumn('tasks', 'policy_id', 'TEXT');
    this.ensureColumn('tasks', 'conversation_id', 'TEXT');
    this.ensureColumn('agent_sessions', 'purpose', "TEXT NOT NULL DEFAULT 'agent'");
    this.ensureColumn('agent_sessions', 'prompt_version', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('task_runs', 'agent_role', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('task_runs', 'prompt_version', "TEXT NOT NULL DEFAULT ''");
    // Backfill lifecycle for v3 databases based on verification status.
    this.exec(`UPDATE findings SET lifecycle = CASE
      WHEN verification_status = 'confirmed' THEN 'verified'
      WHEN verification_status = 'pending' THEN 'candidate'
      ELSE verification_status END
      WHERE lifecycle = 'candidate' AND verification_status != 'pending';`);
    // Rich coverage dimensions migration: rebuild v3 test_coverage preserving existing cells.
    if (!this.columnNames('test_coverage').includes('methodology')) {
      this.exec(`
        CREATE TABLE test_coverage_v4 (
          id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          run_id TEXT,
          endpoint TEXT NOT NULL,
          method TEXT NOT NULL DEFAULT 'GET',
          vuln_class TEXT NOT NULL DEFAULT 'general',
          identity TEXT NOT NULL DEFAULT 'default',
          asset TEXT NOT NULL DEFAULT '',
          parameter TEXT NOT NULL DEFAULT '',
          auth_state TEXT NOT NULL DEFAULT 'anonymous',
          role TEXT NOT NULL DEFAULT '',
          methodology TEXT NOT NULL DEFAULT '',
          verification_state TEXT NOT NULL DEFAULT 'unverified',
          status TEXT NOT NULL DEFAULT 'tested',
          result TEXT NOT NULL DEFAULT 'observed',
          notes TEXT NOT NULL DEFAULT '',
          evidence_traffic_ids_json TEXT NOT NULL DEFAULT '[]',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          UNIQUE(task_id, endpoint, method, vuln_class, identity, parameter, auth_state, role, methodology)
        );
        INSERT OR IGNORE INTO test_coverage_v4(id, task_id, run_id, endpoint, method, vuln_class, identity, status, result, notes, evidence_traffic_ids_json, created_at, updated_at)
          SELECT id, task_id, run_id, endpoint, method, vuln_class, identity, status, result, notes, evidence_traffic_ids_json, created_at, updated_at FROM test_coverage;
        DROP TABLE test_coverage;
        ALTER TABLE test_coverage_v4 RENAME TO test_coverage;
        CREATE INDEX IF NOT EXISTS idx_coverage_task ON test_coverage(task_id, updated_at);
      `);
    }
    // v5 schema migration (idempotent for existing v3/v4 databases): continuous research graph,
    // worker leases, planner cycles, playbook load ledger, validation triage and ranked chains/impact.
    this.ensureColumn('exploration_nodes', 'direction', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('exploration_nodes', 'claimed_by', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('exploration_nodes', 'claim_token', 'TEXT');
    this.ensureColumn('exploration_nodes', 'claimed_at', 'TEXT');
    this.ensureColumn('exploration_nodes', 'last_heartbeat_at', 'TEXT');
    this.ensureColumn('exploration_nodes', 'lease_expires_at', 'TEXT');
    this.ensureColumn('exploration_nodes', 'attempts', 'INTEGER NOT NULL DEFAULT 0');
    this.ensureColumn('exploration_nodes', 'max_attempts', 'INTEGER NOT NULL DEFAULT 2');
    this.ensureColumn('exploration_nodes', 'result', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('exploration_nodes', 'close_reason', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('exploration_nodes', 'reopen_reason', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('exploration_nodes', 'parent_ids_json', "TEXT NOT NULL DEFAULT '[]'");
    this.ensureColumn('findings', 'triage_decision', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('findings', 'triage_plan_json', 'TEXT');
    this.ensureColumn('findings', 'triage_json', 'TEXT');
    this.ensureColumn('chains', 'rank_score', 'REAL NOT NULL DEFAULT 0');
    this.ensureColumn('chains', 'rationale_json', "TEXT NOT NULL DEFAULT '[]'");
    this.ensureColumn('chains', 'relations_json', "TEXT NOT NULL DEFAULT '[]'");
    this.ensureColumn('impact_assessments', 'rank_score', 'REAL NOT NULL DEFAULT 0');
    this.ensureColumn('impact_assessments', 'rationale_json', "TEXT NOT NULL DEFAULT '[]'");
    this.exec(`
      CREATE TABLE IF NOT EXISTS planner_cycles (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        trigger TEXT NOT NULL DEFAULT 'manual',
        round INTEGER NOT NULL DEFAULT 1,
        mode TEXT NOT NULL DEFAULT 'deterministic',
        model TEXT NOT NULL DEFAULT '',
        prompt_version_id TEXT,
        summary TEXT NOT NULL DEFAULT '',
        decisions_json TEXT NOT NULL DEFAULT '[]',
        selected_json TEXT NOT NULL DEFAULT '[]',
        scores_json TEXT NOT NULL DEFAULT '[]',
        tokens_in INTEGER NOT NULL DEFAULT 0,
        tokens_out INTEGER NOT NULL DEFAULT 0,
        cost REAL NOT NULL DEFAULT 0,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_planner_cycles_task ON planner_cycles(task_id, created_at);
      CREATE TABLE IF NOT EXISTS playbook_loads (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        session_id TEXT,
        role TEXT NOT NULL DEFAULT '',
        skill_name TEXT NOT NULL,
        skill_hash TEXT NOT NULL DEFAULT '',
        bytes INTEGER NOT NULL DEFAULT 0,
        props_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_playbook_loads_task ON playbook_loads(task_id, created_at);
    `);
    // v6 schema migration: parameter/location/identity/auth-state coverage model and parameter inventory.
    if (!this.columnNames('test_coverage').includes('location') || !this.columnNames('test_coverage').includes('identity_fp') || !this.columnNames('test_coverage').includes('evidence_artifact_ids_json')) {
      this.exec(`
        CREATE TABLE test_coverage_v6 (
          id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          run_id TEXT,
          endpoint TEXT NOT NULL,
          method TEXT NOT NULL DEFAULT 'GET',
          vuln_class TEXT NOT NULL DEFAULT 'general',
          identity TEXT NOT NULL DEFAULT 'default',
          identity_fp TEXT NOT NULL DEFAULT '',
          asset TEXT NOT NULL DEFAULT '',
          parameter TEXT NOT NULL DEFAULT '',
          location TEXT NOT NULL DEFAULT '',
          auth_state TEXT NOT NULL DEFAULT 'anonymous',
          role TEXT NOT NULL DEFAULT '',
          methodology TEXT NOT NULL DEFAULT '',
          verification_state TEXT NOT NULL DEFAULT 'unverified',
          status TEXT NOT NULL DEFAULT 'tested',
          result TEXT NOT NULL DEFAULT 'observed',
          notes TEXT NOT NULL DEFAULT '',
          waiver_reason TEXT NOT NULL DEFAULT '',
          source TEXT NOT NULL DEFAULT '',
          evidence_traffic_ids_json TEXT NOT NULL DEFAULT '[]',
          evidence_artifact_ids_json TEXT NOT NULL DEFAULT '[]',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          UNIQUE(task_id, endpoint, method, vuln_class, identity, identity_fp, parameter, location, auth_state, role, methodology)
        );
        INSERT OR IGNORE INTO test_coverage_v6(id, task_id, run_id, endpoint, method, vuln_class, identity, asset, parameter, auth_state, role, methodology, verification_state, status, result, notes, evidence_traffic_ids_json, created_at, updated_at)
          SELECT id, task_id, run_id, endpoint, method, vuln_class, identity, asset, parameter, auth_state, role, methodology, verification_state, status, result, notes, evidence_traffic_ids_json, created_at, updated_at FROM test_coverage;
        DROP TABLE test_coverage;
        ALTER TABLE test_coverage_v6 RENAME TO test_coverage;
        CREATE INDEX IF NOT EXISTS idx_coverage_task ON test_coverage(task_id, updated_at);
      `);
    }
    this.exec(`
      CREATE TABLE IF NOT EXISTS endpoint_parameters (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        endpoint TEXT NOT NULL,
        method TEXT NOT NULL DEFAULT 'GET',
        parameter TEXT NOT NULL,
        location TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT '',
        required INTEGER NOT NULL DEFAULT 0,
        notes TEXT NOT NULL DEFAULT '',
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(task_id, endpoint, method, parameter, location)
      );
      CREATE INDEX IF NOT EXISTS idx_endpoint_parameters_task ON endpoint_parameters(task_id, endpoint, method);
    `);
    // v7 schema migration: first-class encrypted per-task identities with optional refresh configuration.
    this.exec(`
      CREATE TABLE IF NOT EXISTS task_identities (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'custom_headers',
        auth_state TEXT NOT NULL DEFAULT 'authenticated',
        role TEXT NOT NULL DEFAULT '',
        tenant TEXT NOT NULL DEFAULT '',
        object_scope TEXT NOT NULL DEFAULT '',
        safe_headers_json TEXT NOT NULL DEFAULT '{}',
        secret_encrypted TEXT,
        secret_hint TEXT NOT NULL DEFAULT '',
        refresh_encrypted TEXT,
        last_refresh_at TEXT,
        refresh_status TEXT NOT NULL DEFAULT 'never',
        refresh_error TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        revoked_at TEXT,
        UNIQUE(task_id, name)
      );
      CREATE INDEX IF NOT EXISTS idx_task_identities_task ON task_identities(task_id, revoked_at);
    `);
    // v8 schema migration: first-class OAST collaborator tokens/interactions/receipts plus incremental analysis cache.
    this.exec(`
      CREATE TABLE IF NOT EXISTS oast_tokens (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        token TEXT NOT NULL UNIQUE,
        vuln_class TEXT NOT NULL DEFAULT 'ssrf',
        endpoint TEXT NOT NULL DEFAULT '',
        method TEXT NOT NULL DEFAULT 'GET',
        parameter TEXT NOT NULL DEFAULT '',
        location TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        created_by_role TEXT NOT NULL DEFAULT '',
        created_by_session TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_oast_tokens_task ON oast_tokens(task_id, revoked_at);
      CREATE TABLE IF NOT EXISTS oast_interactions (
        id TEXT PRIMARY KEY,
        token_id TEXT NOT NULL REFERENCES oast_tokens(id) ON DELETE CASCADE,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        token TEXT NOT NULL,
        method TEXT NOT NULL DEFAULT 'GET',
        path TEXT NOT NULL DEFAULT '/',
        query TEXT NOT NULL DEFAULT '',
        headers_json TEXT NOT NULL DEFAULT '{}',
        body_preview TEXT NOT NULL DEFAULT '',
        content_type TEXT NOT NULL DEFAULT '',
        remote_address TEXT NOT NULL DEFAULT '',
        user_agent TEXT NOT NULL DEFAULT '',
        received_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_oast_interactions_token ON oast_interactions(token_id, received_at);
      CREATE INDEX IF NOT EXISTS idx_oast_interactions_task ON oast_interactions(task_id, received_at);
      CREATE TABLE IF NOT EXISTS oast_receipts (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        token_id TEXT NOT NULL REFERENCES oast_tokens(id) ON DELETE CASCADE,
        token TEXT NOT NULL,
        interaction_ids_json TEXT NOT NULL DEFAULT '[]',
        payload_json TEXT NOT NULL DEFAULT '{}',
        digest TEXT NOT NULL DEFAULT '',
        signature TEXT NOT NULL,
        artifact_id TEXT,
        created_by_role TEXT NOT NULL DEFAULT '',
        created_by_session TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_oast_receipts_task ON oast_receipts(task_id, created_at);
      CREATE TABLE IF NOT EXISTS analysis_cache (
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        cache_key TEXT NOT NULL,
        input_hash TEXT NOT NULL DEFAULT '',
        result_json TEXT NOT NULL DEFAULT '{}',
        updated_at TEXT NOT NULL,
        PRIMARY KEY(task_id, cache_key)
      );

    `);
    // 0.6.1 additive ownership hardening: persist the exact execution run that produced each promotion retest.
    // Legacy rows remain readable with run_id = NULL and can never satisfy strict retest provenance.
    this.ensureColumn('promotion_retests', 'run_id', 'TEXT');
    // v9 consolidated additive migration (0.7.0 + 0.8.0): OAST DNS collaborator ledger, task reachability metadata, and human-confirmed FP pattern mining tables.
    this.exec(`
      CREATE TABLE IF NOT EXISTS oast_dns_tokens (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        token TEXT NOT NULL UNIQUE,
        fqdn TEXT NOT NULL UNIQUE,
        zone TEXT NOT NULL,
        resolve_ip TEXT NOT NULL,
        vuln_class TEXT NOT NULL DEFAULT 'ssrf',
        endpoint TEXT NOT NULL DEFAULT '',
        method TEXT NOT NULL DEFAULT 'GET',
        parameter TEXT NOT NULL DEFAULT '',
        location TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        created_by_role TEXT NOT NULL DEFAULT '',
        created_by_session TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_oast_dns_tokens_task ON oast_dns_tokens(task_id, revoked_at);
      CREATE TABLE IF NOT EXISTS oast_dns_queries (
        id TEXT PRIMARY KEY,
        dns_token_id TEXT NOT NULL REFERENCES oast_dns_tokens(id) ON DELETE CASCADE,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        token TEXT NOT NULL,
        qname TEXT NOT NULL,
        qtype TEXT NOT NULL DEFAULT 'A',
        source_ip TEXT NOT NULL DEFAULT '',
        resolved_ip TEXT NOT NULL DEFAULT '',
        rcode INTEGER NOT NULL DEFAULT 0,
        received_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_oast_dns_queries_token ON oast_dns_queries(dns_token_id, received_at);
      CREATE INDEX IF NOT EXISTS idx_oast_dns_queries_task ON oast_dns_queries(task_id, received_at);
      CREATE TABLE IF NOT EXISTS oast_dns_receipts (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        dns_token_id TEXT NOT NULL REFERENCES oast_dns_tokens(id) ON DELETE CASCADE,
        token TEXT NOT NULL,
        query_ids_json TEXT NOT NULL DEFAULT '[]',
        payload_json TEXT NOT NULL DEFAULT '{}',
        digest TEXT NOT NULL DEFAULT '',
        signature TEXT NOT NULL,
        artifact_id TEXT,
        created_by_role TEXT NOT NULL DEFAULT '',
        created_by_session TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_oast_dns_receipts_task ON oast_dns_receipts(task_id, created_at);
      CREATE TABLE IF NOT EXISTS task_reachability (
        task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
        method TEXT NOT NULL DEFAULT 'manual',
        status TEXT NOT NULL DEFAULT 'degraded',
        public_url TEXT,
        public_url_configured INTEGER NOT NULL DEFAULT 0,
        failure_reason TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS fp_discovered_patterns (
        id TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL UNIQUE,
        representative_text TEXT NOT NULL,
        member_ids_json TEXT NOT NULL DEFAULT '[]',
        member_count INTEGER NOT NULL DEFAULT 0,
        distinct_tasks INTEGER NOT NULL DEFAULT 0,
        category TEXT NOT NULL DEFAULT 'discovered',
        status TEXT NOT NULL DEFAULT 'pending',
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        notes TEXT NOT NULL DEFAULT '',
        reviewed_at TEXT,
        reviewed_by TEXT NOT NULL DEFAULT '',
        review_note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_fp_discovered_status ON fp_discovered_patterns(status, updated_at);
    `);
    this.exec(`INSERT INTO schema_meta(key, value) VALUES ('schema_version', '9') ON CONFLICT(key) DO UPDATE SET value = excluded.value;`);
    // v10 schema migration (0.8.0): activate the reserved fp_discovered_patterns table for the
    // false-positive learning loop without altering released v9 migration history. Additive and
    // idempotent for fresh installs and upgrades from v3-v9; ensures required columns/indexes exist.
    this.exec(`
      CREATE TABLE IF NOT EXISTS fp_discovered_patterns (
        id TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL UNIQUE,
        representative_text TEXT NOT NULL,
        member_ids_json TEXT NOT NULL DEFAULT '[]',
        member_count INTEGER NOT NULL DEFAULT 0,
        distinct_tasks INTEGER NOT NULL DEFAULT 0,
        category TEXT NOT NULL DEFAULT 'discovered',
        status TEXT NOT NULL DEFAULT 'pending',
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        notes TEXT NOT NULL DEFAULT '',
        reviewed_at TEXT,
        reviewed_by TEXT NOT NULL DEFAULT '',
        review_note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_fp_discovered_status ON fp_discovered_patterns(status, updated_at);
      CREATE INDEX IF NOT EXISTS idx_fp_discovered_category ON fp_discovered_patterns(category, status);
    `);
    this.ensureColumn('fp_discovered_patterns', 'reviewed_at', 'TEXT');
    this.ensureColumn('fp_discovered_patterns', 'reviewed_by', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('fp_discovered_patterns', 'review_note', "TEXT NOT NULL DEFAULT ''");
    this.exec(`INSERT INTO schema_meta(key, value) VALUES ('schema_version', '10') ON CONFLICT(key) DO UPDATE SET value = excluded.value;`);
    // v11 schema migration (0.9.2): additive/idempotent query-performance indexes for large tasks/traffic/evidence corpora.
    // Released v10 history is not modified; no table/column data is rewritten.
    this.exec(`
      CREATE INDEX IF NOT EXISTS idx_findings_task_lifecycle ON findings(task_id, lifecycle, updated_at);
      CREATE INDEX IF NOT EXISTS idx_findings_project_lifecycle ON findings(project_id, lifecycle, updated_at);
      CREATE INDEX IF NOT EXISTS idx_finding_evidence_task ON finding_evidence(task_id, finding_id);
      CREATE INDEX IF NOT EXISTS idx_lifecycle_task_created ON finding_lifecycle_events(task_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_lifecycle_finding_stage ON finding_lifecycle_events(finding_id, stage, created_at);
      CREATE INDEX IF NOT EXISTS idx_task_runs_task_role ON task_runs(task_id, role, started_at);
      CREATE INDEX IF NOT EXISTS idx_task_runs_task_status ON task_runs(task_id, status);
      CREATE INDEX IF NOT EXISTS idx_traffic_task_role_ts ON http_traffic(task_id, role, ts);
      CREATE INDEX IF NOT EXISTS idx_promo_retest_task_status ON promotion_retests(task_id, status, finding_id);
      CREATE INDEX IF NOT EXISTS idx_coverage_task_status ON test_coverage(task_id, status, updated_at);
      CREATE INDEX IF NOT EXISTS idx_artifacts_task_role ON task_artifacts(task_id, role, created_at);
    `);
    this.exec(`INSERT INTO schema_meta(key, value) VALUES ('schema_version', '11') ON CONFLICT(key) DO UPDATE SET value = excluded.value;`);
  }
}
