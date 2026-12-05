package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type migration struct {
	version int
	ddl     string
}

func schemaMigrations() []migration {
	return []migration{
		{
			version: 1,
			ddl: `
CREATE TABLE IF NOT EXISTS kernel_meta (
	key   TEXT PRIMARY KEY,
	value BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS secrets (
	tenant_id   TEXT NOT NULL,
	vertical_id TEXT NOT NULL,
	name        TEXT NOT NULL,
	key_version INTEGER NOT NULL,
	ciphertext  BLOB NOT NULL,
	updated_at  TEXT NOT NULL,
	PRIMARY KEY (tenant_id, vertical_id, name)
);

CREATE TABLE IF NOT EXISTS approvals (
	approval_id         TEXT PRIMARY KEY,
	tenant_id           TEXT NOT NULL,
	vertical_id         TEXT NOT NULL,
	decision_id         TEXT NOT NULL,
	action_hash         TEXT NOT NULL,
	key_version         INTEGER NOT NULL,
	nonce_ciphertext    BLOB NOT NULL,
	proposal_ciphertext BLOB NOT NULL,
	state               TEXT NOT NULL,
	requested_by        TEXT NOT NULL,
	resolved_by         TEXT NOT NULL DEFAULT '',
	reason              TEXT NOT NULL DEFAULT '',
	created_at          TEXT NOT NULL,
	expires_at          TEXT NOT NULL,
	resolved_at         TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_approvals_scope_state
	ON approvals (tenant_id, vertical_id, state, expires_at);

CREATE TABLE IF NOT EXISTS audit_entries (
	seq            INTEGER PRIMARY KEY,
	id             TEXT NOT NULL UNIQUE,
	timestamp_ns   INTEGER NOT NULL,
	prev_hash      TEXT NOT NULL,
	entry_hash     TEXT NOT NULL,
	signature      TEXT NOT NULL,
	tenant_id      TEXT NOT NULL,
	vertical_id    TEXT NOT NULL,
	principal_id   TEXT NOT NULL DEFAULT '',
	principal_role TEXT NOT NULL DEFAULT '',
	kind           TEXT NOT NULL,
	decision_id    TEXT NOT NULL DEFAULT '',
	approval_id    TEXT NOT NULL DEFAULT '',
	action_hash    TEXT NOT NULL DEFAULT '',
	summary        TEXT NOT NULL,
	payload_json   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_scope_seq
	ON audit_entries (tenant_id, vertical_id, seq);
`,
		},
		{
			version: 2,
			ddl: `
ALTER TABLE audit_entries ADD COLUMN parent_event_id TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN correlation_id  TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_audit_correlation
	ON audit_entries (tenant_id, vertical_id, correlation_id);
`,
		},
		{
			version: 3,
			ddl: `
CREATE TABLE IF NOT EXISTS sessions (
	session_id      TEXT PRIMARY KEY,
	tenant_id       TEXT NOT NULL,
	vertical_id     TEXT NOT NULL,
	correlation_id  TEXT NOT NULL DEFAULT '',
	title           TEXT NOT NULL DEFAULT '',
	owner_principal TEXT NOT NULL,
	status          TEXT NOT NULL,
	next_seq        INTEGER NOT NULL DEFAULT 1,
	max_turns       INTEGER NOT NULL,
	expires_at      TEXT NOT NULL,
	created_at      TEXT NOT NULL,
	updated_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_scope
	ON sessions (tenant_id, vertical_id, updated_at);

CREATE TABLE IF NOT EXISTS session_participants (
	session_id   TEXT NOT NULL,
	principal    TEXT NOT NULL,
	access_level TEXT NOT NULL,
	granted_by   TEXT NOT NULL,
	granted_at   TEXT NOT NULL,
	PRIMARY KEY (session_id, principal),
	FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_session_participants_principal
	ON session_participants (principal, session_id);

CREATE TABLE IF NOT EXISTS session_turns (
	session_id         TEXT NOT NULL,
	turn_seq           INTEGER NOT NULL,
	author_principal   TEXT NOT NULL,
	author_role        TEXT NOT NULL,
	kind               TEXT NOT NULL,
	key_version        INTEGER NOT NULL DEFAULT 1,
	content_ciphertext BLOB NOT NULL,
	created_at         TEXT NOT NULL,
	PRIMARY KEY (session_id, turn_seq),
	FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);
`,
		},
		{
			version: 4,
			ddl: `
CREATE TABLE IF NOT EXISTS execution_plans (
	plan_id         TEXT PRIMARY KEY,
	tenant_id       TEXT NOT NULL,
	vertical_id     TEXT NOT NULL,
	session_id      TEXT NOT NULL,
	turn_seq        INTEGER NOT NULL,
	plan_hash       TEXT NOT NULL,
	status          TEXT NOT NULL,
	key_version     INTEGER NOT NULL DEFAULT 1,
	plan_ciphertext BLOB NOT NULL,
	created_at      TEXT NOT NULL,
	resolved_at     TEXT NOT NULL DEFAULT '',
	resolved_by     TEXT NOT NULL DEFAULT '',
	FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_execution_plans_session
	ON execution_plans (tenant_id, vertical_id, session_id, created_at);
`,
		},
		{
			version: 5,
			ddl: `
CREATE TABLE IF NOT EXISTS asset_nodes (
	tenant_id             TEXT NOT NULL,
	vertical_id           TEXT NOT NULL,
	node_id               TEXT NOT NULL,
	kind                  TEXT NOT NULL,
	config_hash           TEXT NOT NULL,
	key_version           INTEGER NOT NULL DEFAULT 1,
	attributes_ciphertext BLOB NOT NULL,
	exposed_public        INTEGER NOT NULL DEFAULT 0,
	drifted               INTEGER NOT NULL DEFAULT 0,
	first_seen_at         TEXT NOT NULL,
	last_seen_at          TEXT NOT NULL,
	PRIMARY KEY (tenant_id, vertical_id, node_id)
);

CREATE TABLE IF NOT EXISTS asset_edges (
	tenant_id   TEXT NOT NULL,
	vertical_id TEXT NOT NULL,
	src_node_id TEXT NOT NULL,
	relation    TEXT NOT NULL,
	dst_node_id TEXT NOT NULL,
	updated_at  TEXT NOT NULL,
	PRIMARY KEY (tenant_id, vertical_id, src_node_id, relation, dst_node_id)
);

CREATE INDEX IF NOT EXISTS idx_asset_edges_src
	ON asset_edges (tenant_id, vertical_id, src_node_id);

CREATE TABLE IF NOT EXISTS playbooks (
	playbook_id           TEXT PRIMARY KEY,
	tenant_id             TEXT NOT NULL,
	vertical_id           TEXT NOT NULL,
	source_session_id     TEXT NOT NULL DEFAULT '',
	title                 TEXT NOT NULL,
	tags                  TEXT NOT NULL DEFAULT '',
	key_version           INTEGER NOT NULL DEFAULT 1,
	resolution_ciphertext BLOB NOT NULL,
	verified_by           TEXT NOT NULL,
	created_at            TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_playbooks_scope
	ON playbooks (tenant_id, vertical_id, created_at);

CREATE VIRTUAL TABLE IF NOT EXISTS playbooks_fts USING fts5(
	playbook_id UNINDEXED,
	tenant_id UNINDEXED,
	vertical_id UNINDEXED,
	title,
	tags
);
`,
		},
		{
			version: 6,
			ddl: `
CREATE TABLE IF NOT EXISTS operations (
	operation_id           TEXT PRIMARY KEY,
	proposal_id            TEXT NOT NULL,
	tenant_id              TEXT NOT NULL,
	vertical_id            TEXT NOT NULL,
	target                 TEXT NOT NULL,
	action_hash            TEXT NOT NULL,
	idempotency_key        TEXT NOT NULL DEFAULT '',
	authorization_state    TEXT NOT NULL,
	execution_state        TEXT NOT NULL,
	external_effect_state  TEXT NOT NULL,
	reconciliation_state   TEXT NOT NULL,
	key_version            INTEGER NOT NULL DEFAULT 1,
	record_ciphertext      BLOB NOT NULL,
	created_at             TEXT NOT NULL,
	updated_at             TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_operations_scope_exec
	ON operations (tenant_id, vertical_id, execution_state, reconciliation_state);

CREATE INDEX IF NOT EXISTS idx_operations_idempotency
	ON operations (tenant_id, vertical_id, idempotency_key);

ALTER TABLE audit_entries ADD COLUMN config_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN policy_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN execution_context_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN kernel_version TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN objective_id TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN plan_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN requested_by TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN approved_by TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN skill_version TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN wasm_sha256 TEXT NOT NULL DEFAULT '';
`,
		},
		{
			version: 7,
			ddl: `
CREATE TABLE IF NOT EXISTS objectives (
	objective_id        TEXT PRIMARY KEY,
	tenant_id           TEXT NOT NULL,
	vertical_id         TEXT NOT NULL,
	status              TEXT NOT NULL,
	active_plan_version INTEGER NOT NULL DEFAULT 0,
	key_version         INTEGER NOT NULL DEFAULT 1,
	record_ciphertext   BLOB NOT NULL,
	created_at          TEXT NOT NULL,
	updated_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_objectives_scope ON objectives (tenant_id, vertical_id, status, updated_at);
CREATE TABLE IF NOT EXISTS objective_plans (
	objective_id      TEXT NOT NULL,
	plan_version      INTEGER NOT NULL,
	tenant_id         TEXT NOT NULL,
	vertical_id       TEXT NOT NULL,
	plan_hash         TEXT NOT NULL,
	workflow_status   TEXT NOT NULL,
	key_version       INTEGER NOT NULL DEFAULT 1,
	plan_ciphertext   BLOB NOT NULL,
	created_at        TEXT NOT NULL,
	updated_at        TEXT NOT NULL,
	PRIMARY KEY (objective_id, plan_version)
);
CREATE TABLE IF NOT EXISTS workflow_nodes (
	objective_id      TEXT NOT NULL,
	plan_version      INTEGER NOT NULL,
	node_id           TEXT NOT NULL,
	tenant_id         TEXT NOT NULL,
	vertical_id       TEXT NOT NULL,
	status            TEXT NOT NULL,
	operation_id      TEXT NOT NULL DEFAULT '',
	key_version       INTEGER NOT NULL DEFAULT 1,
	node_ciphertext   BLOB NOT NULL,
	updated_at        TEXT NOT NULL,
	PRIMARY KEY (objective_id, plan_version, node_id)
);
CREATE INDEX IF NOT EXISTS idx_workflow_nodes_status ON workflow_nodes (tenant_id, vertical_id, status);
`,
		},
	}
}

func runMigrations(ctx context.Context, db *DB) error {
	return db.WriteTx(ctx, func(tx *sql.Tx) error {
		const metaTable = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	applied_at TEXT NOT NULL
);`
		if _, err := tx.ExecContext(ctx, metaTable); err != nil {
			return fmt.Errorf("create schema_migrations: %w", err)
		}

		for _, m := range schemaMigrations() {
			var exists int
			err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, m.version).Scan(&exists)
			if err != nil {
				return fmt.Errorf("check migration %d: %w", m.version, err)
			}
			if exists > 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, m.ddl); err != nil {
				return fmt.Errorf("apply migration %d: %w", m.version, err)
			}
			now := time.Now().UTC().Format(time.RFC3339Nano)
			if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, m.version, now); err != nil {
				return fmt.Errorf("record migration %d: %w", m.version, err)
			}
		}
		return nil
	})
}
