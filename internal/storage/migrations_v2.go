package storage

func schemaMigrationsV2() []migration {
	return []migration{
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
		{
			version: 8,
			ddl: `
CREATE TABLE IF NOT EXISTS revocations (
	revocation_id TEXT PRIMARY KEY,
	tenant_id     TEXT NOT NULL,
	vertical_id   TEXT NOT NULL,
	kind          TEXT NOT NULL,
	subject       TEXT NOT NULL,
	revoked_by    TEXT NOT NULL,
	reason        TEXT NOT NULL DEFAULT '',
	revoked_at    TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_revocations_unique
	ON revocations (tenant_id, vertical_id, kind, subject);

CREATE TABLE IF NOT EXISTS config_versions (
	tenant_id         TEXT NOT NULL,
	vertical_id       TEXT NOT NULL,
	version           INTEGER NOT NULL,
	config_hash       TEXT NOT NULL,
	policy_hash       TEXT NOT NULL,
	key_version       INTEGER NOT NULL DEFAULT 1,
	record_ciphertext BLOB NOT NULL,
	created_at        TEXT NOT NULL,
	PRIMARY KEY (tenant_id, vertical_id, version)
);

CREATE TABLE IF NOT EXISTS clock_watermarks (
	scope_key         TEXT PRIMARY KEY,
	high_water_unix   INTEGER NOT NULL,
	updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_anchors (
	seq              INTEGER PRIMARY KEY,
	entry_hash       TEXT NOT NULL,
	prev_anchor_hash TEXT NOT NULL DEFAULT '',
	receipt_json     TEXT NOT NULL,
	anchored_at      TEXT NOT NULL
);
`,
		},
		{
			version: 9,
			ddl: `
ALTER TABLE approvals ADD COLUMN approver_pub_key TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN approver_signature TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN signed_approval_json TEXT NOT NULL DEFAULT '';
`,
		},
		{
			version: 10,
			ddl: `
CREATE TABLE IF NOT EXISTS idempotency_keys (
	tenant_id       TEXT NOT NULL,
	vertical_id     TEXT NOT NULL,
	idempotency_key TEXT NOT NULL,
	request_hash    TEXT NOT NULL,
	objective_id    TEXT NOT NULL,
	state           TEXT NOT NULL,
	created_at      TEXT NOT NULL,
	updated_at      TEXT NOT NULL,
	PRIMARY KEY (tenant_id, vertical_id, idempotency_key)
);
CREATE TABLE IF NOT EXISTS event_dedup (
	dedup_key   TEXT PRIMARY KEY,
	expires_ns  INTEGER NOT NULL,
	created_ns  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_event_dedup_exp ON event_dedup (expires_ns);
ALTER TABLE workflow_nodes ADD COLUMN attempt INTEGER NOT NULL DEFAULT 0;
ALTER TABLE audit_entries ADD COLUMN event_id TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN source TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN node_id TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_entries ADD COLUMN originating_client TEXT NOT NULL DEFAULT '';
`,
		},
	}
}
