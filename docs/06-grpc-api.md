# 06 — gRPC API Reference (`vraxter.v1`)

This document is the complete wire-level reference for the **8 gRPC services** and **30 RPCs** defined in `api/proto/vraxter/v1/` (generated Go package: `github.com/vraxter/core/pkg/api/v1`).

> **Licensing Note:** Under the Apache-2.0 **Protocol & Interface Exception** in [LICENSE](../LICENSE), external clients, UIs, SDKs, and integrations communicating with `vraxterd` using `api/proto/vraxter/v1/` and `pkg/api/v1/` are not subject to AGPL-3.0 copyleft requirements.

---

## 1. Transport, Message Limits & Scope Enforcement

- **Transports**: Unix Domain Socket (OS PeerCred) and/or TCP mutual TLS 1.3 (`tls.VersionTLS13`, client X.509 certificate required).
- **Default Frame Caps**: `max_recv_msg_bytes = 4 MiB`, `max_send_msg_bytes = 4 MiB`.
- **Fail-Closed AuthN & RBAC Interceptor (`internal/transport/interceptors.go`)**:
  - Every unary and streaming RPC extracts a verified `PeerIdentity` from UDS PeerCred or mTLS X.509/SPIFFE credentials.
  - Missing/invalid credentials return `Unauthenticated`; unauthorized roles return `PermissionDenied`; both record an `access_denied` entry fail-closed in `AuditLedger`.
  - Unknown methods default-deny.
- **Scope Enforcement**:
  - **Tenant/Vertical Scope (`authorizeScope`)**: Every RPC validates that the caller's `PeerIdentity` is permitted for `(request.tenant_id, request.vertical_id)` (empty fields default to the caller's bound principal scope).
  - **Daemon Scope**: `ConfigService.GetHealth`, `ConfigService.GetConfig`, and `AuditService.VerifyChain` additionally require `(tenant_id, vertical_id)` to match the running daemon's active `(cfg.TenantID, cfg.VerticalID)`.

---

## 2. Complete RBAC Authorization Matrix (All 30 RPCs)

| Service | RPC Method | Streaming | `viewer` | `operator` | `security_admin` | Scope / Notes |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **`ConfigService`** | `GetHealth` | Unary | Allow | Allow | Allow | Daemon-scoped |
| | `GetConfig` | Unary | Allow | Allow | Allow | Daemon-scoped (secret-free) |
| | `UpdateConfig` | Unary | Deny | Deny | Allow | Hot-reload; commits `config_changed` / `airgap_downgrade` |
| **`EventService`** | `IngestEvent` | Unary | Deny | Allow | Allow | Sync (`sync=true`) or async Fast-Path enqueue |
| | `SubscribeTelemetry` | Server | Allow | Allow | Allow | Scoped real-time telemetry stream |
| **`ApprovalService`** | `ListPending` | Unary | Allow | Allow | Allow | Scoped pending HITL tickets |
| | `GetApproval` | Unary | Allow | Allow | Allow | Single scoped HITL ticket |
| | `ResolveApproval` | Unary | Deny | Allow | Allow | Verifies nonce + active deny rules; executes if approved |
| **`SkillService`** | `InspectSkill` | Unary | Allow | Allow | Allow | Read-only `SkillInfo` metadata |
| | `VerifySkill` | Unary | Allow | Allow | Allow | Stateless Ed25519 + SHA-256 + import + limit check |
| | `LoadBundle` | Unary | Deny | Deny | Allow | Commits `skill_loaded` / `skill_rejected` fail-closed |
| | `ListSkills` | Unary | Allow | Allow | Allow | Lists loaded WASM skills in scope |
| **`AuditService`** | `QueryAudit` | Unary | Allow | Allow | Allow | Paginated query (`kind`, `after_seq`, `limit`) |
| | `VerifyChain` | Unary | Allow | Allow | Allow | Daemon-scoped full dual-sink cryptographic verification |
| **`SessionService`** | `GetSession` | Unary | Allow | Allow | Allow | Requires session participant ACL |
| | `ListSessions` | Unary | Allow | Allow | Allow | Lists caller-accessible sessions in scope |
| | `CreateSession` | Unary | Deny | Allow | Allow | Commits `session_created`; caller becomes `owner` |
| | `AppendTurn` | Unary | Deny | Allow | Allow | Requires `owner`/`collaborator`; optimistic `expected_seq` |
| | `ShareSession` | Unary | Deny | Allow | Allow | `owner` only; RBAC ceiling blocks `viewer` -> `collaborator`; commits `session_shared` |
| | `RevokeParticipant` | Unary | Deny | Allow | Allow | `owner` only; commits `session_access_revoked` |
| | `CloseSession` | Unary | Deny | Allow | Allow | `owner` only; commits `session_closed` |
| | `Converse` | Unary | Deny | Allow | Allow | Unary natural-language turn with `PlanGate` |
| | `ConverseStream` | Server | Deny | Allow | Allow | Streams 9-stage `ConverseProgressEvent` + final response |
| | `ResolvePlan` | Server | Deny | Allow | Allow | Approves/rejects persisted `ExecutionPlan`; streams execution |
| **`TopologyService`** | `UpsertSnapshot` | Unary | Deny | Allow | Allow | Reconciles discovery snapshot & returns `DriftDelta` |
| | `QueryBlastRadius` | Unary | Allow | Allow | Allow | Bounded BFS reachability subgraph (`1..16` hops) |
| | `GetNode` | Unary | Allow | Allow | Allow | Retrieves & decrypts single `AssetNode` in scope |
| **`PlaybookService`** | `SavePlaybook` | Unary | Deny | Allow | Allow | Commits `playbook_saved` fail-closed; FTS5-indexed |
| | `PromoteSession` | Unary | Deny | Allow | Allow | Promotes closed session to encrypted FTS5 playbook |
| | `SearchPlaybooks` | Unary | Allow | Allow | Allow | Offline SQLite FTS5 lexical runbook search |

---

## 3. Service & Message Contracts

### 3.1 `ConfigService` (`config.proto`)
- **`GetHealth(GetHealthRequest{tenant_id, vertical_id}) -> GetHealthResponse{status: HealthStatus}`**
  `HealthStatus`: `running`, `tenant_id`, `vertical_id`, `airgap_mode`, `audit_valid`, `audit_entries`, `cognitive_circuit` (`disabled`, `closed`, `open`, `half_open`).
- **`GetConfig(GetConfigRequest{tenant_id, vertical_id}) -> GetConfigResponse{tenant_id, vertical_id, airgap_mode, config_json}`**
  Returns the sanitized, secret-free JSON representation of the live `VerticalConfig`.
- **`UpdateConfig(UpdateConfigRequest{tenant_id, vertical_id, config_json}) -> UpdateConfigResponse{updated, airgap_mode}`**
  Requires `security_admin`. Rejects structural boot-time mutations (`tenant_id`, `vertical_id`, `security.crypto`, `transport`, `state_limits`, `schedules`) and pre-compiles CEL before writing to the audit ledger.

### 3.2 `EventService` (`event.proto`)
- **`IngestEvent(IngestEventRequest{event: Event, sync: bool}) -> IngestEventResponse{event_id, accepted, results: []ActionResult}`**
  `Event`: `id`, `tenant_id`, `vertical_id`, `source`, `kind`, `timestamp_unix_ns`, `payload_json`, `metadata`, `session_id`. When `sync=true`, executes the OODA Fast-Path inline and returns `results`; when `sync=false`, enqueues into the bounded `fastQueue` (returns `ResourceExhausted` under backpressure).
- **`SubscribeTelemetry(SubscribeTelemetryRequest{tenant_id, vertical_id}) -> stream SubscribeTelemetryResponse{event: TelemetryEvent}`**
  Streams scoped `TelemetryEvent` updates (`id`, `kind`, `timestamp_unix_ns`, `event_id`, `proposal_id`, `decision_id`, `details_json`).

### 3.3 `ApprovalService` (`approval.proto`)
- **`ListPending(ListPendingRequest{tenant_id, vertical_id}) -> ListPendingResponse{tickets: []ApprovalTicket}`**
- **`GetApproval(GetApprovalRequest{tenant_id, vertical_id, approval_id}) -> GetApprovalResponse{ticket: ApprovalTicket}`**
- **`ResolveApproval(ResolveApprovalRequest{tenant_id, vertical_id, approval_id, nonce, decision, reason}) -> ResolveApprovalResponse{ticket: ApprovalTicket, action_result: ActionResult}`**
  `decision` must be `"approve"` or `"reject"`. Verifies the single-use CSPRNG `nonce`, checks expiration, re-evaluates active `EffectDeny` rules, commits `approval_resolved`, and if approved executes the exact verified `ActionProposal` via `ExecutionPipeline.ExecuteApproved`.

### 3.4 `SkillService` (`skill.proto`)
- **`InspectSkill(InspectSkillRequest{tenant_id, vertical_id, name}) -> InspectSkillResponse{skill: SkillInfo}`**
- **`VerifySkill(VerifySkillRequest{tenant_id, vertical_id, manifest_json, wasm_bytes}) -> VerifySkillResponse{valid, reason}`**
  Performs stateless Ed25519 signature, SHA-256 digest, import allowlist, table ceiling, fuel-rewrite, and resource limit checks without mutating the loaded registry.
- **`LoadBundle(LoadBundleRequest{tenant_id, vertical_id, manifest_json, wasm_bytes}) -> LoadBundleResponse{skill: SkillInfo}`**
  Requires `security_admin` matching the manifest's exact `(tenant_id, vertical_id)`. Commits `skill_loaded` (or `skill_rejected` on failure) fail-closed before registering the skill in `wazero`.

### 3.5 `AuditService` (`audit.proto`)
- **`QueryAudit(QueryAuditRequest{tenant_id, vertical_id, kind, after_seq, limit}) -> QueryAuditResponse{entries: []AuditEntry}`**
  Reads filtered forensic entries from SQLite WAL in ascending sequence order.
- **`VerifyChain(VerifyChainRequest{tenant_id, vertical_id}) -> VerifyChainResponse{valid, entries_checked, first_seq, last_seq, last_hash, broken_at_seq, failure_reason, dual_sink_consistent}`**
  Verifies full hash-chain continuity, Ed25519 signatures, and SQLite/JSONL parity on the active daemon scope.

### 3.6 `SessionService` (`session.proto`)
- **`CreateSession(CreateSessionRequest{tenant_id, vertical_id, correlation_id, title, max_turns, ttl_ns}) -> CreateSessionResponse{session}`**
- **`GetSession(GetSessionRequest{tenant_id, vertical_id, session_id, last_turns}) -> GetSessionResponse{session}`**
- **`ListSessions(ListSessionsRequest{tenant_id, vertical_id}) -> ListSessionsResponse{sessions}`**
- **`AppendTurn(AppendTurnRequest{tenant_id, vertical_id, session_id, kind, content, optional expected_seq}) -> AppendTurnResponse{turn}`**
  Supports optimistic concurrency via `expected_seq` (mismatch returns `Aborted`).
- **`ShareSession(ShareSessionRequest{tenant_id, vertical_id, session_id, target_principal, target_tenant_id, target_vertical_id, target_global_role, access_level}) -> ShareSessionResponse{participant}`**
  `access_level` is `"collaborator"` or `"observer"`. Enforces same-tenant/vertical sharing and blocks elevating a `viewer` principal to `collaborator`.
- **`RevokeParticipant(RevokeParticipantRequest{tenant_id, vertical_id, session_id, target_principal}) -> RevokeParticipantResponse{revoked}`**
- **`CloseSession(CloseSessionRequest{tenant_id, vertical_id, session_id}) -> CloseSessionResponse{session}`**
- **`Converse(ConverseRequest{tenant_id, vertical_id, session_id, message, model_profile_override, plan_mode}) -> ConverseResponse`**
  `plan_mode`: `"auto"`, `"smart"`, or `"plan_first"`. Returns `assistant_message`, `executed_actions`, `pending_approvals`, `plan`, and `artifacts`.
- **`ConverseStream(ConverseRequest) -> stream ConverseProgressEvent`**
  Streams stages (`resolving_intent`, `plan_ready`, `awaiting_plan_approval`, `step_started`, `step_completed`, `step_failed`, `awaiting_hitl`, `synthesizing`, `completed`) with `step_index`, `total_steps`, `target`, `detail`, `duration_ms`, optional `plan`, and terminal `final_response`.
- **`ResolvePlan(ResolvePlanRequest{tenant_id, vertical_id, session_id, plan_id, approved}) -> stream ConverseProgressEvent`**
  Verifies canonical `plan_hash`, commits `plan_approved` or `plan_rejected`, and if approved streams step execution through `PolicyGate` + sandbox + synthesis.

---

## 4. gRPC Status Code Mappings (`mapKernelError`)

| gRPC Code | Triggering Kernel Errors |
| :--- | :--- |
| `Unauthenticated` | Missing or invalid UDS PeerCred / mTLS 1.3 client certificate. |
| `PermissionDenied` | RBAC role violation, cross-tenant/vertical access, `ErrPermissionDenied`, `ErrDenied`, `ErrAirgapViolation`. |
| `InvalidArgument` | `ErrInvalidInput`, `ErrInvalidConfig`, `ErrInvalidTenant`, `ErrInvalidVertical`, `ErrSchemaViolation`, `ErrApprovalInvalidNonce`. |
| `NotFound` | `ErrApprovalNotFound`, `ErrSecretNotFound`, `ErrSessionNotFound`, `ErrPlanNotFound`. |
| `Aborted` | `ErrSessionConflict` (`expected_seq` optimistic concurrency conflict). |
| `FailedPrecondition` | `ErrApprovalExpired`, `ErrApprovalAlreadyConsumed`, `ErrApprovalTampered`, `ErrSkillSignatureInvalid`, `ErrSkillHashMismatch`, `ErrForbiddenImport`, `ErrSessionClosed`, `ErrSessionExpired`, `ErrPlanTampered`, `ErrPlanAlreadyResolved`. |
| `ResourceExhausted` | `ErrRateLimited` (queue backpressure or policy rate limit), `ErrConcurrencyLimit`. |
| `Internal` | `ErrAuditFailure`, `ErrAuditTampered`, recovered panics, or unexpected internal failures (sanitized message; no secret leakage). |

---

## 5. `vraxterctl` Operational Examples

### Connection Flags
- **Local UDS**: `--uds ./vraxter-home/vraxterd.sock --tenant default --vertical vraxter-sentinel`
- **Remote mTLS 1.3**: `--addr 127.0.0.1:8443 --cert ./vraxter-home/certs/client.crt --key ./vraxter-home/certs/client.key --ca ./vraxter-home/certs/ca.crt --server-name localhost --tenant default --vertical vraxter-sentinel`

### Common Commands

```bash
# 1. Check daemon health & cognitive circuit breaker status (UDS)
./bin/vraxterctl --uds ./vraxter-home/vraxterd.sock --tenant default --vertical vraxter-sentinel health

# 2. Verify cryptographic dual-sink audit chain (mTLS 1.3)
./bin/vraxterctl \
  --addr 127.0.0.1:8443 \
  --cert ./vraxter-home/certs/client.crt \
  --key ./vraxter-home/certs/client.key \
  --ca ./vraxter-home/certs/ca.crt \
  --server-name localhost \
  --tenant default --vertical vraxter-sentinel \
  audit verify

# 3. Emit a synchronous Fast-Path event
./bin/vraxterctl --uds ./vraxter-home/vraxterd.sock --tenant default --vertical vraxter-sentinel \
  event emit --source sensor-1 --kind port.open --payload '{"node":"web-01","port":22}' --sync=true

# 4. Tail live telemetry (stop after 5 events)
./bin/vraxterctl --uds ./vraxter-home/vraxterd.sock --tenant default --vertical vraxter-sentinel \
  telemetry tail --limit 5

# 5. List and resolve a pending HITL approval ticket
./bin/vraxterctl --uds ./vraxter-home/vraxterd.sock --tenant default --vertical vraxter-sentinel \
  approval list

./bin/vraxterctl --uds ./vraxter-home/vraxterd.sock --tenant default --vertical vraxter-sentinel \
  approval resolve --id <APPROVAL_ID> --nonce <NONCE> --decision approve --reason "Verified change ticket CHG-1042"

# 6. Interactive session with PlanGate confirmation and streaming progress
./bin/vraxterctl --uds ./vraxter-home/vraxterd.sock --tenant default --vertical vraxter-sentinel \
  session ask --plan-mode plan_first "Audit TLS certificate expiry on internal gateways"

./bin/vraxterctl --uds ./vraxter-home/vraxterd.sock --tenant default --vertical vraxter-sentinel \
  session plan-approve <SESSION_ID> <PLAN_ID>

# 7. Collaborative session management
./bin/vraxterctl --uds ./vraxter-home/vraxterd.sock --tenant default --vertical vraxter-sentinel \
  session share --id <SESSION_ID> --principal analyst-2 --level observer

./bin/vraxterctl --uds ./vraxter-home/vraxterd.sock --tenant default --vertical vraxter-sentinel \
  session close <SESSION_ID>
```

---

## Related Guides

- [01 — Architecture](01-architecture.md) — Internal OODA, `ConverseEngine`, and `PlanGate` mechanics.
- [02 — Security Model](02-security-model.md) — RBAC, HITL, and *Audit-Before-Act* security invariants.
- [04 — Airgap Operations](04-airgap-operations.md) — Bootstrapping UDS PeerCred and mTLS 1.3 PKI.
