# Changelog

All notable changes to **Vraxter Core** (`github.com/vraxter/core`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.7.0] - 2026-12-05

**Phase P4 — Ecosystem & Expansion (Hito 5 — Expandable Ecosystem)**: multi-node verifiable attenuated delegation with signed receipts (`vraxter.delegation.v1` / `vraxter.receipt.v1`), provider-agnostic node identity (local Ed25519 + SPIFFE), optional distributed coordination with monotonic fencing tokens & differentiated partition consistency, and Enterprise IAM (OIDC/SAML/LDAP abstraction + multi-org hierarchy + autonomous local operation & audited break-glass during IdP outages).

### Added

- **Verifiable Cross-Node Delegation & Receipts (`pkg/kernel/p4_federation.go`, `internal/federation/delegation.go`, `pkg/runtime/p4_federation.go`):**
  - Strictly attenuated `DelegationToken` chains (`max_delegation_depth`, monotonic subsetting of capabilities, targets, action kinds, read-only, budget, timeout, fuel, network modes, secret refs, and expiry) failing closed with `ErrDelegationEscalation` / `ErrDelegationDepthExceeded`.
  - Receiving nodes always re-evaluate local `PolicyGate` + local HITL + local revocations and emit Ed25519-signed `DelegationReceipt`s (`vraxter.receipt.v1`) carrying `plan_hash`, `policy_hash`, `output_sha256`, `correlation_id`, and observability `trace_id`.
- **Optional Distributed Coordination & Monotonic Fencing (`internal/federation/coordination.go`):**
  - `LeaseCoordinator` + target-side `FencingGuard` protecting shared-resource mutations with strictly monotonic `FencingToken`s (rejecting stale partitioned lease holders with `ErrLeaseFenced`) while keeping local autonomous operations 100% available during partitions.
- **Enterprise IAM & Multi-Organization Hierarchy (`internal/iam/enterprise_iam.go`):**
  - Decoupled `IdentityProvider` abstraction + signed EdDSA `OIDCProvider` mapping external claims to local RBAC principals & `OrganizationScope` (`logical` vs `cryptographic` isolation).
  - Explicit fail-closed IdP outage behavior (`ErrIdPUnavailable` on new IdP logins, zero impact on autonomous local operations, plus offline-signed emergency `BreakGlassChallenge` audited with `AUDIT_IAM_BREAK_GLASS`).

---

## [1.6.1] - 2026-12-05

### Fixed

- **Concurrency Data Race in `VerticalConfig.Normalize` (`pkg/config/vertical.go`):** Clone `Security.RBAC.Bindings` before normalizing fields so concurrent `ComputeExecutionContextHash` / `ComputePolicyHash` calls under sustained multi-worker soak load never race on shared slice backing arrays (caught by P3.2 `-race` soak test).
- **Native macOS ARM64 Runner (`nightly-validation.yml`):** Switch retired `macos-14` runner label to `macos-latest` (`macos-15` Apple Silicon ARM64).

---

## [1.6.0] - 2026-12-05

**Phase P3 — Validation & Production Readiness (Hito 4 — Validated Platform)**: reproducible 3-profile benchmark suite (`Micro`, `Load`, `End-to-End`), sustained mixed-workload soak harness with `pprof` snapshots, compile-time-gated `-tags=chaos` deterministic failpoints with 10 Chaos & Recovery scenarios, expanded 7-surface fuzzing (`FuzzMTLSAndProtoParsing`), and native 4-platform validation workflow (`linux/amd64`, `windows/amd64`, `linux/arm64`, `darwin/arm64`).

### Added

- **3-Profile Benchmark Suite (`test/bench/benchmarks_test.go`):** Microbenchmarks (cold/warm AOT startup, Ed25519 `SignedApproval`, direct WASM skill, `AuditLedger` verification, gRPC UDS), multi-core concurrent load benchmark, and full multi-node deterministic DAG + signed `EvidenceBundle` end-to-end benchmark with p50/p95 reporting.
- **Soak Test Harness (`test/soak/soak_test.go`):** Configurable duration (`-soak.duration=72h`/`168h`) sustained mixed-workload soak runner exercising direct skills, DAG workflows, policy denials, personal-Ed25519 four-eyes HITL approvals, `audit.jsonl` rotations, WORM anchoring, periodic ledger verification, and automatic `pprof` heap snapshots.
- **Deterministic Chaos Failpoints & 10 Recovery Scenarios (`internal/chaos/`, `internal/objective/node_exec.go`, `test/chaos/chaos_recovery_test.go`):** Build-tag-gated (`//go:build chaos`) failpoints strictly excluded from production binaries (verified zero symbols via `go tool nm`), validating all 10 crash/corruption/full-disk/transport-drop/restore-anti-replay recovery invariants.
- **gRPC & mTLS Fuzz Target & 4-Platform Validation Workflow (`internal/transport/fuzz_test.go`, `.github/workflows/nightly-validation.yml`):** Added `FuzzMTLSAndProtoParsing` and native 4-platform CI validation across `ubuntu-latest`, `windows-latest`, `ubuntu-24.04-arm`, and `macos-14`.

---

## [1.5.0] - 2026-12-05

**Phase P2 — Productization & Administration (Hito 3 — Operational Product)**: separated administrative roles, offline-signed configuration proposals (`Prepare -> Sign Offline -> Apply`), versioned canonical `config history/diff/rollback`, real persistent revocation with active stream termination, personal Ed25519 signed approvals (`vraxter.approval.v1`), secret-free `.vxvert` vertical packages with semantic capability compatibility checks, zero-phone-home offline licensing with honest 3-level clock handling, external WORM ledger anchoring with fork/truncation detection, and low-cardinality Prometheus/health observability.

### Added

- **Separated Administrative Roles & `AdminService` (`pkg/kernel/tenant.go`, `pkg/kernel/p2_admin.go`, `api/proto/vraxter/v1/admin.proto`, `internal/transport/admin_srv.go`):**
  - Distinct RBAC roles `identity_admin`, `policy_admin`, and `crypto_admin` (alongside compound `security_admin`) enforced across gRPC interceptors and `Kernel` APIs.
  - Persistent SQLite v8 tables (`revocations`, `config_versions`, `clock_watermarks`, `ledger_anchors`).
  - Real persistent revocation (`principal`, `cert_serial`, `public_key`, `session`) enforced in gRPC interceptors across daemon restarts and wired to active `TelemetryHub` stream termination.
  - Offline-signed configuration workflow (`PrepareConfigProposal`, `SignConfigProposalOffline`, `ApplySignedConfigProposal`) keeping `config_admin.key` off production hosts, plus versioned canonical `ConfigHistory`, `ConfigDiff`, and audited `ConfigRollback`.
- **Personal Ed25519 Signed Approvals (`internal/policy/signed_approval.go`, `api/proto/vraxter/v1/approval.proto`):**
  - Canonical RFC 8785 JCS `SignedApprovalObject` (`domain_separator: "vraxter.approval.v1"`) bound strictly to `(approval_id, tenant_id, vertical_id, policy_hash, execution_context_hash, action_hash, nonce, expires_at, requested_by, approved_by)` and verified against approvers' enrolled `ApproverPubKeyHex`.
- **`.vxvert` Vertical Packages (`internal/verticalpkg/vxvert.go`):**
  - Ed25519-signed, secret-free vertical manifests (fail-closed rejection of embedded private keys/secrets), core semver bounds, and semantic capability compatibility checks (`RequiredReadOnly`, `MinVersion`, `InputSchemaDigest`).
- **Offline Commercial Licensing (`internal/license/license.go`):**
  - Zero phone-home Ed25519 verification with honest 3-level offline clock anomaly handling (`normal`, `minor_adjustment <=15m`, `anomaly_grace >15m`, `untrusted_expired`) and non-destructive commercial policy preserving authorized operations, data, and audit.
- **External WORM Ledger Anchoring & Observability (`internal/anchor/anchor.go`, `internal/observability/obs.go`):**
  - Signed append-only WORM `AnchorReceipt` verification detecting `node_generation` regressions, `seq` truncation, and hash forks fail-closed (`ErrAnchorForkDetected`), upgrading `ExportAnchoredEvidenceBundle` to `assurance_level: "externally_anchored"` with canonical re-signing.
  - Strictly minimal `/healthz` & `/readyz` (zero internal detail leak) and low-cardinality Prometheus `/metrics` strictly rejecting `objective_id`, `session_id`, `principal_id`, and `approval_id` labels.

---

## [1.4.1] - 2026-12-05

### Fixed

- **Canonical Node I/O SHA-256 in `EvidenceBundle` (`internal/objective/evidence.go`):** Compute `input_sha256` and `output_sha256` over RFC 8785 JCS canonical JSON so offline `VerifyEvidenceBundle` remains 100% invariant across pretty-printed/reformatted JSON files.

---

## [1.4.0] - 2026-12-05

**Phase P1 — Objective Execution Platform (Hito 2 — Objective Engine)**: persistent multi-step Objective/PlanVersion/WorkflowNode execution engine, deterministic DAG workflow execution with typed mappings and pure CEL conditions, separated `CapabilityRegistry` and interchangeable Planners, pure operational Evaluator with bounded immutable replanning, unified single-route `SkillService.ExecuteSkill`, and offline-verifiable signed `EvidenceBundle`s.

### Added

- **Persistent Objective, PlanVersion & WorkflowNode State (`pkg/kernel/objective.go`, `pkg/kernel/evidence.go`, `internal/storage/objective_store.go`, `workflow_node_store.go`, SQLite migration v7):**
  - Distinct state machines for `Objective` (`created..completed/failed/aborted/paused_hitl`), immutable `PlanVersion` (`Plan v1..vN` with `parent_plan_hash` & `plan_hash`), and `WorkflowNodeRecord` linked directly to 4-state `operations`.
  - Boot-time recovery marks interrupted `running` workflow nodes as `indeterminate` so they never auto-retry without explicit operator reconciliation.
- **Deterministic DAG Engine, Typed Mappings & Pure CEL (`internal/workflow/`):**
  - Static Kahn topological validation rejecting cycles and non-ancestor mappings (`ValidateDAG`), explicit typed `FieldMapping` resolution with offline JSON Schema Draft-07 validation *before* `PolicyGate`, and pure cost-bounded CEL (`cel.CostLimit`) `when` conditions.
- **Separated `CapabilityRegistry` & Planners (`internal/capability/`, `internal/planner/`):**
  - `CapabilityRegistry` projects discoverable `CapabilityMetadata` (trust-tier preference, aliases, schemas, idempotency contracts) decoupled from low-level `SkillRegistry`.
  - Interchangeable `DeterministicPlanner` (zero LLM required) and optional `CognitivePlanner` that only propose DAGs and never execute or authorize actions.
- **Operational Evaluator, Safe Recovery & Bounded Replanning (`internal/objective/`):**
  - Pure side-effect-free `Evaluate` strictly separating Workflow completion from Objective completion against `AcceptanceCriteria` and post-action read-only verifier nodes.
  - Strict auto-retry gate unconditionally blocked whenever `external_effect_state == unknown` (even if `retry_safe=true`), plus bounded immutable replanning (`Plan v1 -> Plan v2`).
- **Unified Single-Route Direct Execution & Signed Evidence Bundles (`pkg/runtime/objectives.go`, `api/proto/vraxter/v1/objective.proto`, `skill.proto`):**
  - `SkillService.ExecuteSkill` routes direct single-skill execution through a trivial 1-node `Objective` + `Plan v1` on the exact same `PolicyGate` / HITL / `Audit-Before-Act` / `OperationStore` / WASM Sandbox pipeline.
  - `ObjectiveService` (`CreateObjective`, `GetObjective`, `ListObjectives`, `ResumeObjective`, `AbortObjective`, `ExportEvidence`, `ListCapabilities`) — 100% backward-compatible (`buf lint` + `buf breaking` verified).
  - Signed `EvidenceBundle` (`assurance_level: "local_host_key"`, Ed25519 + RFC 8785 JCS + node SHA-256 bindings) emitted for `completed`, `failed`, `aborted`, and interrupted Objectives, plus standalone offline `runtime.VerifyEvidenceBundle`.

---

## [1.3.1] - 2026-12-05

### Fixed

- **Backward-Compatible Hub Skill Signatures (`pkg/kernel/skill.go`):** Marked `SkillManifest.Idempotency` and `SkillInfo.Idempotency` with `json:"idempotency,omitzero"` so zero-value `IdempotencyContract` is omitted from RFC 8785 JCS `CanonicalManifestSigningBytes`, preserving 100% Ed25519 signature compatibility with existing v1.0.0 Vraxter Hub skill bundles.

---

## [1.3.0] - 2026-12-05

**Phase P0 — Reliable Kernel (Hito 1)**: crash-safe 4-state operation lifecycle, governance profiles with double-lock floor and 3-hash provenance, consistent quiesced backup/restore with external monotonic generation and active approval/plan invalidation, authenticated Wazero AOT compilation cache, fuzzing suite, and signed supply-chain releases.

### Added

- **4-State Operation Lifecycle & Crash Recovery (`pkg/kernel/operation.go`, `internal/storage/operation_store.go`, `pkg/runtime/recovery.go`):**
  - Distinct state machines for `AuthorizationState`, `ExecutionState`, `ExternalEffectState`, and `ReconciliationState`, plus explicit `IdempotencyContract` (`mutating`, `idempotent`, `retry_safe`, `requires_reconciliation`) on skill manifests with conservative policy overrides.
  - Boot-time recovery marks interrupted operations as `crashed` + `external_effect=unknown` + `reconciliation=pending` (never auto-retried), cleans orphaned sandbox temp directories, and records `AUDIT_RECOVERY_DETECTED` and `AUDIT_DAEMON_STARTED`.
- **Governance Profiles, Protected Four-Eyes & 3-Hash Provenance (`pkg/config/governance.go`, `pkg/config/hashes.go`, `internal/policy/`):**
  - Explicit `OperationalProfile` (`dev`, `single_operator`, `production`) with out-of-YAML service floor (`WithServiceProfileFloor`) and conservative effective-governance downgrade detection (`AUDIT_GOVERNANCE_DOWNGRADE` persisted *Audit-Before-Act*).
  - Three canonical JCS hashes: `config_hash` (provenance), `policy_hash` (authorization context), and `execution_context_hash` (material execution parameters + `(target, skill_version, wasm_sha256)`). Approvals and PlanGate tokens bind to `(plan_hash, policy_hash, execution_context_hash, nonce, requester, approver)` so operational tweaks like `cognitive.request_timeout` do not needlessly invalidate approvals.
  - Reflective CI guardrail `TestVerticalConfigAllFieldsClassified` ensuring every `VerticalConfig` field is explicitly classified.
- **Consistent Backup/Restore, External Generation & O(1) Health (`pkg/runtime/backup.go`, `pkg/runtime/backup_restore.go`, `internal/audit/ledger_ops.go`):**
  - Quiesced `CreateConsistentBackup` (`ledger.Quiesce` + `VACUUM INTO` + exact JSONL cut + `VerifyOffline` dual-sink check + Ed25519-signed `backup_manifest.json`).
  - `RestoreConsistentBackup` advances external `node_generation.state` to `max(host_gen, backup_gen) + 1`, actively invalidates all pending HITL approvals and plans, and appends `AUDIT_BACKUP_RESTORED`.
  - O(1) `Health()` check via `ledger.HeadStatus()`.
- **Authenticated Wazero AOT Compilation Cache (`internal/sandbox/aot_cache.go`, `internal/crypto/hkdf.go`):**
  - HKDF-derived `DomainAOTCacheMAC` HMAC-SHA256 integrity manifest over environment fingerprint and every cached native artifact; fail-closed wipe and clean recompile on any 1-byte tamper or toolchain change.
- **Supply-Chain & Fuzzing (`FuzzDecodeYAMLStrict`, `FuzzCanonicalJCS`, `FuzzFuelRewrite`, `FuzzWASMCheck`, `FuzzNetShieldTarget`):**
  - `govulncheck` in CI, CycloneDX 1.5 JSON SBOM, mandatory offline Ed25519 `SHA256SUMS.txt.sig` + complementary Cosign/Sigstore bundle in Release workflow.

---

## [1.1.1] - 2026-12-02

Real-world Ollama / vLLM local inference hardening verified end-to-end against `qwen2.5:3b` in `AIRGAP: STRICT` mode.

### Fixed

- **OpenAI-compatible `/v1` auto-normalization (`internal/llm/openai_compat.go`):** Bare local endpoints (`http://127.0.0.1:11434`, `http://127.0.0.1:8000`) generated by `vraxterd init` now automatically resolve to `/v1/chat/completions` without returning HTTP 404 on real Ollama/vLLM servers.
- **Deterministic structured decision prompt (`internal/llm/openai_compat.go`):** Strengthened system prompt rules so compact local models (3B–8B) reliably populate concrete `proposals` matching `input_schema` and omit undeclared `secret_refs` prior to `PlanGate` and WASM execution.

---

## [1.1.0] - 2026-12-02

Additive, 100% wire-compatible expansion of `vraxter.v1` gRPC services and `vraxterctl` CLI coverage (`buf breaking` verified).

### Added

- **`TopologyService` (`api/proto/vraxter/v1/topology.proto`):**
  - `UpsertSnapshot` (`operator`/`security_admin`) reconciling tenant-isolated asset nodes & edges and returning `DriftDelta`.
  - `QueryBlastRadius` & `GetNode` (`viewer`/`operator`/`security_admin`) exposing bounded BFS impact analysis and encrypted node metadata directly over gRPC.
- **`PlaybookService` (`api/proto/vraxter/v1/playbook.proto`):**
  - `SavePlaybook` & `PromoteSession` (`operator`/`security_admin`, fail-closed `AUDIT_PLAYBOOK_SAVED` before write) and `SearchPlaybooks` (`viewer`/`operator`/`security_admin`, offline SQLite FTS5 recall).
- **`SkillService.ListSkills` (`api/proto/vraxter/v1/skill.proto`):**
  - Read-only scoped enumeration of loaded WASM skills (`viewer`/`operator`/`security_admin`).
- **`vraxterctl` Operational Commands (`cmd/vraxterctl/ops_cmd.go`):**
  - Added `config get`, `audit query`, `skill list|inspect|load`, `topo upsert|blast|get`, and `playbook save|promote|search`.

---

## [1.0.0] - 2026-11-29

Initial production release of **Vraxter Core** — the sovereign, headless, pure-Go (`CGO_ENABLED=0`) execution-trust kernel.

### Added — Core Architecture & Public API Stability

- **Stable Public Contracts (`pkg/kernel` & `pkg/api/v1`):**
  - Frozen stdlib-only core contracts in `pkg/kernel` (`Event`, `ActionProposal`, `ActionResult`, `PolicyDecision`, `ApprovalTicket`, `AuditEntry`, `SkillManifest`, `ResourceLimits`, `Session`, `ExecutionPlan`, `ConverseProgressEvent`, `TopologySnapshot`, `Playbook`, `ArtifactSpec`, `ArtifactOutput`, and typed sentinel errors).
  - Frozen `vraxter.v1` Protocol Buffer wire contracts in `api/proto/v1` (`pkg/api/v1`) covering 6 segregated gRPC services (`ConfigService`, `EventService`, `ApprovalService`, `SkillService`, `AuditService`, `SessionService`) and 23 unary/streaming RPCs under the Apache-2.0 Protocol & Interface Exception.
- **Dual-Path OODA Engine (`internal/ooda`):**
  - Bounded `Fast-Path` (precompiled non-Turing-complete CEL rules executing in `< 1 ms` with zero LLM calls) paired with an isolated `Cognitive Slow-Path` (`StructuredDecider`, `TokenBudget`, and panic-safe, epoch-guarded `CircuitBreaker`).
  - Idempotent, race-free `Engine.Start`/`Stop` lifecycle (`sync.Once` + parameter-bound worker queues + clean drain) and `BoundedProjector` sliding-window state isolation.
- **Conversational Execution, Planning & Operational Memory:**
  - Encrypted collaborative multi-participant sessions (`sessions`, `session_participants`, `session_turns`) with per-session ACL (`owner`, `collaborator`, `observer`), optimistic concurrency (`expected_seq`), and server-authoritative RBAC ceilings.
  - Real-time streaming natural-language orchestration (`Converse` / `ConverseStream`) with `PlanGate` (`auto`, `smart`, `plan_first`), JCS SHA-256 `plan_hash` pinning, active-session state enforcement, and atomic `ResolvePlan` transitions.
  - Live asset topology graph (`TopologyStore`) with SHA-256 drift detection, bounded BFS blast radius traversal, and `< 1 ms` CEL oracle functions (`has_drifted(node_id)`, `is_public(node_id)`).
  - Offline SQLite FTS5 episodic runbook memory (`PlaybookStore`) with AES-256-GCM encrypted resolutions, tag redaction, and session-to-playbook promotion.
  - Pure-Go `ScheduledEventSource` (interval and daily UTC ticks, CSPRNG jitter, atomic overlap prevention) and confined, symlink-safe, audit-before-rename `ArtifactWriter`.
- **Headless Binaries & Bootstrap (`cmd/vraxterd`, `cmd/vraxterctl`, `pkg/bootstrap`):**
  - Standalone `vraxterd` daemon (`init` interactive/non-interactive wizard + `run`) with immediate post-build heap zeroization of root keys and seeded secrets.
  - UI-agnostic `pkg/bootstrap` state machine supporting `airgap`, `cloud`, and `deterministic` profiles, generating Ed25519-signed `config.yaml`, `0600`/owner-DACL key artifacts, and complete local mTLS 1.3 PKI bundles (`ca.crt`, `server.crt`/`server.key`, and SPIFFE `security_admin` `client.crt`/`client.key`).
  - Disposable, zero-internal diagnostic CLI (`vraxterctl`) communicating strictly over `pkg/api/v1` via UDS or mTLS 1.3.

### Security — Hardened Defense-in-Depth Controls

- **Fail-Closed *Audit-Before-Act* Forensic Ledger (`internal/audit`, `internal/crypto`):**
  - Dual-sink atomic persistence combining SQLite WAL (`synchronous=FULL`, `_txlock=immediate`) and rotating `fsync()`-enforced JSONL with crash-recovery tail reconciliation, `pendingJSONL` idempotent retry tracking, dirty-rollback recovery, and a symmetric 4 MiB line ceiling enforced prior to SQLite commit.
  - Exact RFC 8785 (JCS) canonicalization preserving full 64-bit `int64`/`uint64` nanosecond timestamp precision (`timestamp_ns`), SHA-256 hash chaining, Ed25519 digital signatures, dual-layer regex + live-secret redaction, and standalone offline verification (`runtime.VerifyAuditOffline`).
- **Deterministic WebAssembly Sandbox (`internal/sandbox`):**
  - Pure-Go `wazero` execution with mandatory Ed25519 + SHA-256 bundle verification, rejection of conflicting `Manifest`/`RawManifest` pairs, static import allowlist (29 `wasi_snapshot_preview1` calls + `vraxter_host.{http_request,tcp_probe,tls_probe}`), `wasmSecTable` bounds (`<= 16` tables, `<= 10,000` elements), hard `MaxMemoryPages <= 65536` ceiling, and pre-instrumentation compilation validation blocking guest access to reserved fuel globals.
  - Deterministic bytecode CPU Fuel metering across control-flow blocks, high-cost bounded `table.grow`, and dynamic length-proportional fuel deduction (`baseCost + n/chunk`) on bulk memory (`memory.fill`, `memory.copy`, `memory.init`) and bulk table operations.
  - Inode-tracked `QuotaFS` preventing open-FD unlink/rename quota bypasses, read-only `O_TRUNC` resets, Windows/macOS case aliasing, reserved Windows device names (`CON `), and concurrent accounting races.
  - Domain-bound blind `SecretBroker` requiring `https://` for non-loopback `SecretHeaders`, lowercase header normalization, and response/stdout scrubbing.
- **Zero-DNS Anti-SSRF Network Containment (`internal/netshield`):**
  - Mandatory vertical-to-skill `Security.Network` intersection (blocking skill egress whenever vertical policy denies domain, CIDR, or port) and strict isolation of `PinnedLocal` inference endpoints from untrusted skills.
  - Single-resolution DNS pinning, rebinding detection, unconditional Cloud IMDS blocking, IPv6 Zone ID rejection (`fd00:ec2::254%eth0`), and default blocking of RFC 1918/ULA/loopback and IPv6 transition ranges (`64:ff9b::/96`, `64:ff9b:1::/48`, `::ffff:0:0:0/96`, `2002::/16`, `2001::/32`, `100::/64`, `fec0::/10`).
- **Encrypted Storage & Key Hierarchy (`internal/storage`, `internal/crypto`):**
  - RFC 5869 HKDF-SHA256 key derivation (`KeyRing`) protected by `RWMutex` against close races with explicit memory zeroization and domain-separated sub-keys (`db-field-encryption`, `audit-signing`, `backup-sealing`).
  - Versioned AES-256-GCM envelopes with mandatory table/column/tenant/vertical/row AAD across all 6 encrypted SQLite tables (`secrets`, `approvals`, `session_turns`, `execution_plans`, `asset_nodes`, `playbooks`) and OS-level exclusive database locks (`flock` / `LockFileEx`).
- **Governance, RBAC & Cross-Platform Transport (`internal/policy`, `internal/transport`):**
  - Default-deny CEL `PolicyGate`, mandatory HITL quarantine for `ephemeral` skills, constant-time 32-byte CSPRNG approval nonces, canonical `ActionHash` verification, re-evaluation of hot-reloaded `EffectDeny` rules on `ResolveApproval`, and CEL pre-compilation prior to `AUDIT_CONFIG_CHANGED`.
  - Default-deny gRPC interceptors across all 23 RPCs, strict daemon-scope isolation (`GetHealth`, `GetConfig`, `VerifyChain`), mTLS 1.3 with SPIFFE/X.509 identity extraction, and kernel-verified UDS PeerCred across Linux (`SO_PEERCRED`), macOS (`LOCAL_PEERCRED`), and Windows (`WSAIoctl(SIO_AF_UNIX_GETPEERPID)` + `OpenProcessToken` + owner-only inheritable DACLs).

### Supported Platforms

Pure-Go (`CGO_ENABLED=0`) static builds verified for:
- `linux/amd64`
- `linux/arm64`
- `darwin/arm64`
- `windows/amd64`
- `wasip1/wasm` (WASM skill compilation target)
