# 05 — Compliance & Control Mapping

This document maps the technical security controls built into **Vraxter Core** (`v1.0.0`) to widely adopted enterprise audit and regulatory frameworks: **ISO/IEC 27001:2022**, **SOC 2 Type II (Trust Services Criteria)**, and **Financial Operational Resilience & Auditability** (DORA, PCI-DSS v4.0, and SOX ITGC principles).

> **Scope Note:** `vraxter-core` provides deterministic technical controls and verifiable cryptographic evidence at the execution-kernel layer. Organizational governance, physical security, HR screening, and external PKI/KMS custody remain shared customer responsibilities.

---

## 1. Control-to-Evidence Summary

Every security-relevant decision in `vraxter-core` emits structured, signed, hash-chained forensic evidence verifiable offline via `runtime.VerifyAuditOffline`:

- **Cryptographic Non-Repudiation**: 20 canonical `AuditEventKind` types binding `principal_id`, `principal_role`, `tenant_id`, `vertical_id`, `decision_id`, `approval_id`, `action_hash`, `parent_event_id`, `correlation_id`, exact nanosecond `timestamp_ns` (JCS `int64`), `prev_hash`, `entry_hash`, and Ed25519 `signature`.
- **Fail-Closed *Audit-Before-Act***: Actions, skill loads, configuration changes, session mutations, playbook writes, and artifact emissions abort if the forensic ledger cannot commit to both SQLite WAL (`synchronous=FULL`) and `fsync()` JSONL.
- **Deterministic Enforcement**: Security boundaries are enforced in compiled Go code and precompiled CEL rules—never delegated to probabilistic LLM prompts.

---

## 2. ISO/IEC 27001:2022 (Annex A) Mapping

| Annex A Control | Requirement Summary | Vraxter Core Technical Control | Verifiable Artifact / Code Surface |
| :--- | :--- | :--- | :--- |
| **A.5.15 / A.8.2 / A.8.3** | Access control, privileged access rights, information access restriction | Strict default-deny RBAC (`viewer`, `operator`, `security_admin`), empty `default_role`, per-RPC method allowlist, session ACLs (`owner`/`collaborator`/`observer`) with RBAC write ceiling, strict `(tenant_id, vertical_id)` and daemon-scope enforcement. | `internal/transport/interceptors.go`, `internal/policy/gate.go`, `internal/storage/session_acl.go`, `access_denied` audit entries. |
| **A.8.5** | Secure authentication | Local UDS OS PeerCred (`SO_PEERCRED` / `LOCAL_PEERCRED` / Windows SID) with fail-closed `PeerMapper`; TCP mutual TLS 1.3 (`ClientAuth: RequireAndVerifyClientCert`) with SPIFFE URI SAN or X.509 Subject verification. | `internal/transport/auth.go`, `mtls.go`, `peercred_*.go`. |
| **A.8.9** | Configuration management | Signed declarative `config.yaml` + `config.yaml.sig` verified via Ed25519 (`require_signed_config: true`); hot-reload (`UpdateConfig`) restricted to `security_admin`, rejecting immutable boot-time structural changes and pre-validating CEL before committing. | `pkg/config/signature.go`, `pkg/runtime/reload.go`, `config_changed` & `airgap_downgrade` audit entries. |
| **A.8.12** | Data leakage prevention | Dual-layer `Redactor` strips secrets/PII before LLM egress, telemetry, and FTS5 playbook indexing; `SecretBroker` injects credentials on the host (`https://` enforced) and scrubs reflected secrets from HTTP responses and WASM `stdout`. | `internal/redact/`, `internal/sandbox/secret_broker.go`, `hostcalls.go`. |
| **A.8.15** | Logging (tamper-evident, protected, verifiable) | Dual-sink *Audit-Before-Act* ledger (SQLite WAL `synchronous=FULL` + rotating `fsync()` JSONL), RFC 8785 JCS exact-integer SHA-256 chain + Ed25519 signatures, crash reconciliation, standalone read-only offline verifier. | `internal/audit/`, `pkg/runtime/server.go` (`VerifyAuditOffline`), `vraxterctl audit verify`. |
| **A.8.20 / A.8.21 / A.8.22** | Network security, segregation, filtering | `NetShield` anti-SSRF (blocks Cloud IMDS IPv4/IPv6, IPv6 Zone IDs, RFC1918/link-local/transition ranges), single-resolution DNS pinning, Zero-DNS `AirgapMode`, mandatory intersection of vertical `Security.Network` with skill manifests, `PinnedLocal` isolation from skills. | `internal/netshield/`, `internal/sandbox/runtime_helpers.go`, `pkg/config/validate*.go`. |
| **A.8.24** | Use of cryptography | HKDF-SHA256 domain-separated key hierarchy, AES-256-GCM versioned envelopes with mandatory table-discriminated AADs across all 6 sensitive SQLite tables, Ed25519 signatures (configs, skills, audit), CSPRNG nonces/keys, immediate heap zeroization (`crypto.Zeroize`). | `internal/crypto/`, `internal/storage/field_cipher.go`, `pkg/bootstrap/commit.go`. |
| **A.8.25 / A.8.32** | Secure execution & change management | Only Ed25519 + SHA-256 verified WASM skills execute inside bytecode-metered `wazero` sandboxes; `ephemeral` tier skills quarantined to mandatory HITL; `PlanGate` (`plan_first`/`smart`) requires explicit approval over JCS `plan_hash`; HITL tickets bind single-use 32B CSPRNG nonces and canonical `action_hash`. | `internal/sandbox/`, `internal/policy/hitl.go`, `internal/ooda/converse.go`, `plan_proposed`/`plan_approved`/`approval_requested`/`approval_resolved` audit entries. |

---

## 3. SOC 2 Type II (Trust Services Criteria) Mapping

| Criteria | Objective | Vraxter Core Technical Control | Audit Evidence |
| :--- | :--- | :--- | :--- |
| **CC6.1 / CC6.2 / CC6.3** | Logical access security, credential lifecycle, least privilege | Authenticated UDS PeerCred & mTLS 1.3 only; 3 least-privilege RBAC roles; zero ambient credentials in WASM skills (`SecretBroker` domain-bound injection); encrypted `SecretStore` with AES-256-GCM. | `GetConfig` RBAC bindings, X.509/SPIFFE certificates, `access_denied` ledger entries. |
| **CC6.6 / CC6.7** | Boundary protection & secure transmission | TLS 1.3 mandatory for remote gRPC; `https://` mandatory for non-loopback `secret_headers`; `NetShield` default-deny egress (`network.default_mode: none` default) and Zero-DNS `AirgapMode`. | `VerticalConfig.Transport`, `VerticalConfig.Security.Network`, `SkillManifest.Network`. |
| **CC6.8** | Prevention of unauthorized or malicious software | Pre-compilation Ed25519 + SHA-256 bundle verification (`SkillService.LoadBundle` requires `security_admin`), 29-import WASI allowlist, static table bounds, bytecode CPU Fuel metering, `QuotaFS` confinement. | `skill_loaded` and `skill_rejected` audit entries; `SkillInfo.wasm_sha256`. |
| **CC7.1 / CC7.2 / CC7.3** | Continuous monitoring, anomaly detection & incident response | Real-time `SubscribeTelemetry` stream, `TopologyStore` drift detection (`UpsertTopologySnapshot` + `has_drifted`/`is_public` CEL rules + BFS `QueryBlastRadius`), proactive `ScheduledEventSource` ticks, closed-session `PlaybookStore` runbooks. | `TelemetryEvent` stream, `DriftDelta`, `playbook_saved` & `artifact_emitted` ledger entries. |
| **CC8.1** | Change management authorization & testing | Cryptographic `config.yaml.sig`, `security_admin`-only `UpdateConfig` with pre-commit CEL validation and `airgap_downgrade` auditing, cryptographic HITL (`ApprovalTicket`) and `PlanGate` (`ExecutionPlan`) approvals before executing high-impact changes. | `config_changed`, `airgap_downgrade`, `approval_requested`, `approval_resolved`, `plan_proposed`, `plan_approved`. |
| **A1.1 / A1.2** | Availability, capacity & resilience | Bounded OODA Fast/Slow worker queues with explicit backpressure, `BoundedProjector` constant-memory guarantees, `TokenBudget`, panic-/epoch-safe `CircuitBreaker`, `MaxConcurrency` & `RateLimit` caps, deterministic CPU Fuel & 8-dimensional sandbox limits, dual-sink SQLite WAL + JSONL crash reconciliation. | `HealthStatus` (`cognitive_circuit`, `audit_valid`), `ActionResult` resource telemetry (`fuel_consumed`, `peak_memory_bytes`, `disk_bytes_written`). |
| **C1.1 / C1.2** | Confidentiality & disposal | AES-256-GCM field encryption at rest across all 6 sensitive tables; immediate ephemeral `QuotaFS` destruction after every WASM invocation; heap zeroization of keys and injected secrets; session TTL expiration and redaction prior to LLM/FTS5 persistence. | `internal/storage/*`, `internal/sandbox/quotafs.go`, `internal/crypto/zeroize.go`. |

---

## 4. Financial Operational Resilience & Auditability (DORA / PCI-DSS v4.0 / SOX ITGC)

Regulated financial institutions operate under strict mandates for **ICT operational resilience (EU DORA)**, **cardholder/sensitive data isolation (PCI-DSS v4.0)**, and **segregation of duties / tamper-evident change trails (SOX ITGC)**.

| Regulatory Theme | Framework Alignment | Vraxter Core Capability |
| :--- | :--- | :--- |
| **ICT Risk Containment & Blast-Radius Control** | DORA Art. 9–11 | Ephemeral per-invocation WASM sandboxes (`wazero`), strict 8-dimensional resource quotas, dynamic bulk-memory/table fuel metering preventing host CPU/RAM exhaustion, bounded OODA fan-out (`max_parallel_actions <= 32`), and `TopologyStore.QueryBlastRadius` pre-action impact modeling. |
| **Airgap & Third-Party Concentration Resilience** | DORA Art. 28–30 | Zero external cloud dependency required (`AirgapMode` + local `vllm`/`ollama`, or `deterministic` 0-LLM mode); zero-CGO static binaries eliminate external shared-library supply-chain risk. |
| **Dual Control & Segregation of Duties** | SOX ITGC / PCI-DSS Req. 7 & 8 | Separation between `viewer` (audit/read), `operator` (execute/approve HITL), and `security_admin` (load skills/mutate config/airgap posture); offline custody of `config_admin.key` separates policy authors from daemon operators; HITL single-use nonces + canonical `action_hash` prevent post-approval substitution. |
| **Cryptographic Protection of Stored Secrets & Logs** | PCI-DSS Req. 3, 4 & 10 | HKDF-SHA256 + AES-256-GCM with table-discriminated AADs at rest; TLS 1.3 only in transit; blind `SecretBroker` keeps credentials out of skill memory and LLM contexts; dual-sink Ed25519-signed SHA-256 hash chain meets tamper-detection requirements with standalone offline audit verification (`VerifyAuditOffline`). |
| **Forensic Reconstructability & Causality** | DORA Art. 17 / SOX ITGC | Every `AuditEntry` preserves `parent_event_id`, `correlation_id`, `decision_id`, `approval_id`, `action_hash`, and exact nanosecond `timestamp_ns`, enabling end-to-end deterministic reconstruction from triggering event to approved plan, sandbox invocation, emitted artifact SHA-256, and outcome. |

---

## 5. Independent Auditor Verification Procedure

An external auditor can validate runtime controls without trusting the running host's control plane:

1. Obtain a read-only copy of `state.db`, `audit.jsonl` (plus all rotated `.1`..`.N` archives), `config.yaml`, `config.yaml.sig`, `config_admin.pub`, and the pinned `audit_pub_hex`.
2. Verify `config.yaml` against `config.yaml.sig` using `config_admin.pub` (confirming `require_signed_config: true`, `policy.default_effect: deny`, `rbac.default_role: ""`, and `airgap_mode` posture).
3. Run `runtime.VerifyAuditOffline(ctx, sqlitePath, jsonlPath, maxBackups, auditPubKey)` and assert `Valid == true && DualSinkConsistent == true`.
4. Inspect `AuditEntry` records for `config_changed`, `airgap_downgrade`, `skill_loaded`, `approval_requested`, `approval_resolved`, `plan_proposed`, `plan_approved`, and `access_denied` events to verify uninterrupted governance across the audit period.

---

## Related Guides

- [02 — Security Model](02-security-model.md) — Detailed cryptographic specifications and threat mitigations.
- [04 — Airgap Operations](04-airgap-operations.md) — Key custody, PKI, and offline forensic verification runbook.
- [06 — gRPC API Reference](06-grpc-api.md) — RBAC enforcement matrix across all 23 RPCs.
