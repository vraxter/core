# 02 — Security Model

This document specifies the threat model, defense-in-depth architecture, cryptographic primitives, and fail-closed security invariants enforced by **Vraxter Core** (`v1.0.0`).

---

## 1. Threat Model & Trust Boundaries

`vraxter-core` assumes a hostile operational environment where untrusted inputs, compromised credentials, prompt-injected LLM outputs, or maliciously crafted WebAssembly modules may attempt to escalate privileges, exfiltrate secrets, pivot across internal networks, or tamper with forensic logs.

| Trust Boundary | Untrusted / Constrained Actor | Primary Defenses in `vraxter-core` |
| :--- | :--- | :--- |
| **gRPC Control Plane** | Local OS users, remote network clients | UDS OS PeerCred (`SO_PEERCRED`/`LOCAL_PEERCRED`/Windows SID), mutual TLS 1.3 with X.509/SPIFFE identity, per-method default-deny RBAC, daemon-scope and tenant-scope isolation, fail-closed `access_denied` auditing. |
| **Cognitive Plane (LLM)** | Prompt-injected inputs, hallucinated tool calls | Pre-egress `Redactor`, structured schema parsing, zero direct tool execution, mandatory `PolicyGate` + `PlanGate` + HITL approval. |
| **WASM Skill Sandbox** | Untrusted or compromised `.wasm` bytecode | Ed25519 + SHA-256 signature verification, strict 29-import WASI + 3-hostcall allowlist, static table caps (`<= 16` tables, `<= 10,000` elements), bytecode CPU Fuel (static + dynamic bulk-memory/table), 8-dimensional `ResourceLimits`, inode-tracked `QuotaFS`, vertical network intersection. |
| **Outbound Network** | SSRF payloads, DNS rebinding, Cloud IMDS probes | `NetShield` IPv4/IPv6 classification, IPv6 Zone ID rejection, single-resolution DNS pinning, Zero-DNS `AirgapMode`, `PinnedLocal` isolation from skills. |
| **Secrets & Data at Rest** | Disk compromise, cross-table ciphertext swap, response reflection | HKDF-SHA256 sub-key derivation, AES-256-GCM versioned envelopes with table-discriminated AADs, blind `SecretBroker` (`https://` enforcement + response/stdout scrubbing), immediate master-key heap zeroization. |
| **Forensic Ledger** | Log deletion, silent truncation, timestamp/payload tampering | *Audit-Before-Act* fail-closed gating, exact RFC 8785 (JCS) `int64`/`uint64` canonicalization, SHA-256 hash chain from genesis, Ed25519 signatures, SQLite WAL + rotating `fsync()` JSONL dual-sink verification. |

---

## 2. Single Non-Bypassable `PolicyGate`

All actions—Fast-Path CEL proposals, Slow-Path LLM proposals, and `ConverseStream` steps—must clear `internal/policy.Gate` before execution:

1. **Strict Default-Deny**: `security.policy.default_effect` must be `"deny"` (enforced by `pkg/config.Validate`). Unregistered scopes or proposals matching no rule are denied (`kernel.ErrDenied`).
2. **Scope Isolation**: Principal `(tenant_id, vertical_id)` must match proposal `(tenant_id, vertical_id)` exactly; cross-tenant and cross-vertical proposals are unconditionally denied.
3. **Precompiled CEL Predicates**: Policy rules match on `allowed_roles`, `principals`, `action_kinds`, `targets`, and optional precompiled `cel_expression`. Explicit `deny` rules take precedence and reject immediately.
4. **Rate & Concurrency Limiters**: Rules may bound throughput (`rate_limit: {requests, window}`) and in-flight parallelism (`max_concurrency`). `AcquireExecutionSlot` enforces `max_concurrency` on both immediate and HITL-approved executions by preserving the original `RuleID` in the HITL ticket.
5. **Ephemeral Skill Quarantine**: Any WASM skill signed under `trust_tier: "ephemeral"` is automatically downgraded from `allow` to `require_approval` (default TTL: 10 minutes), overriding automatic allow rules.

---

## 3. RBAC & Session Authorization

`vraxter-core` defines three built-in roles (`pkg/kernel.Role`) with strict least privilege:

| Role | Read Health/Config/Audit/Sessions | Ingest Events, Converse, Resolve HITL/Plans, Share/Close Sessions | Load Signed Skills, `UpdateConfig`, Airgap Downgrade |
| :--- | :---: | :---: | :---: |
| `viewer` | Yes | No | No |
| `operator` | Yes | Yes | No |
| `security_admin` | Yes | Yes | Yes |

Additional RBAC invariants enforced fail-closed:
- `security.rbac.default_role` must remain empty; unbound principals are rejected.
- `SessionService.ShareSession` enforces an RBAC ceiling: a caller cannot grant `collaborator` write access to a principal whose global RBAC role is `viewer` (nor cross-tenant share outside the session scope).
- Daemon-scoped operational endpoints (`GetHealth`, `GetConfig`, `VerifyChain`) verify that the request `(tenant_id, vertical_id)` matches the running daemon's active `(cfg.TenantID, cfg.VerticalID)`.

---

## 4. Cryptographic Human-in-the-Loop (HITL)

When `PolicyGate` evaluates to `EffectRequireApproval`, `internal/policy.HITLManager` issues a persisted, tamper-evident `ApprovalTicket`:

- **Canonical Action Binding**: `action_hash` is the SHA-256 digest of RFC 8785 (JCS) canonicalized `ActionProposal` fields (`tenant_id`, `vertical_id`, `action_kind`, `target`, `parameters_json`, `secret_refs`). Any mutation between proposal and execution triggers `kernel.ErrApprovalTampered`.
- **Single-Use CSPRNG Nonce**: Each ticket embeds a 32-byte cryptographically random nonce (`crypto/rand`), stored encrypted in SQLite (`approvals.nonce_ciphertext`). Resolution requires constant-time nonce verification (`ErrApprovalInvalidNonce`).
- **Atomic Expiration & Consumption**: Expired tickets commit `state='expired'` to SQLite before returning `ErrApprovalExpired`. Approved/rejected tickets cannot be replayed (`ErrApprovalAlreadyConsumed`).
- **Hot-Reload Re-Evaluation**: Before executing an approved ticket, `resolveApprovalChecked` re-evaluates active `EffectDeny` policy rules against the proposal, preventing a previously pending ticket from bypassing a newly deployed emergency deny rule.
- **Unconditional `ActionHash` Check**: `ExecutionPipeline.ExecuteApproved` unconditionally requires non-empty `decision.ActionHash` matching the canonical proposal hash before committing `action_intent`.

---

## 5. `NetShield`: Anti-SSRF, DNS Pinning & Zero-DNS `AirgapMode`

`internal/netshield` is the unified outbound network guard shared by both the WASM hostcall bridge and the cognitive LLM HTTP clients.

### 5.1 Vertical Network Intersection & `PinnedLocal` Isolation

Every WASM skill declares a `NetworkPolicy` in its signed manifest, which is **strictly intersected** with `VerticalConfig.Security.Network` (`DefaultMode`, `AllowedDomains`, `AllowedCIDRs`, `AllowedPorts`):

- If the vertical sets `default_mode: "none"`, all skill outbound network access is blocked regardless of the skill manifest.
- A skill may only reach domains, CIDRs, and ports authorized by **both** its manifest and the vertical's network policy.
- **`PinnedLocal` Isolation**: Local inference endpoints configured in `security.network.pinned_local` (e.g., `127.0.0.1:8000` for vLLM or `127.0.0.1:11434` for Ollama) are granted exclusively to the cognitive LLM client—**never** inherited by WASM skills unless explicitly permitted through vertical network policy.

### 5.2 Anti-SSRF & IPv6 Hardening (`internal/netshield/ip_classify.go`, `policy.go`)

Every target host and every DNS-resolved IP address is validated before `connect()`:

- **IPv6 Zone ID Rejection**: Any `netip.Addr` carrying a non-empty `Zone()` (e.g., `fd00:ec2::254%eth0` or `fe80::1%lo0`) is unconditionally rejected with `ErrSSRFBlocked` across `IsCloudIMDS`, `IsPrivateOrLoopback`, `ValidateAirgapTarget`, `AuthorizeHostPort`, `ValidateResolvedIPs`, and `pkg/config` validators. All addresses are normalized via `.Unmap().WithZone("")` prior to prefix checks.
- **Unconditionally Blocked Ranges**:
  - Cloud metadata endpoints (AWS/GCP/Azure/Alibaba/Oracle IPv4 `169.254.169.254`, `169.254.170.2`, `100.100.100.200`, AWS IPv6 `fd00:ec2::254`, metadata hostnames such as `metadata.google.internal`).
  - Loopback, RFC 1918 private, CGNAT (`100.64.0.0/10`), link-local (`169.254.0.0/16`, `fe80::/10`), ULA (`fc00::/7`), unspecified, multicast, broadcast, IPv4-mapped IPv6 (`::ffff:0:0/96`), and transition ranges (6to4, Teredo, NAT64) unless explicitly opted in via `AllowPrivateExplicit` on a pinned endpoint.
  - Catch-all `/0` CIDRs and wildcard `*` domains are rejected at config validation time.
- **Single-Resolution DNS Pinning**: `Dialer` resolves DNS once, validates **every** returned IP, and connects directly to the pinned literal IP while preserving TLS SNI (`ServerName`) for the original hostname—eliminating TOCTOU DNS rebinding.
- **Bounded HTTP**: Default caps of 4 MiB request body, 8 MiB response body, and at most 5 redirects (each redirect hop re-validated against `NetShield`, or rejected outright when `RejectRedirects: true`).

### 5.3 Zero-DNS `AirgapMode`

When `security.airgap_mode: true`:
- Remote cloud LLM providers (`openai`, `anthropic`, `gemini`) are rejected.
- `allowed_domains` in vertical network policies and skill manifests are rejected (`ErrAirgapViolation`).
- `ValidateAirgapTarget` parses targets strictly in memory via `netip.ParseAddrPort`; hostnames and OS DNS lookups never execute.
- Publicly routable CIDRs and public IP explicit endpoints are forbidden; only explicitly pinned private/loopback `ip:port` endpoints are permitted.
- Disabling `airgap_mode` at runtime requires `security_admin` RBAC and a fail-closed `airgap_downgrade` forensic ledger commit prior to applying the new configuration.

---

## 6. Blind `SecretBroker` & Dual-Layer `Redactor`

### 6.1 `SecretBroker` (`internal/sandbox/secret_broker.go`, `hostcalls.go`)

WASM skills and LLMs never receive raw credentials by default:

- Skills declare `secret_refs` with optional `allowed_domains` and `allow_guest_memory` (default `false`).
- During `vraxter_host.http_request`, the guest specifies `secret_headers: {"Authorization": {"ref": "API_TOKEN", "prefix": "Bearer "}}`.
- The host normalizes all HTTP header keys to lowercase before merging `SecretHeaders` (preventing `authorization` vs. `Authorization` collisions), enforces `https://` for all non-loopback targets (`ErrSecretAccessDenied`), resolves the decrypted secret from `SecretStore` strictly for the target domain, injects it on the wire, and immediately zeroizes the temporary byte slice.
- Any occurrence of an invocation's resolved secret values (plus base64/URL-encoded variants) echoed in HTTP response headers, HTTP response bodies, or WASM `stdout` is scrubbed before returning to the guest or caller.

### 6.2 `Redactor` (`internal/redact`)

A compiled dual-layer redaction engine (pattern matchers + Shannon entropy / secret detector) sanitizes telemetry, LLM prompt payloads, and episodic `PlaybookStore` records (`title`, `resolution`, `tags`) so secrets, private keys, JWTs, AWS/GCP/API tokens, and connection strings do not leak into logs, external providers, or FTS5 search indexes.

---

## 7. Cryptographic Architecture & Encryption at Rest

### 7.1 Key Hierarchy (`internal/crypto/hkdf.go`)

A single 32-byte CSPRNG `MasterKey` is combined with a 32-byte per-database CSPRNG salt (stored in SQLite `kernel_meta`) using **HKDF-SHA256** to derive three cryptographically domain-separated sub-keys:

| Purpose | HKDF Info Label | Output Material |
| :--- | :--- | :--- |
| SQLite Field Encryption | `vraxter/core/v1/db-field-encryption` | 32-byte AES-256-GCM key |
| Audit Ledger Signing (fallback when no external `audit.key` supplied) | `vraxter/core/v1/audit-signing` | 32-byte Ed25519 seed |
| Backup Sealing | `vraxter/core/v1/backup-sealing` | 32-byte AES-256-GCM key |

Both `cmd/vraxterd` and `pkg/bootstrap` immediately wipe (`crypto.Zeroize`) raw key buffers after constructing `crypto.KeyRing`, and `Kernel.Stop` wipes derived key buffers on shutdown.

### 7.2 Versioned AES-256-GCM Envelopes & Table-Discriminated AADs

Every encrypted column uses a self-describing binary envelope (`internal/crypto/aead.go`):

```text
[ 0x01 (1B version) ] || [ 12B CSPRNG nonce ] || [ ciphertext ] || [ 16B GCM auth tag ]
```

Non-empty Additional Authenticated Data (AAD) is mandatory, and the `|` delimiter is rejected in all tenant/vertical/record IDs to prevent AAD injection or cross-table ciphertext transplantation:

| SQLite Table | Encrypted Column(s) | Authenticated AAD Format |
| :--- | :--- | :--- |
| `secrets` | `ciphertext` | `secrets\|ciphertext\|<tenant>/<vertical>/<name>\|v<keyVersion>` |
| `approvals` | `nonce_ciphertext`, `proposal_ciphertext` | `approvals\|<col>\|<tenant>/<vertical>/<approval_id>\|v<keyVersion>` |
| `session_turns` | `content_ciphertext` | `session_turns\|content_ciphertext\|<tenant>\|<vertical>\|<session_id>\|<turn_seq>` (+ `keyVersion` binding in `FieldCipher`) |
| `execution_plans` | `plan_ciphertext` | `execution_plans\|plan_ciphertext\|<tenant>\|<vertical>\|<session_id>\|<plan_id>` (+ `keyVersion` binding) |
| `asset_nodes` | `attributes_ciphertext` | `asset_nodes\|attributes_ciphertext\|<tenant>\|<vertical>\|<node_id>` (+ `keyVersion` binding) |
| `playbooks` | `resolution_ciphertext` | `playbooks\|resolution_ciphertext\|<tenant>\|<vertical>\|<playbook_id>` (+ `keyVersion` binding) |

---

## 8. Dual-Sink Forensic *Audit-Before-Act* Ledger

`internal/audit.Ledger` provides tamper-evident, non-repudiable logging across **20 canonical event kinds** (`action_intent`, `action_outcome`, `action_failed`, `action_denied`, `approval_requested`, `approval_resolved`, `skill_loaded`, `skill_rejected`, `config_changed`, `airgap_downgrade`, `access_denied`, `session_created`, `session_shared`, `session_access_revoked`, `session_closed`, `plan_proposed`, `plan_approved`, `plan_rejected`, `artifact_emitted`, `playbook_saved`):

1. **Exact RFC 8785 (JCS) Canonicalization (`internal/crypto/canonical.go`)**: Serializes `int64` and `uint64` integers directly without converting through IEEE-754 `float64`, preserving exact nanosecond precision on `timestamp_ns` for deterministic SHA-256 hash chaining.
2. **Hash Chain & Ed25519 Signature**: Each entry chains `prev_hash` (starting from 64-zero `GenesisHash`) into `entry_hash = SHA256(JCS(entry_without_hash_and_sig))` and signs `entry_hash` with Ed25519.
3. **Dual-Sink Crash Consistency**:
   - Entries are bounded to a 4 MiB JSONL line ceiling checked **before** SQLite commit.
   - SQLite WAL (`PRAGMA journal_mode=WAL; synchronous=FULL; foreign_keys=ON; busy_timeout=5000`, `_txlock=immediate`, exclusive OS file lock) commits first, followed immediately by append + `fsync()` to the rotating JSONL mirror.
   - If the JSONL write fails or the host crashes mid-commit, `pendingJSONL` idempotent retry and startup tail-sequence reconciliation automatically repair a 1-entry crash gap from the verified SQLite head without silently skipping corruption; any hash, signature, or divergence mismatch fails closed.
4. **Offline Verification**: `runtime.VerifyAuditOffline` validates the SQLite ledger, every rotated JSONL archive (`.1`..`.N`), hash-chain continuity, Ed25519 signatures, and dual-sink equality in strict read-only mode without starting `vraxterd`.

---

## Related Guides

- [01 — Architecture](01-architecture.md) — OODA dual-path loop and subsystem wiring.
- [03 — WASM/WASI ABI](03-wasm-abi.md) — Sandbox hostcall bridge, CPU fuel instrumentation, and `QuotaFS`.
- [04 — Airgap Operations](04-airgap-operations.md) — Key lifecycle, UDS/mTLS setup, and offline verification runbook.
- [05 — Compliance Mapping](05-compliance-mapping.md) — Control mapping to ISO 27001, SOC 2, and financial resilience frameworks.
