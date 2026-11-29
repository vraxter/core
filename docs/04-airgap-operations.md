# 04 — Airgap Operations Runbook

This runbook covers deploying, securing, operating, hot-reloading, and forensically verifying **Vraxter Core** (`vraxterd` and `vraxterctl`) in airgapped, sovereign, or tightly segmented production environments.

---

## 1. Headless Bootstrap (`pkg/bootstrap` & `vraxterd init`)

`vraxterd init` drives the UI-agnostic state machine in `pkg/bootstrap`, generating cryptographic key material, optionally seeding an encrypted LLM API secret into SQLite, validating the generated `VerticalConfig` fail-closed, and Ed25519-signing `config.yaml` before verifying the round-trip on disk.

### 1.1 Supported Operational Profiles

| Profile | `airgap_mode` | Cognitive Plane | Default Provider & Endpoint | Typical Use Case |
| :--- | :---: | :--- | :--- | :--- |
| `airgap` *(default)* | `true` | Enabled (Local/LAN literal IP only, Zero-DNS) | `vllm` (`http://127.0.0.1:8000`, guided decoding enabled, `allow_private_endpoint: true`) | Classified networks, sovereign finance, disconnected plants, on-prem GPU clusters. |
| `cloud` | `false` | Enabled (HTTPS remote API) | `openai`, `anthropic`, `gemini`, `vllm`, or `ollama` | Internet-connected environments using managed LLM APIs with full `NetShield` + `Redactor`. |
| `deterministic` | `false` | Disabled (`cognitive.enabled: false`) | None (0 LLM tokens) | Ultra-low-latency `<1ms` CEL-only rule engines and signed WASM automation daemons. |

### 1.2 CLI Usage & Materialized Artifacts

```bash
# Non-interactive bootstrap (accepts airgap + UDS defaults):
./bin/vraxterd init --out-dir /var/lib/vraxter --non-interactive

# Interactive wizard (select profile: airgap/cloud/deterministic, transport: uds/mtls):
./bin/vraxterd init --out-dir /var/lib/vraxter
```

Every file is created with `0600` POSIX permissions (and owner-only Windows DACLs via `restrictOwnerFileACL`) and `fsync()`-flushed before closing:

| Artifact | Purpose & Sensitivity |
| :--- | :--- |
| `master.key` | 32-byte raw CSPRNG root key for HKDF-SHA256 sub-key derivation. **Critical secret — protect via KMS/HSM or root-only permissions.** |
| `audit.key` | 64-byte Ed25519 private key signing every `AuditLedger` entry. **Critical secret.** |
| `config_admin.key` | 64-byte Ed25519 private key for signing `config.yaml` updates. **Move offline to a signing bastion after bootstrap.** |
| `config_admin.pub` | 64-char hex Ed25519 public key trusted by `vraxterd` (`--config-pubkey` and `security.trusted_config_pub_keys`). |
| `config.yaml` | Declarative `VerticalConfig` (`require_signed_config: true`, `policy.default_effect: deny`, `network.default_mode: none`, zero embedded secrets). |
| `config.yaml.sig` | Hex Ed25519 signature over the exact raw bytes of `config.yaml`. |
| `state.db` *(created when API key seeded or on first boot)* | SQLite WAL encrypted state, secrets, sessions, plans, approvals, topology, playbooks, and primary audit ledger. |
| `audit.jsonl` *(created on first boot)* | Rotating `fsync()` forensic JSONL mirror (`audit_max_file_bytes: 10 MiB`, `audit_max_backups: 5` by default). |
| `certs/{ca.crt,server.crt,server.key,client.crt,client.key}` *(mTLS mode only)* | Ephemeral P-256 PKI bundle minted by `pkg/bootstrap/pki.go`; the ephemeral CA private key is zeroized and discarded immediately after signing `server.crt` and the initial `security_admin` `client.crt`. |

---

## 2. Key Lifecycle, Memory Hygiene & Rotation

### 2.1 Boot-Time Key Loading & Immediate Heap Zeroization

`vraxterd run` loads `--master-key-file` (accepts 32 raw bytes or 64 hex chars) and optional `--audit-key-file` (accepts 32-byte seed or 64-byte Ed25519 private key in raw or hex), passes them to `runtime.NewBuilder(...).Build(ctx)`, and **immediately overwrites the caller slices with zeros** (`zeroBytes`) before entering the serving loop. `Kernel.Stop(ctx)` closes `crypto.KeyRing`, zeroizing all derived AES-256-GCM and Ed25519 key buffers in memory.

### 2.2 Master Key & Configuration Signing Key Hygiene

- **Offline `config_admin.key`**: After `vraxterd init`, remove `config_admin.key` from the runtime host and store it in an airgapped signing workstation or HSM. Keep only `config_admin.pub` on the `vraxterd` host and start the daemon with `--config-pubkey /etc/vraxter/config_admin.pub`.
- **Separate `audit.key` vs. HKDF Fallback**: Supplying `--audit-key-file` decouples audit signing identity from `master.key`. If omitted, `KeyRing` deterministically derives the Ed25519 audit signing seed from `HKDF-SHA256(master_key, db_salt, "vraxter/core/v1/audit-signing")`.
- **Seeding Secrets Without Disk Leakage**: Pass `--seed-secret tenant/vertical/KEY=VALUE` at startup or call `Kernel.PutSecret`; `vraxterd` encrypts the secret into SQLite `secrets` and zeroizes the in-memory value buffer immediately. Never write raw credentials into `config.yaml`.
- **Key Versioning**: `storage.FieldCipher` embeds `keyVersion` in every column AAD (`v<ver>`), enabling controlled key rotation workflows without silent cross-version decryption confusion.

---

## 3. Transport Hardening: UDS PeerCred vs. TCP mTLS 1.3

`vraxterd` exposes segregated gRPC services over Unix Domain Sockets (UDS), TCP mTLS 1.3, or both (`config.TransportConfig`). Unauthenticated connections are never accepted.

### 3.1 Local Unix Domain Socket (UDS + OS PeerCred)

- **File Permissions (`transport.uds.file_mode`)**: Only `0600` (single-owner) or `0660` with an explicit `group_name` (for multi-user access) are accepted by `pkg/config.Validate`. World-accessible sockets (`0666`) are rejected at boot.
- **OS Kernel Credential Extraction**:
  - **Linux**: `SO_PEERCRED` (`getsockopt` extracting kernel-verified `UID`, `GID`, `PID`).
  - **macOS (Darwin)**: `LOCAL_PEERCRED` + `LOCAL_PEERPID`.
  - **Windows**: `WSAIoctl(SIO_AF_UNIX_GETPEERPID)` -> `OpenProcess` -> `OpenProcessToken` -> verified peer **Windows SID**, paired with owner-only socket file DACLs.
- **Fail-Closed Peer Mapping (`internal/transport/auth.go`)**: Unmapped OS UIDs/GIDs/SIDs are unconditionally rejected with `ErrPermissionDenied` and logged as `access_denied`. On `vraxterd run`, local owner mapping is configured via:
  ```bash
  --uds-principal local-admin \
  --uds-role security_admin \
  --uds-allowed-tenants default
  ```

### 3.2 Network TCP mTLS 1.3 (`internal/transport/mtls.go`)

- **TLS 1.3 Only**: `MinVersion: tls.VersionTLS13` and `ClientAuth: tls.RequireAndVerifyClientCert` are enforced unconditionally; any config requesting TLS `< 1.3` is rejected.
- **Client Identity Extraction (in precedence order)**:
  1. **SPIFFE URI SAN** *(recommended, generated by `vraxterd init`)*:
     ```text
     spiffe://vraxter/<tenant_id>/<vertical_id>/<role>/<principal_id>
     ```
  2. **X.509 Subject Fallback**:
     - `CN=<principal_id>`
     - `O=[tenant:<tenant_id>]` (supports multiple tenants for `AllowedTenants`)
     - `OU=[vertical:<vertical_id>, role:<viewer|operator|security_admin>]`
- **Production PKI Recommendation**: Replace the bootstrap ephemeral CA in `/certs` with your organization's internal offline PKI (or SPIRE workload CA) for production clusters, issuing short-lived client certificates per operator and service account.

### 3.3 Starting `vraxterd` in Production

```bash
./bin/vraxterd run \
  --config /etc/vraxter/config.yaml \
  --master-key-file /run/secrets/vraxter/master.key \
  --audit-key-file /run/secrets/vraxter/audit.key \
  --config-pubkey /etc/vraxter/config_admin.pub \
  --storage-dir /var/lib/vraxter \
  --skills-dir /opt/vraxter/skills \
  --uds-principal local-admin \
  --uds-role security_admin
```

*(When `--skills-dir` is specified, `vraxterd` loads all `<name>.manifest.json` + `<name>.wasm` pairs at boot, verifying Ed25519 signatures, SHA-256 hashes, imports, and resource limits before accepting traffic.)*

---

## 4. Safe Runtime Hot-Reload (`ConfigService.UpdateConfig`)

Operators with the `security_admin` role may update live configuration via `ConfigService.UpdateConfig` without restarting `vraxterd`. `pkg/runtime/reload.go` enforces strict transactional safety:

### 4.1 Reloadable vs. Immutable Fields

| Category | Fields | Behavior on `UpdateConfig` |
| :--- | :--- | :--- |
| **Hot-Reloadable** | `security.policy` (CEL rules, rate/concurrency), `fast_path_rules`, `ooda.max_parallel_actions`, `security.airgap_mode`, `security.trusted_skill_pub_keys`, `default_sandbox_limits`, `security.network`, `security.rbac.bindings`, `cognitive` (provider, model, budgets, circuit breaker) | Pre-validated and CEL-precompiled prior to audit commit, then atomically propagated to `PolicyGate`, `RuleEngine`, `ExecutionPipeline`, `sandbox.Runtime`, `dynamicRBACLookup`, `DualPathRouter`, and `ConverseEngine`. |
| **Boot-Time Immutable (Restart Required)** | `tenant_id`, `vertical_id`, `security.crypto` (paths, rotation limits), `transport` (UDS/mTLS listeners), `state_limits`, `schedules` | Rejected explicitly with `ErrInvalidConfig` (`InvalidArgument`) and audited as `access_denied` **before** mutating any state. |

### 4.2 Execution Order & Anti-Downgrade Guarantee

1. Verify caller holds `security_admin` for the exact `(tenant_id, vertical_id)`.
2. Validate hot-reloadable diff (`validateHotReloadableDiff`) and full `config.Validate(nextCfg)`.
3. Pre-compile all CEL policy rules and fast-path rules (`ValidateVertical`, `ValidateRules`) and build the next cognitive decider **before** writing to the audit ledger (so invalid CEL never leaves a false `config_changed` record).
4. Commit `config_changed`—or **`airgap_downgrade`** if transitioning `airgap_mode: true -> false`—fail-closed to `AuditLedger`.
5. Propagate atomically across all live subsystems (rolling back `PolicyGate`/`RuleEngine` if an intermediate swap fails).

---

## 5. Offline Daemon-Less Forensic Verification

Auditors and incident responders can verify the cryptographic integrity of a Vraxter deployment **completely offline** (on an airgapped forensic workstation, against read-only snapshots/backups, without running `vraxterd` or possessing `master.key` or `audit.key`).

### 5.1 Online Verification via `vraxterctl`

```bash
./bin/vraxterctl \
  --uds /var/lib/vraxter/vraxterd.sock \
  --tenant default \
  --vertical vraxter-sentinel \
  audit verify
```

### 5.2 Offline Programmatic Verification (`runtime.VerifyAuditOffline`)

Only the Ed25519 **public key** (`AuditPubHex` printed during `vraxterd init` or obtained via `Kernel.AuditPublicKey()`), `state.db`, and `audit.jsonl` (plus rotated backups `audit.jsonl.1`..`audit.jsonl.N`) are required:

```go
report, err := runtime.VerifyAuditOffline(
    ctx,
    "/forensics/snapshot/state.db",
    "/forensics/snapshot/audit.jsonl",
    5, // AuditMaxBackups
    auditEd25519PubKey,
)
if err != nil || !report.Valid || !report.DualSinkConsistent {
    // Tampering, missing backup archive, signature mismatch, or sink divergence detected!
}
```

### 5.3 What `VerifyAuditOffline` Checks

1. Opens SQLite in strict **read-only mode** (`?mode=ro`) without modifying WAL/SHM state or acquiring write locks.
2. Recomputes exact RFC 8785 (JCS) canonical JSON (`int64`/`uint64` precision) and SHA-256 `entry_hash` for every sequence number from `seq = 1` (`prev_hash == 000...000` GenesisHash) through `last_seq`.
3. Verifies every entry's Ed25519 `signature` against `pubKey`.
4. Reads all rotated JSONL archives (`.N` down to `.1` plus active `audit.jsonl`), validating every single JSONL line's canonical hash, chain continuity, and Ed25519 signature.
5. Cross-checks sequence-by-sequence hash equality between SQLite and JSONL (`DualSinkConsistent`), immediately surfacing the exact `BrokenAtSeq` and `FailureReason` if even 1 byte in an older rotated archive was altered or deleted.

---

## 6. Backup & Disaster Recovery Checklist

1. **Snapshot Consistency**: Perform SQLite online backup (`VACUUM INTO` or stopped-daemon copy) together with `audit.jsonl*` archives so dual-sink tips align.
2. **Key Escrow**: Store `master.key`, `audit.key`, and `config_admin.key` separately from `state.db` and `audit.jsonl` backups (dual-custody KMS/HSM).
3. **Audit Public Key Pinning**: Archive `audit_pub_hex` in an independent WORM store or hardware security log so offline auditors never rely on the target host to supply its own verification key.
4. **Crash Recovery Behavior**: After an abrupt power loss between SQLite `tx.Commit()` and JSONL `fsync()`, `vraxterd` automatically reconciles a verified 1-entry tail gap from SQLite into `audit.jsonl` on startup; any multi-entry divergence or corrupted byte fails startup closed to prevent masking tampering.

---

## Related Guides

- [02 — Security Model](02-security-model.md) — Cryptographic hierarchy, AADs, and `NetShield` invariants.
- [05 — Compliance Mapping](05-compliance-mapping.md) — Mapping operational controls to ISO 27001, SOC 2, and DORA/PCI-DSS/SOX.
- [06 — gRPC API Reference](06-grpc-api.md) — Complete `vraxterctl` and gRPC operational commands.
