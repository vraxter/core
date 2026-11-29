# Vraxter Core

**Sovereign Execution-Trust Kernel for Deterministic, Airgap-First Autonomous Operations.**

`vraxter-core` (`github.com/vraxter/core`) is a standalone, zero-CGO execution kernel written in Go. It governs autonomous and human-supervised operational workflows through a dual-path OODA loop, deterministic CEL policy enforcement, Human-in-the-Loop (HITL) approval gates, bytecode-metered WebAssembly (WASM/WASI) skill isolation, blind secret brokering, and a tamper-evident *Audit-Before-Act* cryptographic ledger.

`vraxter-core` is intentionally headless: it ships zero UI assets, zero bundled third-party connectors, and zero external C dependencies. External clients, UIs, SDKs, and domain verticals interact exclusively through strongly typed, versioned gRPC APIs (`api/proto/vraxter/v1/`) over authenticated Unix Domain Sockets (UDS) or mutual TLS 1.3 (mTLS).

---

## Core Guarantees

1. **Zero-CGO Static Binaries (`CGO_ENABLED=0`)**
   Compiles to pure-Go static binaries on Linux, macOS, and Windows (plus `wasip1/wasm` compilation support for skill SDKs) using `modernc.org/sqlite` and `wazero`. Zero C toolchain, zero dynamic `libc` coupling, and reproducible cross-platform builds.
2. **Deterministic WASM/WASI Sandbox**
   Every skill bundle is verified via Ed25519 signature over RFC 8785 (JCS) canonical JSON and constant-time SHA-256 before compilation. Guest modules are statically restricted to 29 WASI imports and 3 brokered `vraxter_host` hostcalls, capped to at most 16 tables and 10,000 table elements, instrumented with bytecode-level CPU Fuel (static basic-block plus dynamic length-proportional bulk-memory/table metering), bounded by 8-dimensional `ResourceLimits`, and isolated inside an inode-tracked ephemeral `QuotaFS`.
3. **Cryptographic *Audit-Before-Act* Ledger**
   No side effect, configuration mutation, or session governance action executes unless its intent record commits fail-closed to a dual-sink forensic ledger: SQLite WAL (`synchronous=FULL`) paired with a rotating, `fsync()`-flushed JSONL mirror. Entries are hashed using exact RFC 8785 (JCS) canonicalization (preserving full 64-bit nanosecond precision), chained via SHA-256 from genesis, signed with Ed25519, and verifiable completely offline without a running daemon.
4. **Airgap-First Isolation & Encryption at Rest**
   `AirgapMode` enforces strict Zero-DNS operation, blocks remote cloud LLM providers, rejects domain allowlists in skill manifests, and requires explicit `security_admin` authorization plus an `airgap_downgrade` audit entry before any relaxation. `NetShield` blocks SSRF, Cloud IMDS (IPv4/IPv6), IPv6 Zone IDs, and DNS rebinding via single-resolution IP pinning. All sensitive SQLite columns are encrypted at rest with HKDF-SHA256 derived AES-256-GCM keys and table-discriminated AADs, while `SecretBroker` injects credentials blindly on the host without exposing raw secrets to WASM memory or LLMs.

---

## Architecture Overview

```mermaid
flowchart LR
    Client["Clients / CLI / UI / SDK (UDS PeerCred or mTLS 1.3)"] --> Transport["Segregated gRPC Transport (AuthN + RBAC + Scope Isolation)"]
    Transport --> OODA["Dual-Path OODA Engine (Bounded Fast/Slow Queues)"]
    OODA --> FastPath["Fast-Path CEL RuleEngine (<1ms, TopologyStore)"]
    OODA --> SlowPath["Slow-Path StructuredDecider (TokenBudget + CircuitBreaker + PlanGate)"]
    FastPath --> Gate["Single PolicyGate (Default-Deny CEL + HITL + Rate/Concurrency)"]
    SlowPath --> Gate
    Gate --> Audit["Dual-Sink AuditLedger (Audit-Before-Act: SQLite WAL + fsync JSONL)"]
    Audit --> Sandbox["wazero WASM Sandbox (Ed25519 + Fuel + QuotaFS)"]
    Sandbox --> Broker["SecretBroker + NetShield (Zero-DNS / Anti-SSRF / Redactor)"]
    Audit --> Storage["Encrypted SQLite Store (HKDF-SHA256 + AES-256-GCM)"]
```

---

## Quickstart (Airgap-First in 4 Steps)

Requires **Go 1.26+** (`CGO_ENABLED=0`; no C compiler required).

### 1. Build Static Binaries

```bash
CGO_ENABLED=0 go build -trimpath -o ./bin/vraxterd ./cmd/vraxterd
CGO_ENABLED=0 go build -trimpath -o ./bin/vraxterctl ./cmd/vraxterctl
```

### 2. Bootstrap an Airgapped Deployment

Run the headless bootstrapper to generate CSPRNG `master.key`, Ed25519 `audit.key` and `config_admin.key`/`config_admin.pub`, and a signed `config.yaml` + `config.yaml.sig` with `0600` owner-only permissions:

```bash
# Non-interactive accepts the hardened defaults:
# profile=airgap, tenant=default, vertical=vraxter-sentinel,
# provider=vllm (http://127.0.0.1:8000), admin_principal=local-admin, transport=uds
./bin/vraxterd init --out-dir ./vraxter-home --non-interactive
```

*(Omit `--non-interactive` to run the interactive wizard and select `airgap`, `cloud`, or `deterministic` profiles and `uds` or `mtls` transport.)*

### 3. Start the Daemon

Launch `vraxterd` enforcing signed configuration verification and mapping the local UDS socket owner to the bootstrapped `local-admin` (`security_admin`) principal:

```bash
./bin/vraxterd run \
  --config ./vraxter-home/config.yaml \
  --master-key-file ./vraxter-home/master.key \
  --audit-key-file ./vraxter-home/audit.key \
  --config-pubkey ./vraxter-home/config_admin.pub \
  --uds-principal local-admin \
  --uds-role security_admin
```

On readiness, `vraxterd` emits a single JSON status line on `stdout` containing `status: "ready"`, `tenant_id`, `vertical_id`, `airgap_mode`, and the active `uds_path` / `mtls_addr`.

### 4. Verify Health and Cryptographic Audit Integrity

In a second terminal, query the daemon over the authenticated Unix Domain Socket using `vraxterctl`:

```bash
./bin/vraxterctl \
  --uds ./vraxter-home/vraxterd.sock \
  --tenant default \
  --vertical vraxter-sentinel \
  health

./bin/vraxterctl \
  --uds ./vraxter-home/vraxterd.sock \
  --tenant default \
  --vertical vraxter-sentinel \
  audit verify
```

---

## Documentation Index

| Document | Scope & Audience |
| :--- | :--- |
| [01 — Architecture](docs/01-architecture.md) | Dual-Path OODA Engine, bounded backpressure queues, `BoundedProjector`, `<1ms` CEL `RuleEngine`, `StructuredDecider` + `TokenBudget` + `CircuitBreaker`, `ConverseEngine` + `PlanGate`, `TopologyStore`, `PlaybookStore`, `ScheduledEventSource`, and `ArtifactWriter`. |
| [02 — Security Model](docs/02-security-model.md) | Threat model, default-deny CEL `PolicyGate`, vertical network intersection and `PinnedLocal` isolation, RBAC & `ephemeral` quarantine, cryptographic HITL tickets, `NetShield` anti-SSRF/Zero-DNS, blind `SecretBroker`, dual-layer `Redactor`, HKDF-SHA256 + AES-256-GCM encryption at rest, and dual-sink `AuditLedger`. |
| [03 — WASM/WASI ABI](docs/03-wasm-abi.md) | Frozen `v1.0.0` sandbox contract for skill and SDK authors: exact 29 allowed WASI imports, `vraxter_host` hostcall signatures and error codes, JSON `stdin`/`stdout` I/O, CPU Fuel instrumentation (static + dynamic bulk-memory/table costs), 8-dimensional `ResourceLimits`, `QuotaFS`, and Ed25519 `SkillManifest` signing. |
| [04 — Airgap Operations](docs/04-airgap-operations.md) | Production runbook for isolated deployments: `pkg/bootstrap` profiles, key lifecycle and heap zeroization, UDS OS PeerCred (Linux/macOS/Windows) vs. TCP mTLS 1.3 PKI, safe hot-reload (`UpdateConfig`) invariants, and daemon-less offline forensic verification (`VerifyAuditOffline`). |
| [05 — Compliance Mapping](docs/05-compliance-mapping.md) | Technical control-to-evidence matrices mapping `vraxter-core` primitives to **ISO/IEC 27001:2022**, **SOC 2 Type II**, and **Financial Operational Resilience / Auditability** (DORA, PCI-DSS, SOX ITGC principles). |
| [06 — gRPC API Reference](docs/06-grpc-api.md) | Complete reference for all 6 gRPC services and 23 unary/streaming RPCs in `api/proto/vraxter/v1/`, RBAC authorization matrix, daemon-scope vs. tenant-scope rules, error code mappings, and `vraxterctl` usage examples. |

---

## Public API Stability (`v1.0.0`)

- **`pkg/kernel`**: Pure Go standard library domain contracts and error sentinels. Semantic-versioned under Go v1 compatibility guarantees.
- **`api/proto/vraxter/v1/` & `pkg/api/v1/`**: Wire-level gRPC service contracts and generated Go stubs, enforced against breaking changes via `buf breaking`.
- **`pkg/config`, `pkg/bootstrap`, `pkg/runtime`**: Public embedding and configuration interfaces for standalone daemons and custom verticals.
- **`internal/*`**: Private kernel internals; prohibited from external imports by both Go compiler rules and CI architectural boundary checks.

---

## Licensing & Ecosystem

### Dual License + Apache-2.0 Protocol & Interface Exception

`vraxter-core` is dual-licensed by **Vraxter LLC**:

- **Open Source License:** [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).
- **Commercial License:** Available for proprietary deployments, OEM embedding, and enterprise support agreements — contact **licensing@vraxter.io**.
- **Protocol & Interface Exception (Apache-2.0):** Files under `api/proto/vraxter/v1/` and `pkg/api/v1/` are additionally licensed under Apache-2.0 with an explicit protocol exception in [LICENSE](LICENSE). Building, linking, or operating external clients, UIs, SDKs, or vertical integrations that communicate with `vraxterd` over UDS or mTLS using these interfaces does not subject those external works to AGPL-3.0.

### Vraxter Ecosystem

| Repository | Purpose |
| :--- | :--- |
| [vraxter/core](https://github.com/vraxter/core) | Sovereign Execution-Trust Kernel (`vraxterd`, `vraxterctl`, `pkg/kernel`, `pkg/api/v1`). |
| [vraxter/sdk-go](https://github.com/vraxter/sdk-go) | Go SDK for authoring, testing, and signing `wasip1/wasm` skills targeting the frozen `vraxter_host` ABI. |
| [vraxter/hub](https://github.com/vraxter/hub) | Signed vertical catalogs, verified WASM skill bundles, and policy rule packs. |
| [vraxter/ui](https://github.com/vraxter/ui) | External web and desktop control planes consuming `vraxter.v1` gRPC APIs. |

### Project Governance

- [LICENSE](LICENSE) — Dual AGPL-3.0 / Commercial License, Apache-2.0 Protocol Exception, and Trademarks.
- [NOTICE](NOTICE) — Copyright statement and direct dependency license attributions.
- [SECURITY.md](SECURITY.md) — Responsible vulnerability disclosure policy (`security@vraxter.io`).
- [CONTRIBUTING.md](CONTRIBUTING.md) — Engineering standards, CI guardrails, and contribution workflow.
- [CLA.md](CLA.md) — Individual and Corporate Contributor License Agreement.
- [CHANGELOG.md](CHANGELOG.md) — Release history starting at `v1.0.0`.
