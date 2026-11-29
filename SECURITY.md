# Security Policy

Vraxter LLC treats the security and cryptographic integrity of **Vraxter Core** (`github.com/vraxter/core`) as a first-order engineering invariant. We appreciate responsible disclosure from security researchers, operators, and enterprise partners.

## Supported Versions

Only the current stable minor release line receives security patches and backports:

| Version | Supported | Notes |
| --- | --- | --- |
| `1.0.x` | Yes | Active production release branch; receives security fixes |
| `< 1.0.0` | No | Pre-release development snapshots; upgrade to `v1.0.0` |

## Reporting a Vulnerability

**Do not open public GitHub issues, pull requests, or discussions for suspected security vulnerabilities or proof-of-concept exploits.**

Please submit vulnerability reports privately to:

- **Email:** [security@vraxter.io](mailto:security@vraxter.io)
- **Subject format:** `[SECURITY] vraxter-core: <concise component and impact summary>`

To accelerate triage and verification, please include:

1. Affected version/commit (`git rev-parse HEAD` or release tag) and target OS/architecture (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`, or `wasip1/wasm`).
2. Affected subsystem or boundary (for example: WASM sandbox/fuel/QuotaFS, NetShield anti-SSRF/AirgapMode, PolicyGate/HITL/PlanGate, AuditLedger cryptographic chain, HKDF/AES-256-GCM vault, UDS PeerCred, or mTLS 1.3 transport).
3. Step-by-step reproduction instructions, minimal proof-of-concept test case, or crafted input/WASM fixture.
4. Impact assessment (what security boundary is violated and under what threat model or configuration).

## Response and Remediation Targets

Vraxter LLC commits to the following target timelines for validated security reports:

| Milestone | Target Window |
| --- | --- |
| Initial receipt acknowledgment | Within **24 hours** |
| Triage, severity classification, and initial technical assessment | Within **72 hours** |
| Patch development & regression test for **Critical (P0)** (sandbox escape, RCE, cross-tenant breach, cryptographic forgery, Airgap/IMDS bypass) | Within **7 calendar days** |
| Patch development & regression test for **High (P1)** (RBAC bypass, quota/OOM DoS, audit chain corruption, local privilege escalation) | Within **14 calendar days** |
| Patch development for **Medium / Low (P2)** | Next scheduled `1.0.x` patch release (typically within **30 calendar days**) |

## Coordinated Disclosure Policy

- We follow a standard **90-day coordinated disclosure window** from initial report receipt, shortened by mutual agreement once a patched release is published and operators have had reasonable time to upgrade.
- We will notify the reporter prior to publishing a Security Advisory and, with the reporter's permission, provide credit in release notes and the advisory.
- If a critical issue is actively exploited in the wild, Vraxter LLC may expedite an out-of-band patch release and advisory.

## Security Boundaries in Scope

The following guarantees are explicitly in scope for security reports:

- **WASM/WASI Isolation:** Escape from `wazero`, CPU fuel metering bypasses (control flow, tables, bulk memory), `QuotaFS` disk/file/inode quota bypasses, symlink escapes, or unbounded host memory allocation.
- **Network & Airgap Containment:** `NetShield` anti-SSRF bypasses, Cloud IMDS reachability (IPv4, IPv6, IPv4-mapped IPv6, IPv6 Zone IDs, transition ranges), DNS rebinding, `AirgapMode` DNS leakage, or vertical-to-skill network policy escalation.
- **Authorization & Multi-Tenant Isolation:** Cross-tenant or cross-vertical data/config/audit leakage, gRPC RBAC (`viewer`/`operator`/`security_admin`) escalation, UDS PeerCred spoofing (Linux, macOS, Windows), mTLS 1.3 identity ambiguity, or HITL/PlanGate replay or tampering.
- **Cryptographic & Forensic Integrity:** Bypassing *Audit-Before-Act*, forging or mutating `AuditLedger` SQLite/JSONL chains undetected by `VerifyOffline`, AES-256-GCM AAD substitution across tables/rows/tenants, or leaking plaintext credentials via `SecretBroker`, redaction, or CLI errors.
