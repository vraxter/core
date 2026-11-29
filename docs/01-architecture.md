# 01 — Architecture

This document describes the internal runtime architecture of **Vraxter Core** (`github.com/vraxter/core`, `v1.0.0`), covering the Dual-Path OODA execution engine, bounded state projection, deterministic CEL fast-path rules, guarded cognitive slow-path reasoning, interactive sessions with cryptographic `PlanGate`, topology and episodic memory subsystems, proactive scheduling, and safe artifact emission.

---

## 1. Architectural Principles

`vraxter-core` is structured as an embedded or standalone **Execution-Trust Kernel** with four strict structural boundaries enforced continuously by CI:

1. **Pure-Go, Zero-CGO (`CGO_ENABLED=0`)**: All persistence (`modernc.org/sqlite`), WebAssembly execution (`wazero`), cryptography (`crypto/*` + `golang.org/x/crypto`), CEL evaluation (`cel-go`), and gRPC transport compile statically without C dependencies.
2. **Strict Package Isolation**:
   - `pkg/kernel`: Pure Go standard library domain types, interfaces, and sentinel errors (zero external imports).
   - `pkg/config`, `pkg/bootstrap`, `pkg/runtime`: Public configuration, headless initialization, and kernel composition APIs.
   - `pkg/api/v1` and `api/proto/vraxter/v1/`: Versioned gRPC wire contracts (`buf lint` / `buf breaking`).
   - `internal/*`: Private implementation subsystems (`audit`, `crypto`, `llm`, `netshield`, `ooda`, `policy`, `redact`, `sandbox`, `storage`, `transport`) unreachable from external modules.
3. **Explicit Dependency Injection**: Zero mutable package-level global state (`var` singletons are forbidden by CI). Every subsystem is wired deterministically inside `pkg/runtime.Builder.Build(ctx)`.
4. **Single Policy & Audit Bottleneck**: Both the `<1ms` deterministic Fast-Path and the optional LLM Slow-Path converge into a single `PolicyGate` and a single fail-closed `ExecutionPipeline` that enforces *Audit-Before-Act* prior to dispatching any actuator or WASM skill.

---

## 2. Dual-Path OODA Execution Engine

The OODA loop (`internal/ooda`) separates deterministic event handling from latency-variable cognitive inference using two isolated, bounded worker pools (`Engine`):

```mermaid
flowchart TD
    Sources["EventSources (gRPC IngestEvent / ScheduledEventSource / External)"] --> FastQ["Bounded FastQueue (default 256)"]
    FastQ --> FastWorkers["Fast-Path Workers (default 2)"]
    FastWorkers --> Projector["BoundedProjector (Orient: 0 LLM tokens, FIFO eviction)"]
    Projector --> RuleEngine["Precompiled CEL RuleEngine (Decide: <1ms, TopologyStore)"]
    RuleEngine -->|"Matched ActionProposal"| Pipeline["ExecutionPipeline (PolicyGate -> AuditLedger -> Sandbox/Actuator)"]
    RuleEngine -->|"EscalateCognitive = true"| SlowQ["Bounded SlowQueue (default 64, non-blocking drop)"]
    SlowQ --> SlowWorkers["Slow-Path Workers (default 2)"]
    SlowWorkers --> Decider["GuardedDecider (TokenBudget + CircuitBreaker + Redactor)"]
    Decider -->|"Validated ActionProposals"| Pipeline
```

### 2.1 Bounded Queues and Backpressure (`internal/ooda/engine.go`)

`Engine` avoids unbounded goroutine spawning and prevents cognitive latency spikes from starving deterministic control paths:

| Parameter | Default | Enforcement Behavior |
| :--- | :---: | :--- |
| `FastQueueSize` | `256` | `SubmitEvent` performs a non-blocking send; when full, returns `kernel.ErrRateLimited` immediately (backpressure). |
| `SlowQueueSize` | `64` | `enqueueSlowNonBlocking` never blocks a Fast-Path worker; overflow drops cleanly and emits a `TelemetryError` event. |
| `FastWorkers` | `2` | Fixed worker pool draining `fastQueue`. |
| `SlowWorkers` | `2` | Fixed worker pool draining `slowQueue`. |

Synchronous callers (`EventService.IngestEvent` with `sync: true` or `Kernel.ProcessEventSync`) execute the Fast-Path inline and may optionally wait for Slow-Path completion or enqueue it asynchronously.

### 2.2 Idempotent Lifecycle and Clean Drain

`Engine.Start` and `Engine.Stop` synchronize producers and consumers using atomic state flags (`running`, `stopping`), per-queue read/write locks (`intakeMu`, `slowMu`), and a `sync.Once`-guarded shutdown sequence:

1. Concurrent calls to `Stop(ctx)` are idempotent and wait on a shared `stopDone` channel up to `ctx.Done()`.
2. `Stop` cancels the run context so all `EventSource` goroutines exit (`sourceWG.Wait()`).
3. `fastQueue` is closed under `intakeMu` after all producers stop; Fast-Path workers drain remaining items (`fastWG.Wait()`).
4. `slowQueue` is closed under `slowMu` after Fast-Path workers finish escalating; Slow-Path workers drain (`slowWG.Wait()`).
5. `running` transitions to `false` only after all queues and worker groups have fully drained.

---

## 3. Observe & Orient: `BoundedProjector`

`BoundedProjector` (`internal/ooda/projector.go`) deterministically folds each `kernel.Event` into an immutable, scoped `kernel.StateSnapshot` per `(tenant_id, vertical_id)` using **zero LLM tokens**:

- **Bounded Entity Map (`state_limits.max_entities`)**: Keys derive from `event.metadata["entity_id"]` (fallback: `<source>:<kind>`). When capacity is reached, oldest keys are evicted in strict FIFO order per scope.
- **Per-Entity Size Cap (`state_limits.max_entity_bytes`)**: Payloads exceeding the byte cap are replaced with a structured truncation stub (`{"truncated":true,"original_bytes":N,"event_id":"..."}`).
- **Recent Event Ring Buffer (`state_limits.max_recent_events`)**: Maintains a sliding window of recent event IDs with O(1) bounded memory growth.
- **Deterministic Counters**: Tracks `total_events` and up to `256` per-kind counters (`kind:<event.kind>`), guaranteeing constant-memory execution for 24/7 daemons.

---

## 4. Fast-Path Decide: Precompiled CEL `RuleEngine`

`RuleEngine` (`internal/ooda/rule_engine.go`) compiles every `FastPathRuleConfig` expression at boot (and pre-validates before any `UpdateConfig` commit) using `cel-go` with deterministic, side-effect-free bindings:

- **Input Variables**:
  - `event`: `map<string, dyn>` (`id`, `source`, `kind`, `tenant_id`, `vertical_id`, `payload`, `metadata`, `timestamp_unix_ns`).
  - `state`: `map<string, dyn>` (`version`, `entities`, `counters`, `recent_event_ids`).
- **Topology Oracle Functions (`<1ms` in-memory lookup)**:
  - `has_drifted(node_id string) -> bool`: Queries `TopologyStore`'s in-memory index to determine whether an asset node exhibited configuration/exposure drift in the latest reconciliation snapshot.
  - `is_public(node_id string) -> bool`: Queries whether an asset node is flagged as publicly exposed.
- **Priority Ordering & Escalation**: Matching rules evaluate in ascending priority order, emitting typed `ActionProposal` records directly to `ExecutionPipeline` and/or setting `escalate_cognitive: true` to schedule Slow-Path analysis.

---

## 5. Slow-Path Decide: Guarded Cognitive Plane

When `cognitive.enabled: true` (and compatible with `AirgapMode`), the Slow-Path delegates complex reasoning to a `GuardedDecider` (`internal/llm`) wrapping one of five pure-Go adapters:

| Provider | Identifier | Local / Airgap Capable | Notes |
| :--- | :--- | :---: | :--- |
| vLLM | `vllm` | Yes | Supports native Guided Decoding (`vllm.guided_decoding: true`, `seed`, `top_p`) for strict JSON output schemas. |
| Ollama | `ollama` | Yes | Local/LAN inference endpoint (`allow_private_endpoint: true` required for RFC1918/loopback). |
| OpenAI | `openai` | No | Unconditionally rejected when `security.airgap_mode: true`. |
| Anthropic | `anthropic` | No | Unconditionally rejected when `security.airgap_mode: true`. |
| Gemini | `gemini` | No | Unconditionally rejected when `security.airgap_mode: true`. |

### Guardrails on Every Cognitive Invocation

1. **Pre-Egress Redaction (`internal/redact`)**: Outbound prompts, session history, event payloads, and snapshots pass through `Redactor` to strip credentials, PEM keys, JWTs, bearer tokens, and PII before leaving the kernel.
2. **Sliding-Window `TokenBudget`**: Enforces both `max_tokens_per_cycle` and `token_window_budget` over `token_window_duration` per `(tenant_id, vertical_id)`.
3. **Epoch- & Panic-Safe `CircuitBreaker`**: Isolates provider outages (`closed` -> `open` -> `half_open`) with configurable `failure_threshold`, `reset_timeout`, `half_open_probes`, bounded `max_retries`, and exponential backoff (`base_backoff`..`max_backoff`). A panicked probe or stale-epoch response cannot corrupt half-open state.
4. **Schema-Validated Proposals Only**: LLM output is strictly parsed into typed `ActionProposal` lists; free-form tool strings or undeclared targets are rejected before reaching `PolicyGate`.

---

## 6. Act: `ExecutionPipeline` & Bounded Parallel Fan-Out

Every `ActionProposal` (whether Fast-Path, Slow-Path, or interactive `ConverseStream`) flows through `ExecutionPipeline` (`internal/ooda/pipeline.go`):

1. **Canonical Action Hash**: Computes RFC 8785 (JCS) SHA-256 over the immutable proposal fields.
2. **Policy Interception**: Invokes `PolicyGate.Evaluate` (default-deny CEL + RBAC + rate/concurrency limits + `ephemeral` skill HITL quarantine).
3. **HITL Parking**: If `EffectRequireApproval`, persists an encrypted `ApprovalTicket`, writes `approval_requested` fail-closed to `AuditLedger`, and parks execution without invoking the target.
4. **Concurrency Slot & Audit-Before-Act**: Acquires the rule's `MaxConcurrency` slot, commits `action_intent` fail-closed to `AuditLedger`, and only then dispatches to the WASM sandbox (`ActionKindWASMSkill`) or registered `Actuator`.
5. **Bounded Parallelism**: Multiple proposals in a cycle execute via a bounded worker pool capped by `ooda.max_parallel_actions` (default `4`, hard ceiling `32`), preserving deterministic result ordering by proposal index.
6. **Outcome Recording**: Writes `action_outcome` or `action_failed` with resource telemetry (`fuel_consumed`, `peak_memory_bytes`, `disk_bytes_written`, `duration_ns`).

---

## 7. Interactive Sessions, `ConverseEngine`, and `PlanGate`

Multi-turn operator workflows operate inside persistent, ACL-governed, encrypted sessions (`internal/storage/session_store.go` + `internal/ooda/converse.go`):

- **Session ACLs & Collaboration**: Sessions track an `owner`, `collaborator`s, and `observer`s with optimistic concurrency (`expected_seq`) and per-session `max_turns` sliding windows + TTL expiration.
- **Context Assembly**: Each `Converse` / `ConverseStream` turn loads attributed session turns (`FormatAttributedTurn`), the live `TargetSpec` skill catalog, optional `SpecialistProfile` definitions, the latest `StateSnapshot`, and up to 3 relevant historical runbooks from `PlaybookStore` via offline FTS5 search.
- **Cryptographic `PlanGate`**: Before executing multi-step plans, `ConverseEngine` computes a canonical JCS SHA-256 `plan_hash` over the planned steps and evaluates `plan_mode`:
  - `auto`: Executes steps immediately (individual steps still pass through `PolicyGate` and HITL).
  - `plan_first`: Always persists the encrypted `ExecutionPlan`, commits `plan_proposed` to `AuditLedger`, and pauses with zero executions until `ResolvePlan` approves or rejects it.
  - `smart`: Executes automatically for low-risk single/read-only steps, but pauses for explicit operator confirmation when multi-step or HITL-flagged steps are present.
- **Real-Time Progress Streaming (`ConverseProgressEvent`)**: Streams nine deterministic lifecycle stages over gRPC:
  `resolving_intent` -> `plan_ready` -> (`awaiting_plan_approval`) -> `step_started` -> `step_completed` / `step_failed` / `awaiting_hitl` -> `synthesizing` -> `completed`.

---

## 8. Operational Intelligence Subsystems

### 8.1 `TopologyStore` (`internal/storage/topology_store.go`)

Maintains a tenant- and vertical-isolated asset graph (`asset_nodes` with AES-256-GCM encrypted `attributes_ciphertext` + directed edges):

- `UpsertTopologySnapshot`: Reconciles incoming discovery snapshots, computes `DriftDelta` (added, removed, drifted nodes/edges), and refreshes the `<1ms` in-memory oracle used by CEL `has_drifted()` and `is_public()`.
- `QueryBlastRadius`: Executes a bounded breadth-first search (BFS) from `rootNodeID` up to `maxDepth`, strictly scoped to `(tenant_id, vertical_id)`.

### 8.2 `PlaybookStore` (`internal/storage/playbook_store.go`)

Provides offline episodic operational memory without external vector databases:

- Operators (`operator` or `security_admin`) can save runbooks (`SavePlaybook`) or promote a **closed** session (`PromoteSessionToPlaybook`, capped at 16 KiB resolution text).
- Title, resolution, and tags are redacted via `Redactor` prior to storage; `resolution_ciphertext` is encrypted with AES-256-GCM while tokenized terms are indexed in SQLite **FTS5** (`playbooks_fts`) for fast offline lexical recall (`SearchPlaybooks`).
- Persisting a playbook enforces *Audit-Before-Act* via `playbook_saved`.

### 8.3 `ScheduledEventSource` (`internal/ooda/scheduler.go`)

Pure-Go proactive scheduler declared via `VerticalConfig.Schedules` (zero third-party cron libraries):

- Supports fixed `interval` tickers or `daily_utc` (`HH:MM`) schedules.
- Applies CSPRNG jitter (`crypto/rand`) up to `schedule.jitter`.
- Prevents re-entrant overlap atomically (`atomic.Bool.CompareAndSwap`), emitting `TelemetryScheduleSkipped` when a prior tick is still in flight.
- Emits typed `Event` records with `kind: "schedule.tick"`, `source: "scheduler:<id>"`, and optional `target_session_id` / `prompt_or_rule_hint`.

### 8.4 `ArtifactWriter` (`internal/ooda/artifacts.go`)

Produces confined, verifiable session deliverables (`Kernel.EmitArtifact`):

- Verifies active (non-closed, non-expired) session membership with write privileges (`owner` or `collaborator`; `viewer` role denied).
- Sanitizes filenames against path traversal, enforces byte quotas, computes SHA-256 digests, writes strictly inside the tenant/vertical/session artifact directory, and records `artifact_emitted` fail-closed in `AuditLedger`.

---

## Related Guides

- [02 — Security Model](02-security-model.md) — PolicyGate, HITL, NetShield, SecretBroker, Encryption at Rest, and Dual-Sink Audit Ledger.
- [03 — WASM/WASI ABI](03-wasm-abi.md) — Sandbox hostcalls, CPU Fuel metering, and `QuotaFS`.
- [06 — gRPC API Reference](06-grpc-api.md) — External wire contracts and RBAC matrix.
