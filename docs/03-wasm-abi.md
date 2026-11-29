# 03 — WASM/WASI ABI (Frozen `v1.0.0` Contract)

This document defines the normative, frozen `v1.0.0` WebAssembly / WASI Application Binary Interface enforced by `internal/sandbox` (backed by pure-Go `wazero`). It is the authoritative contract for skill authors and SDK maintainers (including `vraxter/sdk-go`).

---

## 1. Execution Lifecycle & I/O Contract

Every skill executes inside a freshly instantiated, ephemeral `wazero` module per invocation:

1. **Input Validation**: The invocation input JSON is validated completely offline against `manifest.input_schema` (JSON Schema Draft-07; external `$ref` URIs are unconditionally rejected).
2. **Ephemeral Filesystem Mount**: A dedicated `QuotaFS` root (`<sandbox_work_dir>/<tenant_id>/<vertical_id>/<exec_uuidv7>`) is preopened at `/` and destroyed unconditionally upon invocation exit.
3. **Standard I/O Wiring**:
   - **`stdin`**: Receives the schema-validated UTF-8 JSON input payload.
   - **`stdout`**: Captures UTF-8 JSON output up to `limits.max_stdout_bytes`; overflow terminates execution (`ErrQuotaExceeded`).
   - **`stderr`**: Captures diagnostic output up to `limits.max_stderr_bytes`.
4. **Instantiation & Entrypoint**:
   - The instrumented module is instantiated with `WithStartFunctions()` (preventing `_start` from trapping before host global handles are bound so fuel counters remain readable after traps).
   - The runtime invokes exported function `_start` (or fallback `run`).
   - A `proc_exit(0)` status is treated as normal completion; non-zero exit codes fail the invocation.
5. **Post-Execution Scrubbing & Output Validation**:
   - `stdout` is scrubbed by `SecretBroker` to remove any reflected invocation secrets.
   - The scrubbed JSON output is validated completely offline against `manifest.output_schema` before returning `kernel.ActionResult`.

---

## 2. Allowed Imports (Strict Static Allowlist)

Before compilation, `internal/sandbox/wasmcheck.go` parses the WASM binary's import section and rejects any module importing an unlisted module or function (`kernel.ErrForbiddenImport`).

> **Important:** The host module name is **`vraxter_host`**. Imports from `env` or any other custom namespace are rejected fail-closed.

### 2.1 Allowed `wasi_snapshot_preview1` Imports (Exact 29 Functions)

| Category | Permitted WASI Functions |
| :--- | :--- |
| **File Descriptors** | `fd_read`, `fd_write`, `fd_close`, `fd_seek`, `fd_tell`, `fd_sync`, `fd_datasync`, `fd_fdstat_get`, `fd_fdstat_set_flags`, `fd_filestat_get`, `fd_filestat_set_size`, `fd_prestat_get`, `fd_prestat_dir_name`, `fd_readdir` |
| **Confined Paths (`QuotaFS`)** | `path_open`, `path_filestat_get`, `path_create_directory`, `path_unlink_file`, `path_remove_directory`, `path_rename` |
| **Args & Environment** | `environ_sizes_get`, `environ_get`, `args_sizes_get`, `args_get` |
| **Clocks & Entropy** | `clock_res_get`, `clock_time_get`, `random_get` |
| **Process / Poll** | `proc_exit`, `sched_yield`, `poll_oneoff` |

**Explicitly Forbidden WASI Imports** (among all unlisted functions): raw sockets (`sock_accept`, `sock_recv`, `sock_send`, `sock_shutdown`), symbolic/hard links (`path_symlink`, `path_link`, `path_readlink`), and signals (`proc_raise`).

### 2.2 Allowed `vraxter_host` Imports (Exact 3 Hostcalls)

All three hostcalls share an identical linear-memory JSON ABI:

```wat
(import "vraxter_host" "http_request" (func (param $reqPtr i32) (param $reqLen i32) (param $respPtr i32) (param $respCap i32) (result i32)))
(import "vraxter_host" "tcp_probe"    (func (param $reqPtr i32) (param $reqLen i32) (param $respPtr i32) (param $respCap i32) (result i32)))
(import "vraxter_host" "tls_probe"    (func (param $reqPtr i32) (param $reqLen i32) (param $respPtr i32) (param $respCap i32) (result i32)))
```

#### Memory Calling Convention
1. The guest serializes a UTF-8 JSON request (`1 <= reqLen <= 1,048,576` bytes / `1 MiB`) into WASM linear memory at `reqPtr`.
2. The guest allocates a response buffer of `respCap` bytes at `respPtr` and invokes the hostcall.
3. On success, the host writes the UTF-8 JSON response into `[respPtr, respPtr + N)` and returns `N >= 0`.
4. On failure, the host returns a negative `i32` error code:

| Return Code | Constant | Meaning |
| :---: | :--- | :--- |
| `>= 0` | *(bytes written)* | Success; `N` JSON bytes written to `respPtr`. |
| `-1` | `hostErrInvalidArgs` | Invalid arguments (`reqLen == 0`, `reqLen > 1 MiB`, missing memory, or malformed request JSON). |
| `-2` | `hostErrMemoryBounds` | `[reqPtr, reqPtr+reqLen)` or `[respPtr, respPtr+N)` out of linear memory bounds. |
| `-3` | `hostErrPolicyDenied` | Request denied by `NetShield`, `AirgapMode`, vertical network intersection, `SecretBroker` (`https://` required for non-loopback `secret_headers`, domain mismatch), or HTTP error. |
| `-4` | `hostErrBufferTooSmall` | Serialized JSON response exceeds `respCap`; guest may grow buffer and retry. |
| `-5` | `hostErrNetworkFailed` | TCP/TLS probe failure or host JSON marshaling error. |

#### JSON Wire Contracts

**`vraxter_host.http_request` Request (`HostHTTPRequest`)**:
```json
{
  "method": "POST",
  "url": "https://api.example.internal/v1/check",
  "headers": {
    "content-type": "application/json"
  },
  "secret_headers": {
    "authorization": {
      "ref": "API_TOKEN",
      "prefix": "Bearer "
    }
  },
  "body": "{\"host\":\"node-1\"}"
}
```
- Header names are normalized to lowercase prior to merging `secret_headers` (preventing case-collision overwrites).
- `secret_headers` requires `https://` for all non-loopback targets; raw secrets are injected on the host, zeroized immediately, and scrubbed from the returned response.

**`vraxter_host.http_request` Response (`HostHTTPResponse`)**:
```json
{
  "status_code": 200,
  "headers": {
    "content-type": "application/json"
  },
  "body": "{\"ok\":true}"
}
```

**`vraxter_host.tcp_probe` & `vraxter_host.tls_probe` Request (`HostProbeRequest`)**:
```json
{
  "host": "10.0.0.15",
  "port": 443,
  "timeout_ms": 3000
}
```
*(Requires `manifest.network.allow_tcp_probe: true` and authorization under the intersected vertical + skill `NetShield` policy. Returns a JSON-encoded `netshield.ProbeResult`.)*

---

## 3. Static Bytecode Validation & CPU Fuel Metering

To guarantee deterministic termination and defeat algorithmic complexity or bulk-memory DoS attacks inside `wazero`:

### 3.1 Pre-Instrumentation Validation (`wasmcheck.go`, `fuel_rewrite.go`)

1. **Original Module Compilation Check**: The unmodified guest binary is first validated via `wazero.CompileModule` before any bytecode rewriting occurs.
2. **Table Section Ceilings (`wasmSecTable`, section ID `4`)**:
   - Maximum **`16`** tables per module (`maxWASMTableCount`).
   - Maximum **`10,000`** elements per table (`maxWASMTableElements`); both `min` and `max` limits are checked.
   - Any module using `table.grow` (`0xFC 15`) is rejected if **any** table lacks an explicit upper bound (`max`).
3. **Anti-Fuel-Tampering Guard**: `fuel_rewrite.go` appends three mutable globals at the end of the global index space starting at `fuelIdx`:
   - `fuelIdx` — exported `__vraxter_fuel` (`mut i64`)
   - `fuelIdx + 1` — exported `__vraxter_fuel_exhausted` (`mut i32`)
   - `fuelIdx + 2` — private non-exported `$scratch` (`mut i32`)
   Any guest `global.get` (`0x23`) or `global.set` (`0x24`) referencing an index `>= fuelIdx` is rejected prior to execution, making fuel manipulation impossible.

### 3.2 Deterministic Cost Model (`fuel_costs.go`, `fuel_dynamic.go`)

Every basic block is instrumented with a stack-neutral fuel check (`global.get $fuel; i64.const cost; i64.lt_u; if ... global.set $exhausted; unreachable; end; ... sub; global.set $fuel`).

**Static Per-Instruction Costs:**

| Instruction Category | Static Fuel Cost |
| :--- | :---: |
| Standard ALU, locals, globals, constants, parametric | `1` |
| `block`, `loop`, `if`, `br`, `br_if`, memory load/store, `memory.size`, `data.drop`, SIMD constants/lanes | `2` |
| `br_table`, SIMD memory load/store (`0xFD`) | `3` |
| Integer & floating-point division / remainder (`div`/`rem`) | `4` |
| Direct function call (`call`) | `5` |
| Indirect function call (`call_indirect`), `elem.drop`, `table.size`, `table.fill` (static base) | `6` |
| `memory.grow` | `15` |

**Dynamic Length-Proportional Fuel Metering (`fuel_dynamic.go`):**

Variable-length bulk operations deduct `baseCost + (uint64(n) >> shift)` using the dynamic length operand `n` popped via the private `$scratch` global **before** executing the instruction:

| Instruction (`0xFC` sub-opcode) | Formula | Effective Cost |
| :--- | :--- | :--- |
| `memory.init` (`8`), `memory.copy` (`10`), `memory.fill` (`11`) | `10 + (n >> 6)` | `10 + floor(n / 64)` |
| `table.init` (`12`), `table.copy` (`14`), `table.fill` (`17`) | `8 + (n >> 2)` | `8 + floor(n / 4)` |
| `table.grow` (`15`) | `100 + n` | `100 + n` |

Exhaustion traps deterministically with `__vraxter_fuel_exhausted == 1`, returning `kernel.ErrFuelExhausted`.

---

## 4. 8-Dimensional `ResourceLimits` & `QuotaFS`

Every skill manifest must declare strictly positive values for all eight fields of `kernel.ResourceLimits`, each bounded by the vertical's `default_sandbox_limits` ceiling (`internal/sandbox/manifest.go`):

| Field (`json` / `yaml`) | Type | Hard Ceiling / Rule |
| :--- | :--- | :--- |
| `max_fuel` | `uint64` | `> 0`, `<= math.MaxInt64`, `<= vertical.max_fuel` |
| `max_memory_pages` | `uint32` | `> 0`, `<= 65536` (4 GiB WASM32 ceiling; 64 KiB/page), `<= vertical.max_memory_pages` |
| `timeout` | `Duration` (ns in JSON) | `> 0`, `<= vertical.timeout` |
| `max_disk_bytes` | `int64` | `> 0`, `<= vertical.max_disk_bytes` |
| `max_files` | `int` | `> 0`, `<= vertical.max_files` |
| `max_file_bytes` | `int64` | `> 0`, `<= max_disk_bytes`, `<= vertical.max_file_bytes` |
| `max_stdout_bytes` | `int64` | `> 0`, `<= vertical.max_stdout_bytes` |
| `max_stderr_bytes` | `int64` | `> 0`, `<= vertical.max_stderr_bytes` |

### `QuotaFS` Invariants (`internal/sandbox/quotafs.go`, `quotafs_sys.go`)

- **Per-Inode & Orphan Accounting**: Tracks live files, directories (`Mkdir` counts against `max_files`), and unlinked/overwritten open descriptors (`orphans`). Disk space and file count for an unlinked file are NOT refunded until its final file descriptor closes, defeating hidden-disk-exhaustion attacks.
- **Read-Only Truncation Prevention**: `O_RDONLY | O_TRUNC` is rejected with `EINVAL`.
- **Cross-Platform Path Hardening**: Rejects `..` traversal, symlinks/hardlinks, trailing dots or spaces, Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), and folds lookup keys case-insensitively on Windows and macOS to prevent quota bypass via case aliasing.

---

## 5. Signed `SkillManifest` Format & Signing Procedure

A skill bundle consists of `<name>.wasm` and `<name>.manifest.json`. If both `SkillBundle.Manifest` and `SkillBundle.RawManifest` are supplied programmatically, they must match canonically or loading fails closed.

### 5.1 Canonical `SkillManifest` JSON Example

```json
{
  "name": "tls-audit",
  "version": "1.0.0",
  "description": "Probes TLS certificate expiry on allowlisted internal endpoints.",
  "tenant_id": "default",
  "vertical_id": "vraxter-sentinel",
  "trust_tier": "corporate",
  "wasm_sha256": "<64-char-lowercase-hex-sha256-of-wasm-bytes>",
  "signature": "<128-char-lowercase-hex-ed25519-signature>",
  "signing_key_id": "corp-key-2026",
  "input_schema": {
    "type": "object",
    "required": ["host", "port"],
    "properties": {
      "host": { "type": "string" },
      "port": { "type": "integer", "minimum": 1, "maximum": 65535 }
    },
    "additionalProperties": false
  },
  "output_schema": {
    "type": "object",
    "required": ["ok", "days_remaining"],
    "properties": {
      "ok": { "type": "boolean" },
      "days_remaining": { "type": "integer" }
    },
    "additionalProperties": false
  },
  "limits": {
    "max_fuel": 2000000,
    "max_memory_pages": 32,
    "timeout": 5000000000,
    "max_disk_bytes": 524288,
    "max_files": 8,
    "max_file_bytes": 131072,
    "max_stdout_bytes": 32768,
    "max_stderr_bytes": 8192
  },
  "network": {
    "mode": "allowlist",
    "allowed_cidrs": ["10.0.0.0/8"],
    "allowed_ports": [443],
    "max_request_bytes": 65536,
    "max_response_bytes": 262144,
    "allow_tcp_probe": true
  },
  "secret_refs": [
    {
      "ref": "INTERNAL_API_TOKEN",
      "allowed_domains": [],
      "allow_guest_memory": false
    }
  ]
}
```

### 5.2 Deterministic Signing Procedure

1. Compute lowercase hex SHA-256 of the raw `.wasm` file and store it in `wasm_sha256`.
2. Normalize identifiers (`tenant_id` defaults to `"default"`, trim whitespace, lowercase `wasm_sha256`).
3. Set `signature` to `""` and serialize the `SkillManifest` struct using **RFC 8785 (JCS)** canonical JSON (`internal/crypto.CanonicalMarshal`).
4. Sign the exact canonical UTF-8 byte sequence using the tier's Ed25519 private key (`corporate` or `ephemeral`), hex-encode the 64-byte signature in lowercase, and assign it to `signature`.
5. Note on `trust_tier`:
   - `corporate`: Verified against `security.trusted_skill_pub_keys`. Eligible for automatic execution if authorized by `PolicyGate`.
   - `ephemeral`: Disabled by default unless explicitly enabled with separate ephemeral public keys; **always quarantined to mandatory HITL approval** regardless of allow rules.

---

## Related Guides

- [02 — Security Model](02-security-model.md) — Vertical network intersection, `SecretBroker`, and HITL quarantine.
- [06 — gRPC API Reference](06-grpc-api.md) — `SkillService` (`InspectSkill`, `VerifySkill`, `LoadBundle`).
