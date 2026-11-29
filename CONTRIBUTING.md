# Contributing to Vraxter Core

We welcome high-assurance engineering contributions to **Vraxter Core** (`github.com/vraxter/core`). Because Vraxter Core is an execution-trust kernel designed for regulated, air-gapped, and adversarial environments, every pull request must satisfy strict architectural, cryptographic, and quality guardrails enforced automatically by [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## Prerequisites

1. **Contributor License Agreement:** All contributors (individual or corporate) must accept and sign [`CLA.md`](CLA.md) before any pull request can be merged.
2. **Toolchain:**
   - Go `1.26.0` or later (`go.mod` specifies `go 1.26.0`).
   - `buf` CLI (for Protobuf linting and breaking-change detection against `api/proto/vraxter/v1/`).
   - Pure-Go builds only (`CGO_ENABLED=0`) — no C compiler is required for builds or standard test suites; Linux CI runs `go test -race -cover -v ./...` with CGO enabled for race detection.

## Architectural Guardrails (CI-Enforced)

Pull requests that violate any of the following invariants fail CI automatically:

| Guardrail | Requirement | Enforcement |
| --- | --- | --- |
| **Pure-Go Static Builds** | Must build cleanly with `CGO_ENABLED=0` across `linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`, and `wasip1/wasm` (`examples/minimal-vertical/skill-echo`). | `.github/workflows/ci.yml` |
| **Production File Line Limit** | Every production `.go` file (excluding `*_test.go` and `*.pb.go`) **must be `<= 350` lines**. Split cohesive helpers into sibling files rather than growing monoliths. | `.github/workflows/ci.yml` |
| **CLI Entrypoint Limits** | `cmd/vraxterctl/main.go` **must be `<= 250` lines** (`cmd/vraxterd/init_cmd.go <= 120` lines). | `.github/workflows/ci.yml` |
| **Zero Global Mutable State** | Zero mutable package-level `var` declarations in production `.go` files. All state, clocks, ciphers, stores, and locks must be explicitly injected via constructors/builders. | Code review + CI |
| **Pure Contracts (`pkg/kernel`)** | `pkg/kernel` **must import Go standard library packages only** (zero third-party or sibling module imports). | `.github/workflows/ci.yml` |
| **Import Boundaries** | Public contracts, CLIs, and examples (`pkg/kernel`, `pkg/config`, `pkg/api/v1`, `cmd/vraxterctl`, `cmd/vraxterd`, `examples/minimal-vertical`) **must never import `github.com/vraxter/core/internal/...`**. | `.github/workflows/ci.yml` |
| **Zero UI / MCP / CGO Dependencies** | `go.mod` must remain free of TUI/GUI/Markdown libraries (`bubbletea`, `lipgloss`, `tview`, `tcell`, `fyne.io`, `gioui.org`, `wails`, `webview`, `goldmark`, `glamour`, `rivo/uniseg`), MCP dependencies, and CGO SQLite drivers (`mattn/go-sqlite3`). | `.github/workflows/ci.yml` |
| **Protobuf Wire Compatibility** | Changes under `api/proto/vraxter/v1/` must pass `buf lint` and `buf breaking --against '.git#branch=origin/main'` with zero wire-breaking changes on `v1`. | `.github/workflows/ci.yml` |

## Testing & Coverage Standards

- **Coverage Floor:** Every testable package must maintain **>= 85.0% statement coverage** under `CGO_ENABLED=0 go test -cover -count=1 ./...`.
- **Negative & Adversarial Testing:** Every security-sensitive change or bug fix must include explicit negative regression tests (invalid inputs, cross-tenant/cross-vertical denial, quota breaches, tamper detection, panic/concurrency safety) and, where applicable, end-to-end adversarial coverage under `test/adversarial/`.
- **Fail-Closed Discipline:** Never downgrade an error into a silent fallback or warning on security paths (cryptography, audit logging, policy evaluation, network containment, or RBAC).

## Local Pre-PR Verification Checklist

Run the following checks from the repository root before opening a pull request:

```bash
# 1. Protobuf lint
buf lint

# 2. Static analysis (pure-Go)
CGO_ENABLED=0 go vet ./...

# 3. Full unit + adversarial test suite with coverage (target >= 85% per package)
CGO_ENABLED=0 go test -cover -count=1 ./...

# 4. Race detector (on Linux/macOS or environments with C toolchain available)
go test -race -cover -count=1 ./...

# 5. Cross-compilation matrix (CGO_ENABLED=0)
for target in linux/amd64 linux/arm64 darwin/arm64 windows/amd64; do
  os="${target%/*}"; arch="${target#*/}"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build ./...
done
CGO_ENABLED=0 GOOS=wasip1 GOARCH=wasm go build -o /tmp/skill-echo.wasm ./examples/minimal-vertical/skill-echo
rm -f /tmp/skill-echo.wasm
```

## Security Issues

Never report security bugs through public pull requests or GitHub Issues. Follow [`SECURITY.md`](SECURITY.md) and contact [security@vraxter.io](mailto:security@vraxter.io).
