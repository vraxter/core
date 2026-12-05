package adversarial_test

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

func buildVraxterdBinary(t *testing.T) string {
	t.Helper()
	binName := "vraxterd"
	if goruntime.GOOS == "windows" {
		binName += ".exe"
	}
	outPath := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-o", outPath, "./cmd/vraxterd")
	cmd.Dir = repoRoot(t)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile cmd/vraxterd failed: %v\n%s", err, string(out))
	}
	return outPath
}

// TestEndToEndVraxterdYAMLSkillsParallelFanOutAndVraxterctl compiles the real
// cmd/vraxterd binary, starts it from a signed config.yaml with --skills-dir
// and --seed-secret, checks health via vraxterctl, executes 4 parallel WASM
// proposals in a single OODA cycle, verifies correlated audit entries, and
// confirms offline Ed25519 ledger integrity.
func TestEndToEndVraxterdYAMLSkillsParallelFanOutAndVraxterctl(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	sockDir, err := os.MkdirTemp("", "vxd-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "d.sock")

	vraxterdBin := buildVraxterdBinary(t)
	vraxterctlBin := buildVraxterctlBinary(t)
	wasmBytes := buildExampleWASMSkill(t)

	cfgPub, cfgPriv, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	auditPub, auditPriv, _ := ed25519.GenerateKey(rand.Reader)

	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	masterKeyPath := filepath.Join(dir, "master.key")
	if err := os.WriteFile(masterKeyPath, []byte(hex.EncodeToString(masterKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	auditKeyPath := filepath.Join(dir, "audit.seed")
	if err := os.WriteFile(auditKeyPath, []byte(hex.EncodeToString(auditPriv.Seed())), 0o600); err != nil {
		t.Fatal(err)
	}

	// Stage a signed WASM skill pair inside --skills-dir.
	skillsDir := filepath.Join(dir, "skills")
	if err := os.MkdirAll(skillsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	limits := kernel.ResourceLimits{
		MaxFuel: 5_000_000, MaxMemoryPages: 64, Timeout: 10 * time.Second,
		MaxDiskBytes: 1 << 20, MaxFiles: 16, MaxFileBytes: 256 << 10,
		MaxStdoutBytes: 64 << 10, MaxStderrBytes: 16 << 10,
	}
	manifest := kernel.SkillManifest{
		Name:         "echo-contain",
		Version:      "1.0.0",
		TenantID:     "acme",
		VerticalID:   "daemon-sentinel",
		TrustTier:    kernel.TrustTierCorporate,
		InputSchema:  json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"},"severity":{"type":"string"}},"required":["host","severity"]}`),
		OutputSchema: json.RawMessage(`{"type":"object","properties":{"contained":{"type":"boolean"},"host":{"type":"string"},"skill":{"type":"string"}},"required":["contained","host","skill"]}`),
		Limits:       limits,
		Network:      kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := runtime.SignSkillManifest(skillPriv, &manifest, wasmBytes); err != nil {
		t.Fatalf("SignSkillManifest: %v", err)
	}
	mfBytes, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(filepath.Join(skillsDir, "echo-contain.manifest.json"), mfBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillsDir, "echo-contain.wasm"), wasmBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	storageDir := filepath.Join(dir, "storage")
	rawYAML := fmt.Sprintf(`tenant_id: acme
vertical_id: daemon-sentinel
display_name: "Daemon YAML Parallel E2E"
ooda:
  max_parallel_actions: 4
state_limits:
  max_entities: 128
  max_recent_events: 128
  max_entity_bytes: 2048
fast_path_rules:
  - id: fanout-branch-1
    event_kind: fanout_alert
    expression: 'event.payload.severity == "critical"'
    action_kind: wasm_skill
    target: echo-contain
    parameters_template:
      host: "node-01"
      severity: "critical"
    priority: 100
  - id: fanout-branch-2
    event_kind: fanout_alert
    expression: 'event.payload.severity == "critical"'
    action_kind: wasm_skill
    target: echo-contain
    parameters_template:
      host: "node-02"
      severity: "critical"
    priority: 90
  - id: fanout-branch-3
    event_kind: fanout_alert
    expression: 'event.payload.severity == "critical"'
    action_kind: wasm_skill
    target: echo-contain
    parameters_template:
      host: "node-03"
      severity: "critical"
    priority: 80
  - id: fanout-branch-4
    event_kind: fanout_alert
    expression: 'event.payload.severity == "critical"'
    action_kind: wasm_skill
    target: echo-contain
    parameters_template:
      host: "node-04"
      severity: "critical"
    priority: 70
cognitive:
  enabled: false
security:
  airgap_mode: true
  require_signed_config: true
  trusted_config_pub_keys:
    - %q
  trusted_skill_pub_keys:
    - %q
  policy:
    default_effect: deny
    rules:
      - id: allow-echo-contain
        effect: allow
        allowed_roles:
          - operator
          - security_admin
        action_kinds:
          - wasm_skill
        targets:
          - echo-contain
        max_concurrency: 4
  network:
    default_mode: none
  crypto:
    sqlite_path: ""
    audit_jsonl_path: ""
    audit_max_file_bytes: 4194304
    audit_max_backups: 5
    sandbox_work_dir: ""
default_sandbox_limits:
  max_fuel: 5000000
  max_memory_pages: 64
  timeout: 10s
  max_disk_bytes: 1048576
  max_files: 16
  max_file_bytes: 262144
  max_stdout_bytes: 65536
  max_stderr_bytes: 16384
transport:
  uds:
    enabled: true
    socket_path: %q
    file_mode: 0o600
  mtls:
    enabled: false
`, hex.EncodeToString(cfgPub), hex.EncodeToString(skillPub), filepath.ToSlash(sockPath))

	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath+".sig", []byte(hex.EncodeToString(ed25519.Sign(cfgPriv, []byte(rawYAML)))), 0o600); err != nil {
		t.Fatal(err)
	}

	// Launch real vraxterd daemon process.
	daemonCmd := exec.Command(vraxterdBin,
		"--config", cfgPath,
		"--storage-dir", storageDir,
		"--master-key-file", masterKeyPath,
		"--audit-key-file", auditKeyPath,
		"--config-pubkey", hex.EncodeToString(cfgPub),
		"--skills-dir", skillsDir,
		"--seed-secret", "acme/daemon-sentinel/SEED_TOKEN=vraxter-top-secret-9999",
		"--uds-role", "operator",
	)
	stdoutPipe, err := daemonCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderrBuf strings.Builder
	daemonCmd.Stderr = &stderrBuf
	if err := daemonCmd.Start(); err != nil {
		t.Fatalf("start vraxterd: %v", err)
	}
	stopped := false
	stopDaemon := func() {
		if stopped {
			return
		}
		stopped = true
		if goruntime.GOOS != "windows" {
			_ = daemonCmd.Process.Signal(os.Interrupt)
		} else {
			_ = daemonCmd.Process.Kill()
		}
		_ = daemonCmd.Wait()
	}
	t.Cleanup(stopDaemon)

	// Wait for structured ready JSON line from vraxterd.
	readyCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		if sc.Scan() {
			readyCh <- sc.Text()
		}
	}()
	select {
	case line := <-readyCh:
		if !strings.Contains(line, `"status":"ready"`) || !strings.Contains(line, `"skills_loaded":1`) || !strings.Contains(line, `"max_parallel_actions":4`) {
			t.Fatalf("unexpected vraxterd ready payload: %s (stderr=%s)", line, stderrBuf.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for vraxterd ready; stderr:\n%s", stderrBuf.String())
	}

	runCTL := func(extraArgs ...string) string {
		t.Helper()
		base := []string{"--uds", sockPath, "--tenant", "acme", "--vertical", "daemon-sentinel"}
		cmd := exec.Command(vraxterctlBin, append(base, extraArgs...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("vraxterctl %v failed: %v\n%s\ndaemon stderr:\n%s", extraArgs, err, string(out), stderrBuf.String())
		}
		return string(out)
	}

	// 1. Verify health via vraxterctl.
	healthOut := runCTL("health")
	if !strings.Contains(healthOut, `"running": true`) || !strings.Contains(healthOut, `"airgap_mode": true`) || !strings.Contains(healthOut, `"audit_valid": true`) {
		t.Fatalf("unexpected vraxterctl health:\n%s", healthOut)
	}

	// 2. Emit one event triggering 4 parallel WASM executions in a single OODA cycle!
	emitOut := runCTL("event", "emit",
		"--source", "vraxterctl",
		"--kind", "fanout_alert",
		"--payload", `{"severity":"critical"}`,
		"--sync=true",
	)
	var emitParsed struct {
		Accepted bool `json:"accepted"`
		Results  []struct {
			Status string          `json:"status"`
			Output json.RawMessage `json:"output"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(emitOut), &emitParsed); err != nil {
		t.Fatalf("parse event emit JSON: %v\n%s", err, emitOut)
	}
	if !emitParsed.Accepted || len(emitParsed.Results) != 4 {
		t.Fatalf("expected 4 parallel fan-out results, got %d:\n%s", len(emitParsed.Results), emitOut)
	}
	for i, r := range emitParsed.Results {
		if r.Status != "succeeded" {
			t.Fatalf("parallel WASM result #%d did not succeed: %+v", i, r)
		}
	}

	// 3. Query AuditService over UDS to confirm correlated parent_event_id + correlation_id!
	udsConn := dialUDSClient(t, sockPath)
	auditResp, err := vraxterv1.NewAuditServiceClient(udsConn).QueryAudit(ctx, &vraxterv1.QueryAuditRequest{
		TenantId: "acme", VerticalId: "daemon-sentinel",
	})
	if err != nil {
		t.Fatalf("QueryAudit over UDS: %v", err)
	}
	var actionEntries []*vraxterv1.AuditEntry
	var daemonStarted int
	for _, e := range auditResp.GetEntries() {
		if e.GetKind() == "daemon_started" {
			daemonStarted++
			continue
		}
		actionEntries = append(actionEntries, e)
	}
	if daemonStarted != 1 {
		t.Fatalf("expected 1 daemon_started entry, got %d", daemonStarted)
	}
	if len(actionEntries) != 8 { // 4 INTENT + 4 OUTCOME
		t.Fatalf("expected 8 action audit entries for 4 parallel branches, got %d", len(actionEntries))
	}
	firstParent := actionEntries[0].GetParentEventId()
	firstCorr := actionEntries[0].GetCorrelationId()
	if firstParent == "" || firstCorr == "" {
		t.Fatalf("missing execution-tree lineage on audit entry: parent=%q corr=%q", firstParent, firstCorr)
	}
	for _, e := range actionEntries {
		if e.GetParentEventId() != firstParent || e.GetCorrelationId() != firstCorr {
			t.Fatalf("inconsistent lineage across parallel branches: seq=%d parent=%q corr=%q", e.GetSeq(), e.GetParentEventId(), e.GetCorrelationId())
		}
	}

	// 4. Verify audit integrity via vraxterctl AND offline with ONLY the Ed25519 audit public key!
	verifyOut := runCTL("audit", "verify")
	if !strings.Contains(verifyOut, `"valid": true`) || !strings.Contains(verifyOut, `"dual_sink_consistent": true`) {
		t.Fatalf("vraxterctl audit verify failed:\n%s", verifyOut)
	}

	stopDaemon()

	offlineRep, err := runtime.VerifyAuditOffline(ctx, filepath.Join(storageDir, "state.db"), filepath.Join(storageDir, "audit.jsonl"), 5, auditPub)
	if err != nil || !offlineRep.Valid || !offlineRep.DualSinkConsistent || offlineRep.EntriesChecked != 9 {
		t.Fatalf("VerifyAuditOffline after daemon stop failed: report=%+v err=%v", offlineRep, err)
	}
}
