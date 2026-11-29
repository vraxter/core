package adversarial_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

func TestEndToEndVraxterctlMinimalVerticalAndStress(t *testing.T) {
	ctx := context.Background()
	d := startTestDaemon(t, kernel.RoleOperator)
	ctlBin := buildVraxterctlBinary(t)

	runCTL := func(t *testing.T, extraArgs ...string) string {
		t.Helper()
		base := []string{"--uds", d.grpcServer.UDSPath(), "--tenant", "acme", "--vertical", "cloud-sentinel", "--timeout", "30s"}
		cmd := exec.Command(ctlBin, append(base, extraArgs...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("vraxterctl %v failed: %v\n%s", extraArgs, err, string(out))
		}
		return string(out)
	}

	// 1. vraxterctl health over UDS.
	healthOut := runCTL(t, "health")
	if !strings.Contains(healthOut, `"running": true`) || !strings.Contains(healthOut, `"airgap_mode": true`) {
		t.Fatalf("unexpected vraxterctl health output:\n%s", healthOut)
	}

	// 2. vraxterctl telemetry tail concurrently receiving live streamed telemetry!
	tailDone := make(chan string, 1)
	go func() {
		cmd := exec.Command(ctlBin, "--uds", d.grpcServer.UDSPath(), "--tenant", "acme", "--vertical", "cloud-sentinel", "--timeout", "5s", "telemetry", "tail", "--limit", "1")
		out, _ := cmd.CombinedOutput()
		tailDone <- string(out)
	}()
	time.Sleep(150 * time.Millisecond)

	// 3. vraxterctl event emit triggers HITL approval for the REAL Go-compiled WASI skill!
	emitOut := runCTL(t, "event", "emit",
		"--source", "vraxterctl",
		"--kind", "lateral_movement",
		"--payload", `{"host":"prod-web-01","severity":"high"}`,
		"--sync=true",
	)
	if !strings.Contains(emitOut, `"pending_approval"`) {
		t.Fatalf("expected pending_approval from event emit, got:\n%s", emitOut)
	}

	select {
	case teleOut := <-tailDone:
		if !strings.Contains(teleOut, `"tenant_id": "acme"`) {
			t.Fatalf("unexpected telemetry tail output:\n%s", teleOut)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for vraxterctl telemetry tail")
	}

	// 4. vraxterctl approval list -> retrieve approval_id and single-use nonce.
	listOut := runCTL(t, "approval", "list")
	var listParsed struct {
		Tickets []struct {
			ApprovalID string `json:"approval_id"`
			Nonce      string `json:"nonce"`
		} `json:"tickets"`
	}
	if err := json.Unmarshal([]byte(listOut), &listParsed); err != nil || len(listParsed.Tickets) != 1 {
		t.Fatalf("expected 1 pending ticket in approval list, err=%v out:\n%s", err, listOut)
	}
	ticket := listParsed.Tickets[0]
	if ticket.ApprovalID == "" || ticket.Nonce == "" {
		t.Fatalf("missing approval_id or nonce in operator list output:\n%s", listOut)
	}

	// 5. vraxterctl approval resolve -> executes REAL compiled Go WASI skill-echo!
	resolveOut := runCTL(t, "approval", "resolve",
		"--id", ticket.ApprovalID,
		"--nonce", ticket.Nonce,
		"--decision", "approve",
		"--reason", "approved-by-e2e-cli",
	)
	if !strings.Contains(resolveOut, `"status": "succeeded"`) {
		t.Fatalf("expected succeeded WASM skill execution on resolve, got:\n%s", resolveOut)
	}

	// 6. Concurrent stress burst: 20 goroutines emitting Fast-Path events + concurrent audit/health reads over mTLS.
	opCert, opKey := d.pki.issueClientCert(t, "stress-ops", "acme", "cloud-sentinel", kernel.RoleOperator)
	viewerCert, viewerKey := d.pki.issueClientCert(t, "stress-viewer", "acme", "cloud-sentinel", kernel.RoleViewer)
	opConn := dialMTLSClient(t, d.grpcServer.MTLSAddr(), opCert, opKey, d.pki.caCertPath)
	viewerConn := dialMTLSClient(t, d.grpcServer.MTLSAddr(), viewerCert, viewerKey, d.pki.caCertPath)

	var wg sync.WaitGroup
	var succeeded atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			resp, err := vraxterv1.NewEventServiceClient(opConn).IngestEvent(ctx, &vraxterv1.IngestEventRequest{
				Sync: true,
				Event: &vraxterv1.Event{
					TenantId: "acme", VerticalId: "cloud-sentinel", Source: "stress", Kind: "imds_probe",
					PayloadJson: []byte(fmt.Sprintf(`{"host":"node-%02d","severity":"critical"}`, idx)),
				},
			})
			if err != nil || !resp.GetAccepted() || len(resp.GetResults()) != 1 || resp.GetResults()[0].GetStatus() != "succeeded" {
				t.Errorf("stress IngestEvent #%d failed: resp=%+v err=%v", idx, resp, err)
				return
			}
			succeeded.Add(1)
		}(i)
		go func(idx int) {
			defer wg.Done()
			if _, err := vraxterv1.NewAuditServiceClient(viewerConn).VerifyChain(ctx, &vraxterv1.VerifyChainRequest{
				TenantId: "acme", VerticalId: "cloud-sentinel",
			}); err != nil {
				t.Errorf("concurrent VerifyChain #%d failed: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
	if succeeded.Load() != 20 {
		t.Fatalf("expected 20/20 concurrent stress events succeeded, got %d", succeeded.Load())
	}

	// 7. vraxterctl audit verify confirms full chain integrity over gRPC.
	verifyOut := runCTL(t, "audit", "verify")
	if !strings.Contains(verifyOut, `"valid": true`) || !strings.Contains(verifyOut, `"dual_sink_consistent": true`) {
		t.Fatalf("vraxterctl audit verify failed:\n%s", verifyOut)
	}

	// 8. Smoke-run external examples/minimal-vertical standalone entrypoint with compiled WASM skill!
	wasmTmp := d.dir + string(os.PathSeparator) + "echo.wasm"
	if err := os.WriteFile(wasmTmp, d.wasmBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	exCmd := exec.Command("go", "run", "./examples/minimal-vertical")
	exCmd.Dir = repoRoot(t)
	exCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "VRAXTER_SKILL_WASM="+wasmTmp)
	exOut, err := exCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("examples/minimal-vertical standalone run failed: %v\n%s", err, string(exOut))
	}
	if !strings.Contains(string(exOut), "cloud-sentinel running=true airgap=true audit_valid=true") {
		t.Fatalf("unexpected examples/minimal-vertical output:\n%s", string(exOut))
	}

	// 9. Stop daemon and verify forensic ledger OFFLINE using ONLY the Ed25519 public key!
	pubKey := d.kernel.AuditPublicKey()
	d.grpcServer.Stop()
	stopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := d.kernel.Stop(stopCtx); err != nil {
		t.Fatalf("Kernel.Stop: %v", err)
	}
	offlineReport, err := runtime.VerifyAuditOffline(ctx, d.cfg.Security.Crypto.SQLitePath, d.cfg.Security.Crypto.AuditJSONLPath, d.cfg.Security.Crypto.AuditMaxBackups, pubKey)
	if err != nil || !offlineReport.Valid || !offlineReport.DualSinkConsistent || offlineReport.EntriesChecked < 40 {
		t.Fatalf("standalone VerifyAuditOffline failed: report=%+v err=%v", offlineReport, err)
	}
}
