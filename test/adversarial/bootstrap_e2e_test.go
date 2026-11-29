package adversarial_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/bootstrap"
)

// TestEndToEndBootstrapThenVraxterdRunAndNonInteractiveInit verifies both:
//  1. Programmatic pkg/bootstrap.Session -> Commit(outDir) followed by real
//     `vraxterd run` startup and `vraxterctl health` check over UDS.
//  2. Real CLI `vraxterd init --out-dir <dir> --non-interactive` followed by
//     real `vraxterd run` startup and `vraxterctl health` check.
func TestEndToEndBootstrapThenVraxterdRunAndNonInteractiveInit(t *testing.T) {
	vraxterdBin := buildVraxterdBinary(t)
	vraxterctlBin := buildVraxterctlBinary(t)

	bootAndCheckHealth := func(t *testing.T, res *bootstrap.CommitResult, expectedTenant, expectedVertical string) {
		t.Helper()
		daemonCmd := exec.Command(vraxterdBin,
			"run",
			"--config", res.ConfigPath,
			"--master-key-file", res.MasterKeyPath,
			"--audit-key-file", res.AuditKeyPath,
			"--config-pubkey", res.ConfigAdminPubPath,
		)
		stdoutPipe, err := daemonCmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderrBuf strings.Builder
		daemonCmd.Stderr = &stderrBuf
		if err := daemonCmd.Start(); err != nil {
			t.Fatalf("start vraxterd run: %v", err)
		}
		defer func() {
			if goruntime.GOOS != "windows" {
				_ = daemonCmd.Process.Signal(os.Interrupt)
			} else {
				_ = daemonCmd.Process.Kill()
			}
			_ = daemonCmd.Wait()
		}()

		readyCh := make(chan string, 1)
		go func() {
			sc := bufio.NewScanner(stdoutPipe)
			if sc.Scan() {
				readyCh <- sc.Text()
			}
		}()
		select {
		case line := <-readyCh:
			if !strings.Contains(line, `"status":"ready"`) {
				t.Fatalf("unexpected ready line: %s (stderr=%s)", line, stderrBuf.String())
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for vraxterd run ready; stderr:\n%s", stderrBuf.String())
		}

		ctlCmd := exec.Command(vraxterctlBin,
			"--uds", res.SocketPath,
			"--tenant", expectedTenant,
			"--vertical", expectedVertical,
			"health",
		)
		out, err := ctlCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("vraxterctl health failed: %v\n%s\ndaemon stderr:\n%s", err, string(out), stderrBuf.String())
		}
		if !strings.Contains(string(out), `"running": true`) || !strings.Contains(string(out), `"airgap_mode": true`) || !strings.Contains(string(out), `"audit_valid": true`) {
			t.Fatalf("unexpected health output:\n%s", string(out))
		}
	}

	t.Run("programmatic_bootstrap_to_vraxterd_run", func(t *testing.T) {
		outDir, err := os.MkdirTemp("", "vxb-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(outDir) })

		const secretToken = "vllm-bootstrap-secret-abc123456"
		answers := map[string]string{
			bootstrap.StepIDProfile:        "airgap",
			bootstrap.StepIDTenantID:       "acme",
			bootstrap.StepIDVerticalID:     "boot-sentinel",
			bootstrap.StepIDProvider:       "vllm",
			bootstrap.StepIDModel:          "Qwen/Qwen2.5-7B-Instruct",
			bootstrap.StepIDBaseURL:        "http://127.0.0.1:8000",
			bootstrap.StepIDAPIKey:         secretToken,
			bootstrap.StepIDAdminPrincipal: "uid:1000",
			bootstrap.StepIDTransport:      "uds",
		}
		sess := bootstrap.NewSession()
		for {
			step, ok := sess.CurrentStep()
			if !ok {
				break
			}
			if err := sess.Submit(answers[step.ID]); err != nil {
				t.Fatalf("Submit(%s): %v", step.ID, err)
			}
		}
		res, err := sess.Commit(outDir)
		if err != nil {
			t.Fatalf("Commit: %v", err)
		}
		cfgRaw, err := os.ReadFile(res.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(cfgRaw, []byte(secretToken)) {
			t.Fatal("secret leaked into config.yaml")
		}
		bootAndCheckHealth(t, res, "acme", "boot-sentinel")
	})

	t.Run("cli_vraxterd_init_non_interactive_to_vraxterd_run", func(t *testing.T) {
		outDir, err := os.MkdirTemp("", "vxni-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(outDir) })

		initCmd := exec.Command(vraxterdBin, "init", "--out-dir", outDir, "--non-interactive")
		initOut, err := initCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("vraxterd init --non-interactive failed: %v\n%s", err, string(initOut))
		}
		var res bootstrap.CommitResult
		if err := json.Unmarshal(initOut, &res); err != nil {
			t.Fatalf("parse vraxterd init output: %v\n%s", err, string(initOut))
		}
		bootAndCheckHealth(t, &res, "default", "vraxter-sentinel")
	})
}
