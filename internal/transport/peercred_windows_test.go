package transport

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func TestCurrentWindowsUserSIDMatchesLocalMapping(t *testing.T) {
	sid, err := CurrentWindowsUserSID()
	if err != nil || sid == "" {
		t.Fatalf("CurrentWindowsUserSID failed: sid=%q err=%v", sid, err)
	}
	mapping, err := CurrentLocalPeerMapping("local-admin", "acme", "sentinel", kernel.RoleSecurityAdmin, []string{"acme"})
	if err != nil || mapping.WindowsSID != sid {
		t.Fatalf("CurrentLocalPeerMapping SID mismatch: mapping=%+v sid=%q err=%v", mapping, sid, err)
	}

	dir, err := os.MkdirTemp("", "vx-pc-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "p.sock")

	ln, err := listenUDS(config.UDSConfig{Enabled: true, SocketPath: sock})
	if err != nil {
		t.Fatalf("listenUDS: %v", err)
	}
	defer ln.Close()

	done := make(chan error, 1)
	go func() {
		c, err := net.Dial("unix", sock)
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		done <- nil
		buf := make([]byte, 1)
		_, _ = c.Read(buf)
	}()

	srvConn, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer srvConn.Close()

	raw, err := extractPeerCred(srvConn)
	if err != nil {
		t.Fatalf("extractPeerCred failed: %v", err)
	}
	if raw.PID != int32(os.Getpid()) || raw.WindowsSID != sid {
		t.Fatalf("unexpected peer cred: got=%+v want pid=%d sid=%s", raw, os.Getpid(), sid)
	}
	if err := <-done; err != nil {
		t.Fatalf("dial failed: %v", err)
	}
}
