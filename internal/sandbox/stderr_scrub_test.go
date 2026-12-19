package sandbox

import (
	"errors"
	"strings"
	"testing"
)

func TestAttachScrubbedStderrPreservesChainAndBoundsLength(t *testing.T) {
	baseErr := errors.New("module closed with exit_code(2)")

	if got := attachScrubbedStderr(baseErr, nil, nil); got != baseErr {
		t.Fatalf("empty stderr should return baseErr unchanged, got %v", got)
	}
	got := attachScrubbedStderr(baseErr, []byte("  webhook_url must be\n a valid https:// URL  "), nil)
	if !errors.Is(got, baseErr) {
		t.Fatalf("expected errors.Is(got, baseErr) true, got %v", got)
	}
	if !strings.Contains(got.Error(), "webhook_url must be a valid https:// URL") {
		t.Fatalf("expected collapsed stderr snippet, got %q", got.Error())
	}

	long := strings.Repeat("A", 400)
	trunc := attachScrubbedStderr(baseErr, []byte(long), nil)
	if len(trunc.Error()) > len(baseErr.Error())+250 {
		t.Fatalf("stderr snippet was not bounded: len=%d", len(trunc.Error()))
	}
}
