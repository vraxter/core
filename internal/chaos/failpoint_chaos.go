//go:build chaos

// Package chaos provides deterministic failpoints compiled ONLY under
// `-tags=chaos` for P3.3 Chaos & Recovery Testing. NEVER compiled into
// production binaries.
package chaos

import (
	"errors"
	"sync"
)

// Enabled reports whether deterministic chaos failpoints are compiled in.
const Enabled = true

// ErrChaosCrash is panicked by ArmCrash to simulate an immediate process crash
// (SIGKILL-equivalent abort before deferred cleanup / outcome persistence).
var ErrChaosCrash = errors.New("chaos failpoint simulated crash")

type pointAction struct {
	crash bool
	err   error
	once  bool
}

var (
	mu     sync.Mutex
	points = map[string]pointAction{}
)

// Reset clears all armed failpoints.
func Reset() {
	mu.Lock()
	points = map[string]pointAction{}
	mu.Unlock()
}

// ArmError causes Hit(name) to return err (once if oneShot is true).
func ArmError(name string, err error, oneShot bool) {
	mu.Lock()
	points[name] = pointAction{err: err, once: oneShot}
	mu.Unlock()
}

// ArmCrash causes Hit(name) to panic with ErrChaosCrash (once if oneShot is true).
func ArmCrash(name string, oneShot bool) {
	mu.Lock()
	points[name] = pointAction{crash: true, once: oneShot}
	mu.Unlock()
}

// Hit evaluates failpoint name if armed.
func Hit(name string) error {
	mu.Lock()
	act, ok := points[name]
	if ok && act.once {
		delete(points, name)
	}
	mu.Unlock()
	if !ok {
		return nil
	}
	if act.crash {
		panic(ErrChaosCrash)
	}
	return act.err
}
