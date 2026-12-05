//go:build !chaos

// Package chaos provides compile-time-gated deterministic failpoints.
// In standard/production builds (!chaos), every hook compiles to a zero-cost
// no-op and NO failpoint symbols or state exist in the binary.
package chaos

// Enabled reports whether deterministic chaos failpoints are compiled in.
const Enabled = false

// Hit is a zero-cost no-op in non-chaos builds.
func Hit(_ string) error { return nil }
