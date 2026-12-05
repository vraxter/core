package federation

import (
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/pkg/kernel"
)

// LeaseCoordinator provides optional distributed mutual exclusion over shared
// resources using bounded leases and strictly monotonic FencingTokens.
// Autonomous local nodes operate with zero LeaseCoordinator dependency.
type LeaseCoordinator interface {
	AcquireLease(resourceID, holderNodeID string, ttl time.Duration) (kernel.ResourceLease, error)
	ReleaseLease(resourceID, leaseID string) error
	ActiveLease(resourceID string) (kernel.ResourceLease, bool)
}

// MemoryLeaseCoordinator is an in-process reference coordinator (for testing
// and single-cluster simulation) supporting deterministic network-partition
// injection without external DB dependencies.
type MemoryLeaseCoordinator struct {
	mu          sync.Mutex
	leases      map[string]kernel.ResourceLease
	fencingSeq  map[string]uint64
	partitioned map[string]bool // nodeID -> isolated from coordinator
	clock       func() time.Time
}

// NewMemoryLeaseCoordinator constructs a reference LeaseCoordinator.
func NewMemoryLeaseCoordinator(clock func() time.Time) *MemoryLeaseCoordinator {
	if clock == nil {
		clock = time.Now
	}
	return &MemoryLeaseCoordinator{
		leases:      make(map[string]kernel.ResourceLease),
		fencingSeq:  make(map[string]uint64),
		partitioned: make(map[string]bool),
		clock:       clock,
	}
}

// SetNodePartitioned simulates a network partition isolating nodeID from the
// shared coordinator (local autonomous operations on nodeID remain unaffected).
func (m *MemoryLeaseCoordinator) SetNodePartitioned(nodeID string, isolated bool) {
	m.mu.Lock()
	if isolated {
		m.partitioned[nodeID] = true
	} else {
		delete(m.partitioned, nodeID)
	}
	m.mu.Unlock()
}

// AcquireLease grants a lease with a strictly monotonic FencingToken if no
// unexpired lease is held by another node and holderNodeID is not partitioned.
func (m *MemoryLeaseCoordinator) AcquireLease(resourceID, holderNodeID string, ttl time.Duration) (kernel.ResourceLease, error) {
	if resourceID == "" || holderNodeID == "" || ttl <= 0 {
		return kernel.ResourceLease{}, kernel.WrapError(kernel.ErrInvalidInput, "AcquireLease", "resource_id, holder_node_id, and positive ttl required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.partitioned[holderNodeID] {
		return kernel.ResourceLease{}, kernel.WrapError(kernel.ErrCircuitOpen, "AcquireLease", fmt.Sprintf("node %q partitioned from lease coordinator", holderNodeID))
	}
	now := m.clock().UTC()
	if cur, ok := m.leases[resourceID]; ok && now.Before(cur.ExpiresAt) && cur.HolderNodeID != holderNodeID {
		return kernel.ResourceLease{}, kernel.WrapError(kernel.ErrLeaseFenced, "AcquireLease", fmt.Sprintf("resource %q held by %q until %s", resourceID, cur.HolderNodeID, cur.ExpiresAt.Format(time.RFC3339)))
	}
	m.fencingSeq[resourceID]++
	lease := kernel.ResourceLease{
		LeaseID:      uuid.NewString(),
		ResourceID:   resourceID,
		HolderNodeID: holderNodeID,
		FencingToken: m.fencingSeq[resourceID],
		AcquiredAt:   now,
		ExpiresAt:    now.Add(ttl),
	}
	m.leases[resourceID] = lease
	return lease, nil
}

// ReleaseLease releases a held lease if leaseID matches.
func (m *MemoryLeaseCoordinator) ReleaseLease(resourceID, leaseID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.leases[resourceID]; ok && cur.LeaseID == leaseID {
		delete(m.leases, resourceID)
	}
	return nil
}

// ActiveLease returns the current non-expired lease for resourceID.
func (m *MemoryLeaseCoordinator) ActiveLease(resourceID string) (kernel.ResourceLease, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.leases[resourceID]
	if !ok || !m.clock().UTC().Before(cur.ExpiresAt) {
		return kernel.ResourceLease{}, false
	}
	return cur, true
}

// FencingGuard runs on the target/adapter side and rejects any shared-resource
// mutation carrying a stale FencingToken (< highest token previously accepted).
type FencingGuard struct {
	mu      sync.Mutex
	highest map[string]uint64
}

// NewFencingGuard creates a monotonic target-side fencing validator.
func NewFencingGuard() *FencingGuard {
	return &FencingGuard{highest: make(map[string]uint64)}
}

// ValidateAndAdvance checks token >= highest[resourceID]; any stale token from
// a partitioned/expired lease holder is rejected fail-closed with ErrLeaseFenced.
func (g *FencingGuard) ValidateAndAdvance(resourceID string, token uint64) error {
	if resourceID == "" || token == 0 {
		return kernel.WrapError(kernel.ErrLeaseFenced, "FencingGuard", "positive fencing_token required for shared resource mutation")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if prev := g.highest[resourceID]; token < prev {
		return kernel.WrapError(kernel.ErrLeaseFenced, "FencingGuard", fmt.Sprintf("stale fencing token %d < highest accepted %d for %q", token, prev, resourceID))
	}
	g.highest[resourceID] = token
	return nil
}

// RevocationSyncPolicy defines explicit partition behavior when optional fleet
// control-plane revocation feeds cannot be refreshed (never promising instant
// revocation across partitions).
type RevocationSyncPolicy struct {
	MaxStaleAge       time.Duration `json:"max_stale_age"`
	BlockDelegations  bool          `json:"block_delegations_when_stale"`
	LastSyncUTC       time.Time     `json:"last_sync_utc"`
}

// EvaluateStaleness reports whether the revocation cache exceeded MaxStaleAge.
func (p RevocationSyncPolicy) EvaluateStaleness(now time.Time) error {
	if p.MaxStaleAge <= 0 || p.LastSyncUTC.IsZero() {
		return nil
	}
	if now.Sub(p.LastSyncUTC) > p.MaxStaleAge && p.BlockDelegations {
		return kernel.WrapError(kernel.ErrDelegationInvalid, "RevocationSyncPolicy", "revocation feed stale past max_stale_age during partition")
	}
	return nil
}
