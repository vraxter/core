//go:build unix

package transport

import (
	"os"

	"github.com/vraxter/core/pkg/kernel"
)

// CurrentLocalPeerMapping constructs a PeerCredMapping bound to the current
// Unix process effective UID so local UDS clients running as this user map
// cleanly to the specified RBAC principal and tenant scope.
func CurrentLocalPeerMapping(principalID, tenantID, verticalID string, role kernel.Role, allowedTenants []string) (PeerCredMapping, error) {
	uid := uint32(os.Getuid())
	return PeerCredMapping{
		UID:            &uid,
		PrincipalID:    principalID,
		TenantID:       tenantID,
		VerticalID:     verticalID,
		Role:           role,
		AllowedTenants: allowedTenants,
	}, nil
}
