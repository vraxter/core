package transport

import (
	"errors"
	"testing"

	"github.com/vraxter/core/pkg/kernel"
)

func TestDecodeSkillBundleScopePolicy(t *testing.T) {
	wasm := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}

	tests := []struct {
		name             string
		manifestJSON     string
		expectedTenant   string
		expectedVertical string
		wantErr          error
	}{
		{
			name:             "exact tenant and vertical match",
			manifestJSON:     `{"name":"custom-skill","version":"1.0.0","tenant_id":"acme-fin","vertical_id":"core-sec"}`,
			expectedTenant:   "acme-fin",
			expectedVertical: "core-sec",
			wantErr:          nil,
		},
		{
			name:             "reusable hub bundle accepted into custom tenant",
			manifestJSON:     `{"name":"k8s-cis-audit","version":"1.0.0","tenant_id":"default","vertical_id":"vraxter-sentinel"}`,
			expectedTenant:   "acme-fin",
			expectedVertical: "core-sec",
			wantErr:          nil,
		},
		{
			name:             "reusable hub bundle with omitted default tenant accepted",
			manifestJSON:     `{"name":"k8s-cis-audit","version":"1.0.0","vertical_id":"vraxter-sentinel"}`,
			expectedTenant:   "acme-fin",
			expectedVertical: "core-sec",
			wantErr:          nil,
		},
		{
			name:             "cross-tenant private bundle rejected",
			manifestJSON:     `{"name":"private-skill","version":"1.0.0","tenant_id":"other-co","vertical_id":"vraxter-sentinel"}`,
			expectedTenant:   "acme-fin",
			expectedVertical: "core-sec",
			wantErr:          kernel.ErrPermissionDenied,
		},
		{
			name:             "default tenant non-hub vertical rejected",
			manifestJSON:     `{"name":"internal-skill","version":"1.0.0","tenant_id":"default","vertical_id":"private-ops"}`,
			expectedTenant:   "acme-fin",
			expectedVertical: "core-sec",
			wantErr:          kernel.ErrPermissionDenied,
		},
		{
			name:             "same tenant different vertical rejected",
			manifestJSON:     `{"name":"other-vert","version":"1.0.0","tenant_id":"acme-fin","vertical_id":"payments"}`,
			expectedTenant:   "acme-fin",
			expectedVertical: "core-sec",
			wantErr:          kernel.ErrPermissionDenied,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.manifestJSON)
			got, err := decodeSkillBundle(raw, wasm, tc.expectedTenant, tc.expectedVertical)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("decodeSkillBundle() err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("decodeSkillBundle() unexpected error: %v", err)
			}
			if string(got.RawManifest) != tc.manifestJSON {
				t.Fatalf("RawManifest mutated: got %q, want %q", string(got.RawManifest), tc.manifestJSON)
			}
		})
	}
}
