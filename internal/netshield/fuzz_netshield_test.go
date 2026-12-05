package netshield

import (
	"fmt"
	"testing"

	"github.com/vraxter/core/pkg/kernel"
)

func FuzzNetShieldTarget(f *testing.F) {
	f.Add("127.0.0.1", uint16(8080))
	f.Add("169.254.169.254", uint16(80))
	f.Add("fd00:ec2::254%eth0", uint16(80))
	f.Add("::ffff:169.254.169.254", uint16(443))
	f.Add("metadata.google.internal", uint16(80))
	f.Add("example.com", uint16(443))
	f.Fuzz(func(t *testing.T, host string, port uint16) {
		polAirgap := Policy{
			AirgapMode:           true,
			Mode:                 kernel.NetworkModeNone,
			AllowPrivateExplicit: true,
			ExplicitEndpoints:    []Endpoint{{Host: "127.0.0.1", Port: 8080}},
		}
		_, _ = polAirgap.ValidateAirgapTarget(fmt.Sprintf("%s:%d", host, port))
		polAllow := Policy{
			AirgapMode:     false,
			Mode:           kernel.NetworkModeAllowlist,
			AllowedDomains: []string{"example.com"},
			AllowedPorts:   []uint16{443},
		}
		_, _ = polAllow.AuthorizeHostPort(host, port)
	})
}
