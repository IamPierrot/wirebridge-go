package wirebridge

import "github.com/IamPierrot/wirebridge-go/internal/registry"

// Register copies a protocol's descriptors and retains its callbacks. Call it
// from init, checking the returned error rather than panicking in the host.
// Registration closes when Wireshark starts registering protocols.
func Register(spec ProtocolSpec) error {
	return registry.Register(spec)
}
