package sourcereturn

import (
	"fmt"
	"io/fs"
	"net"
	"net/netip"
)

// InterfaceAddrs returns all addresses assigned to the local network interfaces.
// An unrecognizable entry invalidates the entire result.
func InterfaceAddrs() ([]netip.Addr, error) {
	entries, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	return interfaceAddresses(entries)
}

func interfaceAddresses(entries []net.Addr) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(entries))
	for _, entry := range entries {
		if entry == nil {
			return nil, fmt.Errorf("%w: missing interface address", fs.ErrInvalid)
		}
		p, err := netip.ParsePrefix(entry.String())
		if err != nil {
			return nil, fmt.Errorf("interface address: %w", err)
		}
		out = append(out, p.Addr().Unmap())
	}
	return out, nil
}
