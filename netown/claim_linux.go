//go:build linux && !android

package netown

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
)

// Claim takes the abstract socket name (with a leading @) in this network
// namespace. The kernel releases it when the process ends in any way. The
// claim fails with ErrOwnerConflict while another process holds it.
func Claim(ctx context.Context, name string) (net.Listener, error) {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "unix", name)
	if err != nil {
		return nil, &CheckError{Reason: ErrOwnerConflict, Object: "network namespace", Err: errors.Join(ErrConflict, err)}
	}
	return l, nil
}

// Claimed reads the socket listing of the namespace, without binding or
// connecting. Only [Claim] establishes exclusive ownership.
func Claimed(name string) (bool, error) {
	b, err := os.ReadFile("/proc/net/unix")
	if err != nil {
		return false, Diagnostic("namespace claim", err)
	}
	for line := range strings.Lines(string(b)) {
		if strings.HasSuffix(strings.TrimSpace(line), " "+name) {
			return true, nil
		}
	}
	return false, nil
}
