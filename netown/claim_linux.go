//go:build linux && !android

package netown

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// Claim takes the abstract socket name (with a leading @) in this network
// namespace. The kernel releases it when the process ends in any way. The
// claim fails with ErrOwnerConflict while another process holds it. Any
// local user can take a name, so a claim orders programs that cooperate.
func Claim(ctx context.Context, name string) (net.Listener, error) {
	if err := validClaim(name); err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "unix", name)
	if errors.Is(err, unix.EADDRINUSE) {
		return nil, &CheckError{Reason: ErrOwnerConflict, Object: "network namespace", Err: errors.Join(ErrConflict, err)}
	}
	if err != nil {
		return nil, Diagnostic("namespace claim", err)
	}
	return l, nil
}

// validClaim keeps a claim from becoming a file or a random name.
func validClaim(name string) error {
	const longest = 107 // sun_path without the leading null
	if len(name) < 2 || len(name) > longest || name[0] != '@' || strings.ContainsAny(name, " \t\r\n") {
		return fmt.Errorf("%w: socket name %q", ErrInvalid, name)
	}
	return nil
}

// Claimed reads the socket listing of the namespace, without binding or
// connecting. Only [Claim] establishes exclusive ownership.
func Claimed(name string) (bool, error) {
	if err := validClaim(name); err != nil {
		return false, err
	}
	names, err := claims()
	return slices.Contains(names, name), err
}

// claims lists the names of all abstract sockets in the namespace.
func claims() ([]string, error) {
	b, err := os.ReadFile("/proc/net/unix")
	if err != nil {
		return nil, Diagnostic("namespace claim", err)
	}
	var names []string
	for line := range strings.Lines(string(b)) {
		if i := strings.LastIndex(line, " @"); i >= 0 {
			names = append(names, strings.TrimSpace(line[i+1:]))
		}
	}
	return names, nil
}
