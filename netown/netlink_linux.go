//go:build linux && !android

package netown

import (
	"context"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// OpenNetlink connects with the deadline of ctx, at most CommandTimeout away.
func OpenNetlink(ctx context.Context, proto int) (*netlink.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, err := netlink.Dial(proto, nil)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(CommandTimeout)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if err = c.SetDeadline(deadline); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// Exchange sends one request on a new socket and returns the complete answer.
func Exchange(ctx context.Context, proto int, m netlink.Message) ([]netlink.Message, error) {
	c, err := OpenNetlink(ctx, proto)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	replies, err := c.Execute(m)
	if err != nil {
		return nil, err
	}
	for _, r := range replies {
		if r.Header.Flags&netlink.DumpInterrupted != 0 {
			return nil, unix.EINTR
		}
	}
	return replies, nil
}

// FamilyID returns AF_INET6 or AF_INET.
func FamilyID(v6 bool) byte {
	if v6 {
		return unix.AF_INET6
	}
	return unix.AF_INET
}

// FamilyArg returns the option of ip that selects the family.
func FamilyArg(v6 bool) string {
	if v6 {
		return "-6"
	}
	return "-4"
}
