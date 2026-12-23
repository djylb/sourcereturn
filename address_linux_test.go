//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/djylb/sourcereturn/netown"
)

func findAddress(ctx context.Context, t *testing.T, p netip.Prefix) *netown.Address {
	t.Helper()
	all, err := netown.Addresses(ctx, p.Addr().Is6())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(a netown.Address) bool { return a.Prefix == p })
	if i < 0 {
		return nil
	}
	return &all[i]
}

// testAddresses adds and deletes addresses and keeps those of others.
func testAddresses(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	run := namespaceRunner(ctx, t)
	run("ip", "link", "add", "name", "own0", "type", "dummy")
	run("ip", "link", "set", "own0", "up")
	link, err := net.InterfaceByName("own0")
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"192.0.2.1/24", "2001:db8::1/64"} {
		p := netip.MustParsePrefix(text)
		if err = netown.AddAddress(ctx, link.Index, p); err != nil {
			t.Fatal(err)
		}
		a := findAddress(ctx, t, p)
		if a == nil || a.Index != link.Index || !a.Permanent() || a.Duplicate() {
			t.Fatal(p, a)
		}
		if err = netown.AddAddress(ctx, link.Index, p); !errors.Is(err, unix.EEXIST) {
			t.Fatal(p, err)
		}
		if err = netown.DeleteAddress(ctx, *a); err != nil || findAddress(ctx, t, p) != nil {
			t.Fatal(p, err)
		}
		if err = netown.DeleteAddress(ctx, *a); err != nil {
			t.Fatal("already gone", err)
		}
		// The same address again is another one. The kernel's time stamp
		// has steps of ten milliseconds.
		time.Sleep(50 * time.Millisecond)
		run("ip", "addr", "add", text, "dev", "own0")
		if err = netown.DeleteAddress(ctx, *a); !errors.Is(err, netown.ErrOwnerConflict) || findAddress(ctx, t, p) == nil {
			t.Fatal("removed the address of somebody else", err)
		}
		run("ip", "addr", "del", text, "dev", "own0")
	}
	first, second := netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("192.0.2.2/24")
	for _, p := range []netip.Prefix{first, second} {
		if err = netown.AddAddress(ctx, link.Index, p); err != nil {
			t.Fatal(err)
		}
	}
	// Without promotion the second address would vanish with the first.
	run("sysctl", "-qw", "net.ipv4.conf.all.promote_secondaries=0", "net.ipv4.conf.own0.promote_secondaries=0")
	if err = netown.DeleteAddress(ctx, *findAddress(ctx, t, first)); !errors.Is(err, netown.ErrOwnerConflict) || findAddress(ctx, t, second) == nil {
		t.Fatal(err)
	}
	run("sysctl", "-qw", "net.ipv4.conf.own0.promote_secondaries=1")
	if err = netown.DeleteAddress(ctx, *findAddress(ctx, t, first)); err != nil || findAddress(ctx, t, second) == nil {
		t.Fatal(err)
	}
}
