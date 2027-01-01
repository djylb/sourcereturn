//go:build linux && !android

package netown

import (
	"errors"
	"testing"
)

func TestListings(t *testing.T) {
	ctx := WithListings(t.Context())
	l, _ := ctx.Value(listingsKey{}).(*listings)
	calls := 0
	var result error
	run := func(name string, args ...string) {
		t.Helper()
		if _, err := l.run("", name, args, func() (string, error) { calls++; return name, result }); !errors.Is(err, result) {
			t.Fatal(err)
		}
	}
	list := func(want int) {
		t.Helper()
		calls = 0
		for range 3 {
			run("nft", "list", "ruleset")
			run("ip6tables-save")
		}
		if calls != want {
			t.Fatalf("%d listings ran, want %d", calls, want)
		}
	}
	list(2)
	list(0)
	run("nft", "-c", "-f", "-")
	run("iptables-restore", "--test", "--noflush")
	run("iptables-save", "--version")
	list(0)
	run("nft", "-f", "-")
	list(2)
	result = ErrTemporary // a failed change can be half done
	run("iptables-restore", "--noflush")
	list(6) // and a failed listing is no answer
	result = nil
	list(2)
	ForgetListings(ctx)
	list(2)
	ForgetListings(t.Context()) // outside of a turn

	// A listing that a change overtook is not kept.
	ForgetListings(ctx)
	if _, err := l.run("", "nft", []string{"list"}, func() (string, error) { ForgetListings(ctx); return "", nil }); err != nil {
		t.Fatal(err)
	}
	if len(l.texts) != 0 {
		t.Fatal(l.texts)
	}
}
