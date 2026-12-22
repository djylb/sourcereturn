//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func testReload(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	run := namespaceRunner(ctx, t)
	setupLAN(ctx, t, run)
	cfg := lanConfig(t.TempDir())
	d, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	name := (&ipSourceObjects{cfg: d.cfg}).name()
	// The periodic interval is one hour. Observe actual repair through
	// kernel events, with no polling and no wall clock delay in the test.
	events, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{Groups: 1 << (unix.NFNLGRP_NFTABLES - 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, events, nil)
	deadline, _ := ctx.Deadline()
	if err = events.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"flush", tableWord, "inet", name}, {"flush", "ruleset"}, {"delete", tableWord, "inet", name}} {
		run("nft", args...)
		waitCreation(t, events)
		if _, err = d.host.check(ctx); err != nil {
			t.Fatal(err)
		}
	}
	run("nft", "delete", tableWord, "inet", name)
	select {
	case <-d.Done():
		if !errors.Is(d.Err(), ErrReloadLimit) {
			t.Fatal(d.Err())
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func waitCreation(t *testing.T, events *netlink.Conn) {
	t.Helper()
	for {
		messages, err := events.Receive()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range messages {
			if m.Header.Type == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWTABLE {
				return
			}
		}
	}
}
