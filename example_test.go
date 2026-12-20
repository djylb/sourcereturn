package sourcereturn_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/djylb/sourcereturn"
)

func ExampleOpen() {
	// Supply the authenticated client and the administrator's local reservation.
	connect := func(ctx context.Context, r sourcereturn.Config, client netip.Addr, target netip.AddrPort) (err error) {
		d, err := sourcereturn.Open(ctx, r)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, d.Close()) }() //nolint:contextcheck // Closing the reservation must also work after caller cancellation.
		c, err := d.DialContext(ctx, client, target)
		if err != nil {
			return err
		}
		// Exchange application data over c.
		return c.Close()
	}
	// An empty reservation fails before any host setup.
	err := connect(context.Background(), sourcereturn.Config{}, netip.Addr{}, netip.AddrPort{})
	fmt.Println(err != nil)
	// Output: true
}

func ExampleConfig_Validate() {
	dir, err := filepath.Abs("return-state")
	if err != nil {
		panic(err)
	}
	client := netip.MustParseAddr("2001:db8::2")
	r := sourcereturn.Config{
		StateDir: dir, Reserved: sourcereturn.Reservations{MarkMask: 4},
		DedicatedTCP: []netip.AddrPort{netip.MustParseAddrPort("[::1]:8080")},
		AllowSource:  func(addr netip.Addr) bool { return addr == client },
	}
	fmt.Println(r.Validate())
	fmt.Println(errors.Is((sourcereturn.Config{}).Validate(), sourcereturn.ErrInvalid))
	// Output:
	// <nil>
	// true
}

func ExampleDialer_Err() {
	var d sourcereturn.Dialer
	fmt.Println(errors.Is(d.Err(), net.ErrClosed), d.Close())
	// Output: true <nil>
}

func ExampleRecover() {
	dir, err := os.MkdirTemp("", "return-state-")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	// Check for a previous owner's journal even if this run has no backends.
	err = sourcereturn.Recover(context.Background(), dir)
	fmt.Println(err == nil || errors.Is(err, errors.ErrUnsupported))
	// Output: true
}
