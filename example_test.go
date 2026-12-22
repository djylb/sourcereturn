package sourcereturn_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/djylb/sourcereturn"
)

func ExampleOpen() {
	// Supply the authenticated client and the administrator's local reservation.
	connect := func(r sourcereturn.Config, client netip.Addr, target netip.AddrPort) error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		d, err := sourcereturn.Open(ctx, r)
		if err != nil {
			return err
		}

		c, err := d.DialContext(ctx, client, target)
		if err != nil {
			return errors.Join(err, d.Close())
		}
		// Exchange application data over c.
		return errors.Join(c.Close(), d.Close())
	}
	// An empty reservation fails before any host setup.
	err := connect(sourcereturn.Config{}, netip.Addr{}, netip.AddrPort{})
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
