package sourcereturn_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/djylb/sourcereturn"
)

// open runs once, when the service starts.
func open(ctx context.Context, stateDir string, backend netip.AddrPort) (*sourcereturn.Dialer, error) {
	d, err := sourcereturn.Open(ctx, sourcereturn.Config{
		StateDir:     stateDir, // private and persistent
		DedicatedTCP: []netip.AddrPort{backend},
		AllowSource:  func(a netip.Addr) bool { return a.IsGlobalUnicast() && !a.IsPrivate() },
	})
	if err != nil {
		return nil, fmt.Errorf("prepare transparent dialing: %w", err)
	}
	return d, nil
}

// forward runs for each visitor, after its authentication.
func forward(ctx context.Context, d *sourcereturn.Dialer, visitor net.Conn, backend netip.AddrPort) error {
	from, err := netip.ParseAddrPort(visitor.RemoteAddr().String())
	if err != nil {
		return fmt.Errorf("address of the visitor: %w", err)
	}
	c, err := d.DialContext(ctx, from.Addr().Unmap(), backend)
	if err != nil {
		return fmt.Errorf("dial %s as %s: %w", backend, from.Addr(), err)
	}
	defer func() { _ = c.Close() }()
	go func() { _, _ = io.Copy(c, visitor) }()
	if _, err = io.Copy(visitor, c); err != nil {
		return fmt.Errorf("answer the visitor: %w", err)
	}
	return nil
}

func Example() {
	serve := func(visitors net.Listener, stateDir string, backend netip.AddrPort) error {
		ctx := context.Background()
		d, err := open(ctx, stateDir, backend)
		if err != nil {
			return err
		}
		for {
			visitor, err := visitors.Accept()
			if err != nil {
				return errors.Join(err, d.Close())
			}
			go func() {
				defer func() { _ = visitor.Close() }()
				if err := forward(ctx, d, visitor, backend); err != nil {
					fmt.Println(err)
				}
			}()
		}
	}
	// An invalid configuration fails before any change to the host. Systems other
	// than Linux refuse every configuration.
	err := serve(nil, "", netip.AddrPort{})
	fmt.Println(errors.Is(err, sourcereturn.ErrInvalid) || errors.Is(err, errors.ErrUnsupported))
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
