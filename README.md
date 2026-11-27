# sourcereturn

Dial a dedicated local TCP backend with the authorized visitor's IPv4 or IPv6 address as its peer. The kernel selects the source port. One reservation can serve both families. Each connection uses its visitor's native address family.

## Use

The caller authenticates the visitor, authorizes the connection, and supplies an address policy. Reserve a local TCP endpoint exclusively for this traffic. Ordinary traffic, including traffic translated by a gateway, must use a different backend endpoint.

```go
func serve(ctx context.Context, stateDir string, backend netip.AddrPort,
    visitor netip.Addr, allow func(netip.Addr) bool,
    exchange func(net.Conn) error) (err error) {
    r := sourcereturn.Reservation{
        StateDir: stateDir, DedicatedTargets: []netip.AddrPort{backend},
        Table: 10001, Priority: 200, MarkBit: 4, AllowSource: allow,
    }
    d, err := sourcereturn.Open(ctx, r)
    if err != nil {
        return err
    }
    defer func() { err = errors.Join(err, d.Close()) }()
    c, err := d.DialContext(ctx, visitor, backend)
    if err != nil {
        return err
    }
    defer func() { err = errors.Join(err, c.Close()) }()
    return exchange(c)
}
```

Normally open one dialer for the lifetime of the service and share it across connections. Keep the dialer if cleanup fails so that shutdown can retry.

## API

- `Reservation.Validate() error` checks the static configuration. Supply a trusted absolute state directory, dedicated targets, one reserved mark bit, a private routing table and a priority before the main table. An empty reservation denies operation. `InterfaceAddrs` optionally supplies complete local address enumeration. The callback and `AllowSource` must be concurrency-safe and return promptly.
- `Open(ctx, reservation) (*Dialer, error)` claims the network namespace and state directory, recovers previous work, checks conflicts, installs private routing and firewall objects, and verifies readback. The context bounds startup. The caller owns the resulting dialer until close.
- `(*Dialer).DialContext(ctx, source, target) (net.Conn, error)` verifies authorization, current interface addresses, the dedicated target, and both reply routes. Enumeration errors fail the dial. Close each returned connection when finished.
- `(*Dialer).Status() error` returns nil while available and the cause after withdrawal. The monitor checks ownership every second by default. Set `CheckInterval` to change the interval. Missing owned objects are restored and logged. A conflict stops admissions and terminates existing sockets.
- `(*Dialer).Close() error` stops pending and active connections and removes verified owned objects and connection marks. An incomplete cleanup retains a journal. Correct the reported conflict or let ambiguous marks expire, then retry.
- `Recover(ctx, stateDir) error` cleans a crashed owner in the original namespace. Call it on startup when reservations have been disabled. A missing journal succeeds on Linux.
- `InterfaceAddrs() ([]netip.Addr, error)` enumerates assigned addresses, with an error for an incomplete result.

Use `errors.Is` with `ErrDenied` for admission policy, `ErrConflict` for ownership conflicts, `fs.ErrInvalid` for invalid reservations and `net.ErrClosed` for a closed dialer. Open and recovery on other operating systems return `errors.ErrUnsupported`.

## Linux requirements

Start the process inside the network namespace that contains its dedicated listeners and keep all its threads there throughout the reservation. The host must permit transparent TCP sockets, packet marks, policy routing, conntrack and an nftables output route hook. Install the `ip`, `nft` and `conntrack` commands and the legacy firewall readers for any loaded legacy tables. Use a trusted executable search path. The unmarked route from the backend address to the visitor must reach the external network. A host that rejects routes sourced from IPv4 loopback needs a dedicated listener on another local address. For IPv4, loopback reverse path filtering must allow asymmetric traffic. The state directory must support durable atomic rename and advisory locking and must be accessible only to trusted administrators. Successful cleanup removes the journal and releases the namespace and directory claims. The lock file stays in place so future users lock the same inode.

## Tests

Run `go test -race ./...` for the portable suite. On a capable Linux host, set `SOURCERETURN_NETNS=1` to include the privileged integration test. It creates fresh backend and visitor network namespaces and exercises ordinary DNAT and transparent TCP simultaneously, followed by shutdown and process-crash recovery.
