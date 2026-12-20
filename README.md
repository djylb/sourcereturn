# sourcereturn

Dial a dedicated local TCP backend with the authorized client's IPv4 or IPv6 address as its peer. The kernel selects the source port. One dialer can serve both families. Each connection uses its client's native address family.

## Use

The caller authenticates the client, authorizes the connection, and supplies an address policy. Reserve a local TCP endpoint exclusively for this traffic. Ordinary traffic, including traffic translated by a gateway, must use a different backend endpoint.

```go
func serve(ctx context.Context, stateDir string, backend netip.AddrPort,
    client netip.Addr, allow func(netip.Addr) bool,
    exchange func(net.Conn) error) (err error) {
    cfg := sourcereturn.Config{
        StateDir: stateDir, DedicatedTargets: []netip.AddrPort{backend},
        Table: 10001, Priority: 200, MarkBit: 4, AllowSource: allow,
    }
    d, err := sourcereturn.Open(ctx, cfg)
    if err != nil {
        return err
    }
    defer func() { err = errors.Join(err, d.Close()) }()
    c, err := d.DialContext(ctx, client, backend)
    if err != nil {
        return err
    }
    defer func() { err = errors.Join(err, c.Close()) }()
    return exchange(c)
}
```

Normally open one dialer for the lifetime of the service and share it across connections. Keep the dialer if cleanup fails so that shutdown can retry.

## API

- `Config.Validate() error` checks the static configuration without calling either callback or inspecting the host. You may leave `StateDir` empty until `Open`, which requires a trusted absolute directory. Supply an explicit `AllowSource` policy, dedicated targets, one reserved mark bit, a private routing table (1 to 2^32-1, excluding 252 to 255) and a priority before the main table (1 to 32765). An empty configuration denies operation. `InterfaceAddrs` optionally supplies complete local address enumeration. The callback and `AllowSource` must be concurrency-safe and return promptly.
- `Open(ctx, cfg Config) (*Dialer, error)` claims the network namespace and state directory, recovers previous work, checks conflicts, installs private routing and firewall objects, and verifies readback. The context bounds startup. The caller owns the resulting dialer until close.
- `(*Dialer).DialContext(ctx, source, target) (net.Conn, error)` verifies authorization, current interface addresses, the dedicated target, and both reply routes. Enumeration errors fail the dial. Close each returned connection when finished.
- `(*Dialer).Done() <-chan struct{}` is closed once the dialer stops and its cleanup attempt finishes. `(*Dialer).Err() error` returns nil while available, then the conflict cause (joined with any cleanup failure) or `net.ErrClosed` after Close. The monitor checks ownership every second by default. Set `CheckInterval` to change the interval. Missing owned objects are restored and logged. A conflict stops admissions and terminates existing sockets.
- `(*Dialer).Close() error` stops pending and active connections and removes verified owned objects and connection marks. An incomplete cleanup retains a journal. Correct the reported conflict or let ambiguous marks expire, then retry.
- `Recover(ctx, stateDir) error` cleans a crashed owner in the original namespace. Call it at startup before `Open`, and also when the feature has been disabled. It is idempotent: a missing journal succeeds on Linux.
- `SystemInterfaceAddrs() ([]netip.Addr, error)` is the default for `Config.InterfaceAddrs` and enumerates assigned addresses, with an error for an incomplete result.

Use `errors.Is` with `ErrDenied` for admission policy, `ErrConflict` for ownership conflicts, `ErrInvalid` for invalid configuration or unreadable host and journal state and `net.ErrClosed` for a closed dialer. Open and recovery on other operating systems return `errors.ErrUnsupported`.

## Linux requirements

Start the process inside the network namespace that contains its dedicated listeners and keep all its threads there throughout the reservation. The host must permit transparent TCP sockets, packet marks, policy routing, conntrack and an nftables output route hook. Install the `ip`, `nft` and `conntrack` commands and the legacy firewall readers for any loaded legacy tables. Use a trusted executable search path. The unmarked route from the backend address to the client must reach the external network. A host that rejects routes sourced from IPv4 loopback needs a dedicated listener on another local address. For IPv4, loopback reverse path filtering must allow asymmetric traffic. The state directory must support durable atomic rename and advisory locking and must be accessible only to trusted administrators. Successful cleanup removes the journal and releases the namespace and directory claims. The lock file stays in place so future users lock the same inode.

## Tests

Run `go test -race ./...` for the portable suite. On a capable Linux host, set `SOURCERETURN_NETNS=1` to include the privileged integration test. It creates fresh backend and client network namespaces and exercises ordinary DNAT and transparent TCP simultaneously, followed by shutdown and process-crash recovery.
