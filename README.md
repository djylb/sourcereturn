# sourcereturn

**Lets a server behind your Go proxy see the real address of the visitor, without any change to that server.**

Behind a proxy every connection seems to come from the proxy. Logs, bans and access lists of the server then all show one address. The usual cures are an HTTP header or a protocol prefix, and both need a server that reads them. sourcereturn opens the connection to the server with the address of the visitor as its source, and makes sure that the answers come back to your program.

Use it when:

- a game, mail or SSH server on the same Linux machine should log and ban the players and clients behind your tunnel;
- the server is a device on the LAN behind your Linux gateway, and you cannot change its software;
- the protocol is UDP, or a TCP protocol without room for a header.

It is not for a server that understands `X-Forwarded-For` or the PROXY protocol: use those, they need no privileges and no firewall rules. It runs on Linux only, and does not work if the server answers past your machine.

What sets it apart from a script with transparent sockets and firewall rules:

- It picks a routing table, rule priority and mark bit that nobody uses, and never deletes rules that are not its own.
- It writes down what it is about to change, so the next start cleans up after a crash.
- It notices when a firewall reload removed its rules, and puts them back.
- TCP and UDP, IPv4 and IPv6, servers on the machine and on the LAN use the same calls.
- `Preview` tells what would stand in the way, without changing anything.

```sh
go get github.com/djylb/sourcereturn
```

Requires Go 1.27.

## Example

Open one dialer when the service starts:

```go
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
```

Then dial for each visitor, after you have authenticated them:

```go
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
```

For UDP list the endpoint in `DedicatedUDP` and call `DialUDP`, which keeps the port of the visitor too. For a server on the LAN use `Forwarded` with the interface it is on.

## Good to know

- `DedicatedTCP` and `DedicatedUDP` endpoints must carry nothing but these connections. Give the server an extra address or port for them. A `Forwarded` endpoint may serve other clients as well.
- A container must share the network namespace of the dialer. A published port is not enough.
- Visitor and server need the same address family.
- The process needs `CAP_NET_ADMIN`, and `nft` for servers on the same machine.
- Close the dialer at the end, and call `RemoveUDPGuard` when you uninstall: the rule that holds back late UDP answers stays on purpose.

The [package documentation](https://pkg.go.dev/github.com/djylb/sourcereturn) covers LAN gateways, late packets and the requirements in detail. Package [`netown`](https://pkg.go.dev/github.com/djylb/sourcereturn/netown) helps a program that keeps routing and firewall objects of its own in the same careful way.

## License

[Apache-2.0](LICENSE)
