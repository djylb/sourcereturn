# sourcereturn

Give a local or directly connected TCP or UDP backend the authorized client's IPv4 or IPv6 address without adding a protocol header. Linux chooses the TCP source port. UDP preserves the client port. Both transports and both families can share one dialer, routing table, priority and mark bit. Each flow requires native client and backend addresses of the same family.

## Use a backend on the LAN

Run the dialer on the Linux gateway the backend uses to reach the client. Both directions must traverse that gateway. Choose the interface that owns the connected route, such as the bridge master. A forwarded endpoint can also serve ordinary traffic and port forwards. Keep each active transport tuple unique across proxying, forwarding and address translation. Two packets with identical addresses, ports and protocol on the same link cannot identify different conversations.

```go
cfg := sourcereturn.Config{
    StateDir: stateDir,
    AllowSource: allow,
    Forwarded: sourcereturn.Forwarded{
        Interface: lanInterface,
        TCP: tcpEndpoints,
        UDP: udpEndpoints,
    },
}
d, err := sourcereturn.Open(ctx, cfg)
if err != nil {
    return err
}
defer d.Close()
```

Use the same `DialContext` and `DialUDP` calls as for local services. Supply one concrete destination per forwarded UDP flow. The socket is connected, so the server must respond from exactly that address and port. The server can send first once the flow exists. Close the flow before reusing its client binding. `SetUDP` updates only the dedicated local list. The forwarded list and LAN interface are fixed for the dialer's lifetime. Both families and local endpoints can share that dialer.

- Authenticate and authorize the visitor, destination and protocol before dialing. Reject private, trusted and on-link visitor addresses in your policy. The dialer checks assigned addresses, interface prefixes and direct routes. Use native, unzoned endpoints. Test each family with a real exchange. Route inspection cannot verify the remote gateway, firewall or server. A successful UDP dial alone proves no connectivity.
- Forwarded sockets use a device binding and the reserved mark bit. An early prerouting rule checks the interface, endpoint, transparent socket and its mark before marking a reply. Only packets arriving on that interface use the LAN policy rule. No persistent connection mark, port reservation on the server or per-flow firewall update is needed. UDP continues after connection tracking expires.
- Identity NAT bindings protect these packets before ordinary redirect and masquerade chains. The plan rejects earlier or equal NAT priorities and mark conflicts it cannot safely exclude. Keep policy routing to the backend direct. Other chains still run. Verify transparent interception, filtering, offload and return routing on the actual gateway. Preserve the private table across reloads. External replacement or mark changes can interrupt delivery before the monitor reacts.
- The gateway needs socket matching, connection tracking, address translation and policy routing for each enabled family. Strict IPv4 reverse path filtering can remain enabled when the reverse lookup selects the receiving interface. The loopback requirement applies only to local targets.
- The LAN path captures replies only while the matching socket exists. Late packets after close or process death follow ordinary network policy and can reach the client directly. Use this mode only where that is acceptable. On restart, use the same state directory and namespace for recovery. No dedicated UDP guard is installed for LAN endpoints.

## Start a local TCP service

Authenticate the client and authorize access to the specific backend before dialing. Reserve a local address and port exclusively for these connections. Keep ordinary traffic, including connections translated by a gateway, on other endpoints. For containers, the dialer and the listener must share the same network namespace. A shared bridge or a published port is insufficient.

```go
func serve(ctx context.Context, stateDir string, backend netip.AddrPort,
    client netip.Addr, allow func(netip.Addr) bool, otherMarks uint32,
    exchange func(net.Conn) error) (err error) {
    cfg := sourcereturn.Config{
        StateDir: stateDir,
        DedicatedTCP: []netip.AddrPort{backend},
        AllowSource: allow,
        Reserved: sourcereturn.Reservations{MarkMask: otherMarks},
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

Normally open one dialer for the lifetime of the service and share it across connections. Keep the dialer if cleanup fails so you can retry shutdown. Never share a backend connection between clients.

## Serve local UDP

Use `Config.DedicatedUDP` for concrete local addresses and ports. You can leave `DedicatedTCP` empty for UDP alone. A fixed listener, a wildcard listener and a dual-stack listener all work. List a concrete endpoint for each family you intend to use. **Reserve the entire UDP port across all addresses of that family in the namespace.** Replies from any of those addresses may reach the flow. Keep unrelated services, port forwarding and outbound clients off those ports, including during ephemeral port allocation. Use a separate namespace if this conflicts with other traffic.

### Keep late replies local

A datagram server can keep sending after a flow closes. When you enable UDP, the dialer installs and monitors its own nftables table, `inet sourcereturn_udp_guard`. It drops traffic leaving over non-loopback interfaces from local addresses on the dedicated UDP source ports, along with related ICMP errors. Forwarded traffic from other machines passes through. Firewall managers can read `report.Resources.UDPGuardTable` from `Preview` and preserve that table during reloads. External deletion leaves a gap until the next successful repair.

Call `d.SetUDP(ctx, targets)` with the complete new list to change endpoints while running. A single nft transaction replaces the active marking rules and the guard. Flows using a removed endpoint close. Other flows continue. Pass `nil` to revoke every UDP flow. Keep previously enabled ports dedicated, as the guard retains them for late replies.

The guard survives revocation, `Close` and process crashes. The next start verifies and adopts the journaled table. A foreign table with the same name returns `ErrOwnerConflict`. After a reboot the guard is absent until the next start.

When disabling the feature or uninstalling, stop the dialer and call `sourcereturn.RemoveUDPGuard(ctx, stateDir)` in the same namespace once the backends have stopped sending. This call also recovers interrupted routing cleanup.

### Drive a flow

Authenticate the visitor, including the observed source port, before creating state. Apply per-client and total limits before dialing. Supply only the endpoints authorized for this flow.

```go
flow, err := d.DialUDP(ctx, visitor, primary, secondary)
if err != nil {
    return err
}
defer flow.Close()
if err := flow.SetDeadline(deadline); err != nil {
    return err
}
if _, err := flow.Write(request); err != nil {
    return err
}
n, from, err := flow.ReadFrom(buffer)
```

- `UDPFlow` implements `net.Conn` and `net.PacketConn`. `Write` uses the first target and `WriteTo` accepts a `*net.UDPAddr` from the supplied list. `ReadFrom` reports the actual reply address. A server may send first on an existing flow. Only loopback deliveries from an address local at flow creation and a listed backend port are accepted. Reopen after address changes.
- Each visitor address and port gets one unconnected transparent socket. A duplicate or occupied binding returns `ErrPortInUse`. No port substitution occurs. Different visitor addresses can reuse the same port. Immediate reuse of identical visitor and backend endpoints can deliver a late reply to the new flow.
- The caller owns deadlines, idle expiry, admission limits and traffic budgets. Close each flow. Revocation closes affected flows. There is no per-flow worker, application packet queue or reassembly buffer. Budget one file descriptor, kernel socket buffers and the authorized endpoint and local address snapshots per flow. Kernel queues can drop packets under load.
- Replies use the dedicated source port in the local output hook. A wildcard backend may choose a different local address. No connection mark or live conntrack entry is needed for UDP. Normal kernel conntrack entries expire independently. No UDP session can be recovered after a crash.
- One write sends one datagram. Zero-length datagrams are valid. Linux handles fragmentation and reassembly. Small receive buffers discard the tail and return `io.ErrShortBuffer`. Oversize sends or path MTU restrictions can return `EMSGSIZE`. Linux may report asynchronous ICMP errors such as `ECONNREFUSED` on a subsequent operation. These can be rate limited and cannot always be attributed to a particular write. ICMP matching covers the standard IP headers produced by these sockets.

## Choose resources

Leave any of `Config.Table`, `Priority` and `MarkBit` zero to choose it automatically. Read the actual allocation from `d.Resources()`. The journal remembers the last choice across restarts. Each automatic field is reused while available. Explicit values are checked and never silently changed.

| Field | Accepted explicit values | Selection checks |
| --- | --- | --- |
| Table | 1 through 4294967295 except 252 through 255 | No routes, references from policy rules, routing table aliases or matching private nftables table |
| Priority | 1 through 32765 | Free after the local rule and before main or an earlier rule that could intercept the reply |
| MarkBit | One power of two, including the high bit | Disjoint from packet and connection mark usage in policy rules, nftables, loaded legacy firewall tables and tracked flows |

The checks cover both families even for a single-family service. Set `Reserved.Tables`, `Reserved.Priorities` and `Reserved.MarkMask` for other owners, including programs that set socket marks dynamically. Pass the union of all bits they read or write. For example, bit number two has value `4`. A full-width mark copy or an unreadable mask can rule out every bit. Isolate the service in its own namespace if you cannot establish exclusive use.

## Preview and diagnose

`cfg.Validate()` checks static configuration without invoking callbacks. Supply an explicit `AllowSource` policy and at least one target. You can omit the directory until opening. The default `InterfaceAddrs` is `sourcereturn.SystemInterfaceAddrs`. A custom enumerator must return every assigned address or an error. Both callbacks must be concurrency-safe and return promptly.

```go
report, err := sourcereturn.Preview(ctx, cfg, clients...)
if err != nil {
    var check *sourcereturn.CheckError
    if errors.As(err, &check) {
        log.Print(check.Reason, " ", check.Object)
    }
}
```

Preview reads the current state without claiming the namespace, creating files, installing objects, recovering a journal or connecting to the backend. It returns a report even when checks fail. Inspect `report.Shared` for common blockers and `report.Families` for each IP version and its `Targets`. Each target includes its protocol, address, sampled source and error. Check all three levels for a given endpoint. Pass representative authorized client addresses to test ordinary TCP and UDP reply routes. A zero source means the family had no sample. In that case only the presence of a unicast route can be checked. A visitor port is tested at bind time. Check `report.Cleanup` before acting on `report.Resources`. The allocation is advisory. Only `Open` takes both locks, recovers an interrupted owner, rechecks availability, installs objects and verifies ownership.

Use `errors.Is` with these codes on the returned error or an individual result. Use `errors.As` for the object behind a failure.

| Code | What to check |
| --- | --- |
| ErrToolMissing, ErrPermissionDenied | Tool installation, trusted search path and process capabilities |
| ErrStrictRPF | Strict IPv4 reverse path filtering on loopback |
| ErrNotLocal, ErrTargetConflict | Listener assignment in this namespace and overlapping destination NAT |
| ErrPortInUse | Exact UDP visitor binding |
| ErrNoRoute | Ordinary unicast return path or the installed marked route |
| ErrTableInUse, ErrPriorityInUse, ErrMarkInUse | Reported reservation, rule, table or connection mark |
| ErrOwnerConflict, ErrCleanupRequired | Live owner, foreign table or recorded state requiring recovery |
| ErrCheckFailed | Underlying system or inspection error |

Invalid configuration matches `ErrInvalid`, ownership conflicts match `ErrConflict`, denied dials match `ErrDenied` and closed dialers match `net.ErrClosed`. Preview, opening and recovery on unsupported systems match `errors.ErrUnsupported`.

## Operation and cleanup

- `DialContext` and `DialUDP` check authorization and current interface addresses on each call. For local backends they use netlink to verify both reply routes from the listener address to this client. The ordinary route must be unicast. The marked route must deliver locally on loopback through the allocated table. Close each connection when finished.
- The monitor verifies ownership every second by default. Set `CheckInterval` to change the interval. It restores missing owned objects. A conflict stops new dials and aborts active connections. The private postrouting chain drops TCP traffic from dedicated endpoints leaving through a non-loopback interface while installed. External firewall replacement can remove this protection before the next check.
- Wait on `d.Done()` for shutdown and the cleanup attempt. `d.Err()` reports the stop cause and any cleanup error. `d.CleanupErr()` isolates the cleanup result. `d.Close()` stops pending and live connections, then removes verified routing and marking objects and clears only the owned mark bit. Resolve conflicts or let ambiguous marks expire and retry `Close`.
- `InspectCleanup(stateDir)` reads the journal without taking a lock. `Pending` includes both a live owner and interrupted work. `Objects` lists recorded or pending objects and `Marks` indicates possible tracked flows. After successful cleanup the journal retains preferred numbers and any UDP guard. The retained guard appears in `Resources.UDPGuardTable` and does not imply pending cleanup. The lock file stays in place.
- Call `Recover(ctx, stateDir)` in the original namespace for standalone recovery. It preserves the UDP guard. Opening already includes recovery. A missing journal succeeds on Linux. Use the same trusted, private absolute directory on persistent storage with durable atomic rename and advisory locking.

## Linux requirements

Keep all process threads in the dialer's network namespace. Install full `ip`, `nft`, `conntrack` and the readers for any loaded legacy firewall tables. The process and its tools need permission to manage policy routing and netfilter in that namespace. The kernel must support transparent sockets, socket marks, connection tracking, nftables output route and postrouting filter hooks. For local IPv4 targets, allow asymmetric loopback traffic. If the host rejects ordinary routes sourced from loopback, choose another dedicated local address. The library leaves global sysctls unchanged.

## Tests

Run `go test -race ./...` for the portable suite. Set `SOURCERETURN_NETNS=1` on a capable Linux test system to include isolated network tests. They create fresh backend, client and forwarding test namespaces and cover dual-stack local and forwarded TCP and UDP, server-first delivery, connection tracking expiry, ordinary DNAT, resource conflicts and reuse, fragmentation, ICMP, firewall reloads, revocation and crash recovery. The tests also need `unshare`, `nsenter`, `nstat` and enough descriptors for 2,048 concurrent flows. Add `SOURCERETURN_BENCH=1` and run `go test -v -count=1 -run ^TestNetworkNamespace$` with both variables set to compare plain and transparent UDP backend round trips. The test counts payload bytes in both directions and excludes flow setup.
