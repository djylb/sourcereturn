# sourcereturn

Give a local or directly connected TCP or UDP backend the authorized client's IPv4 or IPv6 address without adding a protocol header. Linux chooses the TCP source port. UDP preserves the client port. Both transports and both families can share one dialer, routing table and priority. Each flow requires native client and backend addresses of the same family.

## Use a backend on the LAN

Run the dialer on the Linux gateway the backend uses to reach the client. Both directions must traverse that gateway. Choose the interface that owns the connected route, such as the bridge master. A forwarded endpoint can also serve ordinary traffic and port forwards. Keep each active transport tuple unique across proxying, forwarding and address translation. Two packets with identical addresses, ports and protocol on the same link cannot identify different conversations.

```go
cfg := sourcereturn.Config{
    StateDir: stateDir,
    AllowSource: allow,
    Forwarded: []sourcereturn.Forwarded{{
        Interface: lanInterface,
        TCP: tcpEndpoints,
        UDP: udpEndpoints,
    }},
}
d, err := sourcereturn.Open(ctx, cfg)
if err != nil {
    return err
}
defer d.Close()
```

Use the same `DialContext` and `DialUDP` calls as for local services. Supply one concrete destination per forwarded UDP flow. The server must respond from exactly that address and port. The unconnected UDP socket checks every peer. Native rules verify the live socket and flow key before reselecting the original UDP listener after interception. The server can send first once the flow exists. Close the flow before reusing its client binding. Call `d.SetTargets(ctx, sourcereturn.Targets{...})` with the complete current authorization list. After validation, omitted entries lose access immediately, even if adding another endpoint fails. On failure, retry with the complete desired list. A newer concurrent update supersedes any unpublished additions and the older call can return `context.Canceled`. You can add endpoints or a new LAN interface to an existing LAN plan. A local plan can also grow its local reservations. Switching a single mode to mixed routing requires reopening. Removed TCP and LAN reservations stay allocated until shutdown. Revoked addresses and interfaces need not remain available. Moving a reserved protocol, address and port to another LAN returns `ErrTargetConflict` even after withdrawal. Close and reopen the dialer to move it. A dial runs outside the admission lock. Withdrawal cancels pending dials for revoked targets and rechecks authorization before publishing a socket. Unchanged connections continue.

- Authenticate visitors and authorize each destination and protocol. Exclude local, trusted and on-link visitor addresses in your policy. The dialer also checks address assignments, interface prefixes and direct routes. Both addresses must be native and unzoned.
- Use `d.CheckReturn(ctx, sourcereturn.Probe{Protocol: "udp", Visitor: source, Target: target, Exchange: exchange})` with a deadline and an authorized test source. Supply a safe application challenge and verify its reply in the callback. The callback runs on a new flow without the admission lock. Honor its context. Return `ErrNoReply` for a failed proof, including an invalid response. A response timeout following a write, an explicit `ErrNoReply` or a claimed success without a response fences new dials to that protocol and endpoint until a successful check or withdrawal. A local bind, setup or cancellation error alone leaves admission unchanged. The application schedules checks, reports failures and applies its configured fallback before sending any business data. An open socket or route check alone cannot prove delivery.
- Each LAN socket is transparent, device-bound and given an exclusive mark. Native rules create early identity translations and restore the tag from the socket after software that overwrites the full packet mark. An interface-specific policy rule selects local delivery. With the alternative backend the first jump in each required mangle and nat hook protects matching packets before other rules in that table. Other traffic continues down the original chain. Never share the socket tag. Keep the ordinary route to the target direct.
- Each LAN flow adds one kernel set element and a matching in-memory entry. Both writers update members directly over netlink. Withdrawal batches the changes. Native replacements are atomic within a kernel datagram. The alternative writer receives individual acknowledgments. TCP close states without a readable mark also require an exact tuple and a transparent socket. UDP replies without the matching socket and forwarded traffic back into a reserved tuple are dropped. Existing destination translations are excluded. Related ICMP errors use the socket lookup. No persistent connection mark is required for LAN flows.
- Keep the dialer open for late replies. Closing one flow keeps its exact key for 120 seconds for UDP or 180 seconds for TCP. A direct connection with the same tuple can be dropped during this window. Reusing a tuple cannot distinguish a late packet from a new one. Closing the dialer removes LAN rules and sets immediately. **A late UDP datagram can then leave the WAN with the device's private source address.** A firewall flush interrupts protection until repair. Late traffic after removal, reuse of identical tuples, offload that bypasses filtering, or another gateway can defeat isolation. Use a separate network when these risks are unacceptable.
- Live keys expire ten minutes after insertion or renewal. A batch refresh roughly every minute also restores lost members, preserving the original deadlines of closed flows. Under normal scheduling this gives about nine minutes of margin for pauses. A longer stall can lose protection. After a crash without recovery the keys expire on their own. Rules and routing reservations remain until recovery. Keep the private marks reserved.
- Strict IPv4 reverse path filtering can remain enabled for LAN-only use if the reverse lookup selects the receiving interface. Mixed use reserves a second mark (`LANMark`) and also requires the local service settings below.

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

Call `d.SetTargets(ctx, lists)` with the complete new lists to change endpoints while running. For a local UDP change one nft transaction replaces the marking rules and guard. Growing routing reservations can require separate steps. Flows using a removed endpoint close. Other flows continue. Pass empty UDP lists to revoke every UDP flow. Keep previously enabled ports dedicated, as the guard retains them for late replies.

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

Leave any of `Config.Table`, `Priority` and `MarkBit` zero to choose it automatically. Read the actual allocation from `d.Resources()`. The journal remembers the last choice across restarts. Each automatic field is reused while available. A fresh table search starts at 29100. A fresh mark is bit 29, 26 or 31, or else the lowest free one. Explicit values are checked and never silently changed.

| Field | Accepted explicit values | Selection checks |
| --- | --- | --- |
| Table | 1 through 4294967295 except 252 through 255 | No routes, references from policy rules, routing table aliases or matching private nftables table |
| Priority | 1 through 32765 | Free after the local rule and before main or an earlier rule that could intercept the reply |
| MarkBit | One power of two, including the high bit | Disjoint from packet and connection mark usage in policy rules, nftables, loaded legacy firewall tables and tracked flows |

For mixed plans, `LANMark` selects a distinct single bit for LAN sockets. Zero selects one automatically. Both marks remain reserved even if the last local UDP target is withdrawn. Local connection tracking is streamed at startup. Live checks request only the relevant marks from the kernel.

The checks cover both families even for a single-family service. Set `Reserved.Tables`, `Reserved.Priorities` and `Reserved.MarkMask` for other owners, including programs that set socket marks dynamically. Pass the union of all bits they read or write. For example, bit number two has value `4`. A dedicated local service requires a disjoint bit even for copies. LAN-only plans allow full-width copies and choose a distinct tag using observed constants, policy masks and explicit reservations. Declare any dynamic users the inspection cannot see. Isolate the service in its own namespace if you cannot establish exclusive use.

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
| ErrNoReply | Application challenge or reply failed for this endpoint |
| ErrReloadLimit | Another writer repeatedly removed or displaced an owned object |
| ErrTemporary | Retry after a temporary admission pause or a full LAN set. Use `d.PauseErr()` for the current pause and underlying cause. |
| ErrCheckFailed | Underlying system or inspection error |

Invalid configuration matches `ErrInvalid`, ownership conflicts match `ErrConflict`, denied dials match `ErrDenied` and closed dialers match `net.ErrClosed`. Preview, opening and recovery on unsupported systems match `errors.ErrUnsupported`.

## Operation and cleanup

- `DialContext` and `DialUDP` check authorization and current interface addresses on each call. For local backends they use netlink to verify both reply routes from the listener address to this client. The ordinary route must be unicast. The marked route must deliver locally on loopback through the allocated table. Close each connection when finished.
- `CheckInterval` defaults to one second. Periodic readback runs at least once per minute. The monitor listens for removed addresses, routes, policy rules and native firewall objects, rechecks after lost events and polls legacy and compatibility tables. It pauses new dials when an inspection fails temporarily or finds missing objects. It rechecks after about one second of quiet, waiting at most five seconds to merge changes. Repeated repairs increase the spacing up to five seconds. Temporary failures use bounded backoff. Each repair round that writes counts once, even if readback fails or the changes disappear. Lock contention before any write does not count. The limit is five such rounds per rolling minute. A sixth required round stops the dialer with `ErrReloadLimit`. The error identifies the affected objects. Kernel readback cannot reliably identify the other process. During the gap, packets can be lost or redirected and existing translations may outlive the repair. A conflict stops new dials and aborts active connections. The private postrouting chain drops TCP traffic from dedicated endpoints leaving through a non-loopback interface while installed. External firewall replacement can remove this protection before the next check.
- The dialer renews ten-minute LAN leases every minute independently of readback. If renewal fails it pauses admission and retries. New dials during a pause match `ErrTemporary` and retain the cause for `errors.Is`. The dialer logs a warning for a persistent pause. `d.PauseErr()` returns nil after recovery. Existing flows can lose protection if renewal itself cannot succeed before expiry.
- Wait on `d.Done()` for shutdown and the cleanup attempt. `d.Err()` reports the stop cause and any cleanup error. `d.CleanupErr()` isolates the cleanup result. `d.Close()` stops pending and live connections, then removes verified routing and marking objects and clears only the owned mark bit. Resolve conflicts or let ambiguous marks expire and retry `Close`. Routes and rules that another program placed under the same numbers stay and do not prevent the cleanup. The next start then chooses new numbers.
- `InspectCleanup(stateDir)` reads the journal without taking a lock. `Pending` includes both a live owner and interrupted work. `Objects` lists recorded or pending objects and `Marks` indicates possible tracked flows. After successful cleanup the journal retains preferred numbers and any UDP guard. The retained guard appears in `Resources.UDPGuardTable` and does not imply pending cleanup. The lock file stays in place.
- Call `Recover(ctx, stateDir)` in the original namespace for standalone recovery. It preserves the UDP guard. Opening already includes recovery. A missing journal succeeds on Linux. Use the same trusted, private absolute directory on persistent storage with durable atomic rename and advisory locking.

## Linux requirements

Keep all process threads in the dialer's network namespace. Routing and connection tracking use netlink directly. The process needs network administration permissions, policy routing, transparent sockets, connection tracking and NAT. The native writer needs `nft`, transparent proxy support for LAN UDP, socket matching, concatenated timeout sets, route and NAT hooks, and readers for any loaded legacy tables. Dedicated local endpoints require the native writer and local UDP also needs FIB matching.

LAN-only configurations can instead use the active legacy or compatibility save and restore tools for each required family. The kernel needs mangle and nat tables, socket match revision 3 with transparent and socket mark restoration, mark, comment, conntrack and set matches, the mark target and timed IP and port hash sets. Each hash set grows on demand up to the 32-bit `maxelem` limit. Kernel memory and hash capacity can constrain it earlier. A full set returns an error matching `ErrTemporary`. No transparent proxy target is installed. Selection is automatic. Use `Config.Firewall` only to pin a tool suffix (`-legacy`, `-nft`, or `default` for unsuffixed tools). Preserve those tools for recovery. A retained native UDP guard prevents switching to this backend. Keep using the native writer or remove the guard explicitly once late replies have stopped. The writer waits for the table lock with a deadline, checks jumps and private chains, and leaves disputed chains and their referenced sets for manual resolution. Verify both directions on the target kernel. A later independent filter or a mixed installation can still change delivery.

For local IPv4 targets, allow asymmetric loopback traffic. If the host rejects ordinary routes sourced from loopback, choose another dedicated local address. The library leaves global sysctls unchanged.

## Own other objects

Package [`netown`](netown) holds the parts that do not depend on source addresses: choosing free marks, tables and priorities, a journal tied to one boot and network namespace, an ownership ledger that installs, verifies and removes objects one by one, change notifications, a repair schedule and budget, interface addresses, and exact removal of tracked connections. The dialer uses the same package. A program that adds its own rules can use it to follow the same procedure.

Programs that choose numbers at the same moment must not choose the same ones. Hold `netown.LockAllocation` while reading `netown.ReadInventory` and choosing, then call `netown.Announce` and keep the announcement for as long as the numbers are in use. Others skip announced numbers even while nothing is installed with them. The dialer does the same. Lock and announcements are abstract sockets of the network namespace, which the kernel releases with the process. They order cooperating programs and are no protection against a hostile local user.

## Tests

Run `go test -race ./...` for the portable suite. Set `SOURCERETURN_NETNS=1` on a capable Linux test system to include isolated network tests. They create fresh backend, client and forwarding test namespaces and cover dual-stack local and forwarded TCP and UDP, server-first delivery, connection tracking expiry, ordinary DNAT, resource conflicts and reuse, fragmentation, ICMP, firewall reloads, revocation and crash recovery. The tests also need `ip`, `conntrack`, `nft`, both variants of the firewall tools, `ss`, `unshare`, `nsenter`, `nstat` and enough descriptors for 2,048 concurrent flows. Add `SOURCERETURN_BENCH=1` and run `go test -v -count=1 -run ^TestNetworkNamespace$` with both variables set to compare plain and transparent UDP backend round trips. The test counts payload bytes in both directions and excludes flow setup.
