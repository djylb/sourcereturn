// Package netown keeps a few private objects in the network configuration
// of a host: addresses, policy rules, routes, packet filter tables and chains. It
// chooses identifiers nobody uses, records an intent before each change,
// verifies every object by reading it back, restores what a reload removed
// and never deletes an object whose content is not its own.
//
// The package has no policy. A caller supplies a [Driver] for its objects
// and a [Record] for its durable state, and decides what to do when
// another program owns the same identity. Apart from the error values,
// everything here is specific to Linux.
package netown
