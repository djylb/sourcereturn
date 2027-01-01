//go:build linux && !android

package netown

import (
	"context"
	"slices"
	"strings"
	"sync"
)

const nftTool = "nft"

type listingsKey struct{}

// listings holds the rule listings of one turn.
type listings struct {
	texts map[string]string
	// era tells a listing that began before a change from a later one.
	era uint64
	mu  sync.Mutex
}

// WithListings returns a context for one turn over the rules of this host.
// Under it each rule listing runs its tool once, until [Command] or the
// caller, through [ForgetListings], changes the rules. A listing can then
// be as old as the turn. Changes by other programs arrive as events and
// belong to the next turn.
func WithListings(ctx context.Context) context.Context {
	return context.WithValue(ctx, listingsKey{}, &listings{texts: make(map[string]string)})
}

// ForgetListings makes the next listing under ctx read the kernel again. Call
// it after changing the rules by other means than [Command].
func ForgetListings(ctx context.Context) {
	if l, ok := ctx.Value(listingsKey{}).(*listings); ok {
		l.forget()
	}
}

func (l *listings) forget() {
	l.mu.Lock()
	clear(l.texts)
	l.era++
	l.mu.Unlock()
}

// run answers a listing from the turn and notes what may change the rules.
func (l *listings) run(stdin, name string, args []string, call func() (string, error)) (string, error) {
	if !lists(name, args) || stdin != "" {
		if !tests(name, args) {
			defer l.forget()
		}
		return call()
	}
	key := name + " " + strings.Join(args, " ")
	l.mu.Lock()
	text, ok := l.texts[key]
	era := l.era
	l.mu.Unlock()
	if ok {
		return text, nil
	}
	text, err := call()
	if err == nil {
		l.mu.Lock()
		if l.era == era {
			l.texts[key] = text
		}
		l.mu.Unlock()
	}
	return text, err
}

// lists reports whether the command only prints rules.
func lists(name string, args []string) bool {
	return strings.HasSuffix(name, "-save") || name == nftTool && slices.Contains(args, "list")
}

// tests reports whether the command leaves the rules alone.
func tests(name string, args []string) bool {
	return slices.Contains(args, "--version") || slices.Contains(args, "--test") || name == nftTool && slices.Contains(args, "-c")
}
