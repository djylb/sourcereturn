//go:build linux && !android

package sourcereturn

import (
	"context"
	"encoding/binary"
	"errors"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	liveLease       = 10 * time.Minute
	refreshInterval = time.Minute
	tcpWindow       = 180 * time.Second
	udpWindow       = 120 * time.Second
	// Bound both nested attribute lengths and outstanding ACKs.
	elementChunk = 128
)

type timedKey struct {
	lanKey
	ttl time.Duration
}

func keyTTL(end, now time.Time) time.Duration {
	if end.IsZero() {
		return liveLease
	}
	return end.Sub(now)
}

func (p *ipSourceObjects) elements(ctx context.Context, keys flowKeys) error {
	if len(keys) == 0 {
		return nil
	}
	now := time.Now()
	groups := make(map[endpoint][]timedKey)
	for k, end := range keys {
		if ttl := keyTTL(end, now); ttl > 0 {
			groups[k.endpoint] = append(groups[k.endpoint], timedKey{k, ttl})
		}
	}
	c, err := openNetlink(ctx, unix.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	var messages []netlink.Message
	p.endpoints(func(e lanEndpoint) {
		group := groups[e.endpoint]
		for len(group) > 0 && err == nil {
			n := min(elementChunk, len(group))
			if p.cfg.Firewall != "" {
				messages, err = e.appendSet(messages, group[:n])
			} else {
				messages, err = e.appendNFT(messages, p.name(), group[:n])
			}
			group = group[n:]
		}
	})
	if err != nil {
		return err
	}
	if p.cfg.Firewall == "" {
		return sendNFT(c, messages)
	}
	// ipset acknowledges individual updates and has no cross-set
	// transaction. Bound outstanding acknowledgements on this socket.
	for len(messages) > 0 {
		n := min(elementChunk, len(messages))
		if err = sendBatch(c, messages[:n], n); err != nil {
			return err
		}
		messages = messages[n:]
	}
	return nil
}

// Use one transaction for the entire change. Very large refreshes
// exceeding the kernel datagram limit split at replacement boundaries.
func sendNFT(c *netlink.Conn, messages []netlink.Message) error {
	if len(messages) == 0 {
		return nil
	}
	const replacement = 3
	const markers = 2
	batch := make([]netlink.Message, 0, len(messages)+markers)
	batch = append(batch, batchMarker(unix.NFNL_MSG_BATCH_BEGIN))
	batch = append(batch, messages...)
	batch[len(batch)-1].Header.Flags |= netlink.Acknowledge
	err := sendBatch(c, append(batch, batchMarker(unix.NFNL_MSG_BATCH_END)), 1)
	if errors.Is(err, unix.EMSGSIZE) && len(messages) > replacement {
		mid := (len(messages) / replacement >> 1) * replacement
		if err = sendNFT(c, messages[:mid]); err == nil {
			err = sendNFT(c, messages[mid:])
		}
	}
	return err
}

func batchMarker(typ netlink.HeaderType) netlink.Message {
	return netlink.Message{Header: netlink.Header{Type: typ, Flags: netlink.Request}, Data: []byte{0, 0, 0, unix.NFNL_SUBSYS_NFTABLES}}
}

// A duplicate add alone does not renew a timeout. Replace the elements
// atomically, including when a flush removed some or all of the keys.
func (e lanEndpoint) appendNFT(messages []netlink.Message, table string, group []timedKey) ([]netlink.Message, error) {
	for _, op := range []netlink.HeaderType{unix.NFT_MSG_NEWSETELEM, unix.NFT_MSG_DELSETELEM, unix.NFT_MSG_NEWSETELEM} {
		flags := netlink.Request
		add := op == unix.NFT_MSG_NEWSETELEM
		if add {
			flags |= netlink.Create
		}
		a := netlink.NewAttributeEncoder()
		a.String(unix.NFTA_SET_ELEM_LIST_TABLE, table)
		a.String(unix.NFTA_SET_ELEM_LIST_SET, e.set)
		a.Nested(unix.NFTA_SET_ELEM_LIST_ELEMENTS, func(list *netlink.AttributeEncoder) error {
			for _, k := range group {
				k.encode(list, add)
			}
			return nil
		})
		data, err := a.Encode()
		if err != nil {
			return nil, err
		}
		messages = append(messages, netlink.Message{Header: netlink.Header{Type: unix.NFNL_SUBSYS_NFTABLES<<8 | op, Flags: flags}, Data: append([]byte{unix.NFPROTO_INET, 0, 0, 0}, data...)})
	}
	return messages, nil
}

func (k timedKey) encode(list *netlink.AttributeEncoder, add bool) {
	list.Nested(unix.NFTA_LIST_ELEM, func(elem *netlink.AttributeEncoder) error {
		elem.Nested(unix.NFTA_SET_ELEM_KEY, func(key *netlink.AttributeEncoder) error {
			// Concatenated fields occupy whole 32-bit registers.
			raw := binary.BigEndian.AppendUint16(k.visitor.Addr().AsSlice(), k.visitor.Port())
			key.Bytes(unix.NFTA_DATA_VALUE, append(raw, 0, 0))
			return nil
		})
		if add {
			elem.ByteOrder = binary.BigEndian
			ttl := max(1, k.ttl.Milliseconds())

			elem.Uint64(unix.NFTA_SET_ELEM_TIMEOUT, uint64(ttl))
		}
		return nil
	})
}

func sendBatch(c *netlink.Conn, messages []netlink.Message, acks int) error {
	if _, err := c.SendMessages(messages); err != nil {
		return err
	}
	for acks > 0 {
		replies, err := c.Receive()
		if err != nil {
			return err
		}
		acks -= len(replies)
	}
	return nil
}

func (h *linuxSourceHost) retireBatch(ctx context.Context, batch flowKeys) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, end := range batch {
		if h.keys[k] != end {
			delete(batch, k)
		}
	}
	return h.plan().elements(ctx, batch)
}
