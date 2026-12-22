// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"errors"
	"io"
	"syscall"
)

// RulesetChanges returns a channel that delivers a value after every commit
// to the nftables ruleset of this network namespace, whoever made it, this
// process included. The kernel announces each one to the sockets that
// joined its nf_tables group, after the commit is in force: a Generation
// read on a value sees it. Several commits may be one value, and none is
// lost: a socket that couldn't take all the kernel had to say is told so,
// and that is a value too.
//
// The channel is closed when the Client is, or if the socket fails. A
// caller that needs to know of commits then has to look by itself, as it
// does when there is an error (no nf_tables, no privileges).
func (c *Client) RulesetChanges() (<-chan struct{}, error) { return c.changes(openRulesetEvents) }

// LinkChanges is the same for the namespace's interfaces: one that came or
// went, or changed its state, its name or what it is a port of. Links read on
// a value show it.
func (c *Client) LinkChanges() (<-chan struct{}, error) { return c.changes(openLinkEvents) }

func (c *Client) changes(open func() (io.ReadCloser, error)) (<-chan struct{}, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, errClosed
	}
	r, err := open()
	if err != nil {
		return nil, err
	}
	c.events = append(c.events, r)
	out := make(chan struct{}, 1)
	go forwardEvents(r, out)
	return out, nil
}

// forwardEvents puts a value into out, which holds one, for whatever is
// read from r, and closes out when r ends. What the messages say is not
// looked at: a commit is announced by several of them, and each means that
// there was one.
func forwardEvents(r io.Reader, out chan<- struct{}) {
	defer close(out)
	buf := make([]byte, 1<<13)
	for {
		if _, err := r.Read(buf); err != nil && !errors.Is(err, syscall.ENOBUFS) {
			return
		}
		select {
		case out <- struct{}{}:
		default:
		}
	}
}
