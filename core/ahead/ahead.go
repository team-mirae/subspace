// SPDX-License-Identifier: BSD-2-Clause

// Package ahead remembers which messages dated well ahead of the clock were
// taken.
//
// A receiver that takes no message twice, and has nothing but the time each
// carries to know them by, holds them against a mark: the latest time it
// took. One message dated a minute ahead then moves the mark there, and what
// its sender dates now is refused for that minute. So the times that are well
// ahead don't move the mark. They are kept here, one by one: each is refused
// a second time, and nothing else is on their account. Once a time has passed
// the mark takes its place.
package ahead

import (
	"cmp"
	"slices"
	"time"
)

// Well is how far ahead of the receiver's clock is well ahead. The nodes
// share a clock, which each knows to a few seconds (client/meshtime): between
// two that do, every message moves the mark, and none is taken that was sent
// before the last one taken.
const Well = 10 * time.Second

// most is how many times are kept: more than a peer whose own clock is two
// minutes ahead has messages taken in the four minutes until they have
// passed.
const most = 256

// Times are the times taken from one sender that have not passed. The zero
// value has none. It is not safe for concurrent use.
type Times[T cmp.Ordered] struct {
	t []T // in order, each once
}

// Add adds a time. Where there are too many the earliest is forgotten: a
// message with that time can be taken once more, when it is no longer far
// ahead.
func (a *Times[T]) Add(t T) {
	i, ok := slices.BinarySearch(a.t, t)
	if ok {
		return
	}
	a.t = slices.Insert(a.t, i, t)
	if len(a.t) > most {
		a.t = slices.Delete(a.t, 0, 1)
	}
}

// Has reports whether t is one of them.
func (a *Times[T]) Has(t T) bool {
	_, ok := slices.BinarySearch(a.t, t)
	return ok
}

// Remove takes t out: its message was not taken after all.
func (a *Times[T]) Remove(t T) {
	if i, ok := slices.BinarySearch(a.t, t); ok {
		a.t = slices.Delete(a.t, i, i+1)
	}
}

// Last is the latest of them, or the zero value.
func (a *Times[T]) Last() (t T) {
	if n := len(a.t); n > 0 {
		t = a.t[n-1]
	}
	return t
}

// Passed removes the times up to now, and returns the latest of those (the
// zero value for none): the mark is not to be before it.
func (a *Times[T]) Passed(now T) (t T) {
	i, ok := slices.BinarySearch(a.t, now)
	if ok {
		i++
	}
	if i == 0 {
		return t
	}
	t = a.t[i-1]
	if a.t = slices.Delete(a.t, 0, i); len(a.t) == 0 {
		a.t = nil
	}
	return t
}
