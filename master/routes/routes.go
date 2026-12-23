// SPDX-License-Identifier: BSD-2-Clause

// Package routes is the table of the master's HTTP routes: the sign-in pages
// and their API, the node, gate and relay API, and the port-80 listener. A
// route is registered with who may call it, and the table asks for that
// before the route's handler runs, so a route is closed until something says
// for whom it is open. http.ServeMux, which does the matching, can't say what
// it holds; the table can (Routes), and the test that calls every route as a
// stranger (master/web) takes its list from there.
//
// Nothing else in master/ may hold routes or answer by path; this package's
// test looks for it.
package routes

import (
	"net/http"
	"slices"
)

// Caller is who may call a route.
type Caller int

const (
	Nobody       Caller = iota // the zero value: the route refuses every call
	Anyone                     // the whole internet, without a credential
	User                       // a signed-in user
	Node                       // a node, by its current certificate
	RenewingNode               // a node, also by a certificate that is good for renewing only
)

func (c Caller) String() string {
	switch c {
	case Anyone:
		return "anyone"
	case User:
		return "a signed-in user"
	case Node:
		return "a node"
	case RenewingNode:
		return "a node that may renew"
	}
	return "nobody"
}

// A Check puts the test for one kind of caller in front of a handler: what
// it returns calls h for such a caller, and answers everybody else itself.
type Check func(h http.HandlerFunc) http.HandlerFunc

// Route is one entry of a Table: a pattern of http.ServeMux, and who may
// call it.
type Route struct {
	Pattern string
	Caller  Caller
}

// Table is a set of routes and an http.Handler that serves them. Fill it
// before it serves.
type Table struct {
	mux    *http.ServeMux
	checks map[Caller]Check
	routes []Route
}

// New returns an empty table.
func New() *Table { return &Table{mux: http.NewServeMux(), checks: map[Caller]Check{}} }

// Check sets how the routes for who, registered from here on, know their
// caller. Anyone and Nobody need none and take none.
func (t *Table) Check(who Caller, c Check) { t.checks[who] = c }

// Handle registers h for pattern, behind the check for who. Without one (no
// Check was set for who, or who is Nobody) the route refuses every call.
func (t *Table) Handle(pattern string, who Caller, h http.HandlerFunc) {
	switch check := t.checks[who]; {
	case who == Anyone:
	case who == Nobody || check == nil:
		h = refuse
	default:
		h = check(h)
	}
	t.mux.HandleFunc(pattern, h)
	t.routes = append(t.routes, Route{pattern, who})
}

func refuse(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "forbidden", http.StatusForbidden)
}

// Routes lists what was registered, in that order.
func (t *Table) Routes() []Route { return slices.Clone(t.routes) }

func (t *Table) ServeHTTP(w http.ResponseWriter, r *http.Request) { t.mux.ServeHTTP(w, r) }
