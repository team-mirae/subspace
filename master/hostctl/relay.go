// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Relay and deployment-config commands (docs/relay.md).
func init() {
	commands["relay list"] = command{usage: "   relays with their last usage report", run: cmdRelayList}
	commands["relay show"] = command{usage: "<name>", run: cmdRelayShow}
	commands["relay set"] = command{
		usage: "<name> --priority N [--serves t1,t2|all] [--endpoint udp:HOST:PORT]... [--endpoint tls:HOST:PORT]...",
		flags: func(fs *flag.FlagSet) {
			fs.Int("priority", -1, "")
			fs.String("serves", "", "")
			fs.Var(&endpointList{}, "endpoint", "")
		},
		run: cmdRelaySet,
	}
	commands["relay disable"] = command{usage: "<name>", run: func(e *env, _ *flag.FlagSet, a []string) error { return setRelayStatus(e, a, model.RelayDisabled) }}
	commands["relay enable"] = command{usage: "<name>", run: func(e *env, _ *flag.FlagSet, a []string) error { return setRelayStatus(e, a, model.RelayActive) }}
	commands["relay rotate-ticket-key"] = command{
		usage: "[--overlap 24h]   new ticket key; relays accept the old one for --overlap (0: refuse it at once)",
		flags: func(fs *flag.FlagSet) { fs.Duration("overlap", api.NetMapLeaseValid, "") },
		run:   cmdRelayRotateTicketKey,
	}
	commands["config show"] = command{usage: "   deployment variables", run: cmdConfigShow}
	commands["config set"] = command{usage: "relay_domain|gate_domain <domain> | hardware_keys enforce|warn [-force]   (the only variables that can change after init; restart master after gate_domain)",
		flags: func(fs *flag.FlagSet) { fs.Bool("force", false, "") }, run: cmdConfigSet}
}

// endpointList collects repeated --endpoint flags.
type endpointList []string

func (l *endpointList) String() string     { return strings.Join(*l, ",") }
func (l *endpointList) Set(v string) error { *l = append(*l, v); return nil }
func (l *endpointList) Get() any           { return []string(*l) }

// parseRelayEndpoint parses udp:HOST:PORT or tls:HOST:PORT (IPv6 literals
// in brackets).
func parseRelayEndpoint(s string) (model.RelayEndpoint, error) {
	tr, rest, ok := strings.Cut(s, ":")
	if !ok || (tr != "udp" && tr != "tls") {
		return model.RelayEndpoint{}, fmt.Errorf("endpoint %q: want udp:HOST:PORT or tls:HOST:PORT", s)
	}
	host, port, err := net.SplitHostPort(rest)
	if err != nil {
		return model.RelayEndpoint{}, fmt.Errorf("endpoint %q: %v", s, err)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 || host == "" {
		return model.RelayEndpoint{}, fmt.Errorf("endpoint %q: want a host and a port 1-65535", s)
	}
	return model.RelayEndpoint{Transport: tr, Host: strings.ToLower(strings.TrimSuffix(host, ".")), Port: uint16(p)}, nil
}

func relayByName(r store.Reader, name string) (model.Node, model.Relay, error) {
	n, err := nodeByName(r, name)
	if err != nil {
		return n, model.Relay{}, fmt.Errorf("no relay %q", name)
	}
	rl, ok := store.Get(r, db.Relays, n.ID)
	if !ok {
		return n, rl, fmt.Errorf("node %q is not a relay", name)
	}
	return n, rl, nil
}

func formatEndpoints(es []model.RelayEndpoint) string {
	var out []string
	for _, e := range es {
		out = append(out, e.Transport+":"+net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port))))
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, " ")
}

func trancheNames(r store.Reader, ids []string) string {
	if len(ids) == 0 {
		return "all"
	}
	var out []string
	for _, id := range ids {
		t, _ := store.Get(r, db.Tranches, id)
		out = append(out, t.Name)
	}
	return strings.Join(out, ",")
}

// formatBytes prints a byte count in decimal units (1 GB = 10^9 B, as the
// relay's RELAY_DAILY_CAP).
func formatBytes(n uint64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.2fGB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1fMB", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.1fkB", float64(n)/1e3)
	}
	return fmt.Sprintf("%dB", n)
}

func usageColumns(u coord.RelayUsage, ok bool, now time.Time) []string {
	if !ok {
		return []string{"-", "-", "-", "-", "never"}
	}
	r := u.Report
	pct := "-"
	if r.CapBytes > 0 {
		pct = fmt.Sprintf("%.0f%%", 100*float64(r.EgressBytes)/float64(r.CapBytes))
	}
	capStr := "unlimited"
	if r.CapBytes > 0 {
		capStr = formatBytes(r.CapBytes)
	}
	return []string{r.Day, formatBytes(r.EgressBytes) + "/" + capStr, pct, strconv.Itoa(r.Registrations), ago(u.LastSeen, now)}
}

func cmdRelayList(e *env, _ *flag.FlagSet, _ []string) error {
	now := e.c.Now()
	var rows [][]string
	e.c.Store.View(func(v *store.View) error {
		usage := e.c.RelayUsages(v)
		rls := store.List(v, db.Relays)
		names := map[string]string{}
		for _, rl := range rls {
			n, _ := store.Get(v, db.Nodes, rl.NodeID)
			names[rl.NodeID] = n.Name
		}
		slices.SortFunc(rls, func(a, b model.Relay) int {
			if a.Priority != b.Priority {
				return int(a.Priority) - int(b.Priority)
			}
			return strings.Compare(names[a.NodeID], names[b.NodeID])
		})
		for _, rl := range rls {
			u, ok := usage[rl.NodeID]
			rows = append(rows, append([]string{names[rl.NodeID], strconv.Itoa(int(rl.Priority)), rl.Status, trancheNames(v, rl.Serves), formatEndpoints(rl.Endpoints)},
				usageColumns(u, ok, now)...))
		}
		return nil
	})
	e.table("RELAY\tPRIORITY\tSTATUS\tSERVES\tENDPOINTS\tDAY\tEGRESS/CAP\tUSED\tREGISTRATIONS\tLAST SEEN", rows)
	return nil
}

func cmdRelayShow(e *env, _ *flag.FlagSet, a []string) error {
	if err := need(a, 1, "relay show <name>"); err != nil {
		return err
	}
	now := e.c.Now()
	return e.c.Store.View(func(v *store.View) error {
		n, rl, err := relayByName(v, a[0])
		if err != nil {
			return err
		}
		t, _ := store.Get(v, db.Tranches, n.TrancheID)
		expires := n.KeyExpiresAt.Format("2006-01-02")
		if note := keyExpiry(n.KeyExpiresAt, now); note != "" {
			expires += " (" + note + "; master node reauthorize " + n.Name + ")"
		}
		e.printf("relay %s\n  identity: %s\n  node id: %s\n  node status: %s, keys expire %s\n  status: %s\n  priority: %d\n  serves: %s\n",
			n.Name, e.c.FQDN(n, t), n.ID, n.Status, expires, rl.Status, rl.Priority, trancheNames(v, rl.Serves))
		for _, ep := range rl.Endpoints {
			e.printf("  endpoint: %s\n", formatEndpoints([]model.RelayEndpoint{ep}))
		}
		u, ok := e.c.RelayUsages(v)[n.ID]
		if !ok {
			e.printf("  usage: never reported\n")
			return nil
		}
		c := usageColumns(u, true, now)
		e.printf("  usage: day %s, egress %s (%s), cap reached %d times, %s registrations, version %s, last seen %s\n",
			c[0], c[1], c[2], u.Report.CapReached, c[3], u.Report.Version, c[4])
		return nil
	})
}

func cmdRelaySet(e *env, fs *flag.FlagSet, a []string) error {
	if err := need(a, 1, "relay set <name> --priority N [--serves t1,t2|all] [--endpoint udp:HOST:PORT]..."); err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if len(set) == 0 {
		return errors.New("nothing to set; give --priority, --serves or --endpoint")
	}
	var eps []model.RelayEndpoint
	for _, s := range fs.Lookup("endpoint").Value.(flag.Getter).Get().([]string) {
		ep, err := parseRelayEndpoint(s)
		if err != nil {
			return err
		}
		if !slices.Contains(eps, ep) {
			eps = append(eps, ep)
		}
	}
	prio := fs.Lookup("priority").Value.(flag.Getter).Get().(int)
	if set["priority"] && (prio < 0 || prio > math.MaxUint32) {
		return errors.New("--priority must be 0 or more (lower is tried first)")
	}
	return e.update("relay.set", func(tx *store.Tx) error {
		n, rl, err := relayByName(tx, a[0])
		if err != nil {
			return err
		}
		// Host names are checked against relay_domain here for a clear
		// message; the store enforces the same rule (validate.RelayHost).
		cfg, _ := store.Get(tx, db.Config, db.ConfigID)
		if err := checkRelayHosts(eps, cfg.RelayDomain); err != nil {
			return err
		}
		fresh := len(rl.Endpoints) == 0 && rl.Status == model.RelayDisabled
		if set["priority"] {
			rl.Priority = uint32(prio)
		}
		if set["endpoint"] {
			rl.Endpoints = eps
		}
		if set["serves"] {
			rl.Serves = nil
			if s := fs.Lookup("serves").Value.String(); s != "all" && s != "" {
				for _, name := range strings.Split(s, ",") {
					t, err := trancheByName(tx, strings.TrimSpace(name))
					if err != nil {
						return err
					}
					if !slices.Contains(rl.Serves, t.ID) {
						rl.Serves = append(rl.Serves, t.ID)
					}
				}
			}
		}
		// A newly enrolled relay becomes active once it has endpoints and a
		// priority; a relay an admin disabled stays disabled until enabled.
		if fresh && set["priority"] && len(rl.Endpoints) > 0 {
			rl.Status = model.RelayActive
		}
		e.printf("relay %s: %s, priority %d, serves %s, endpoints %s\n", n.Name, rl.Status, rl.Priority, trancheNames(tx, rl.Serves), formatEndpoints(rl.Endpoints))
		return store.Put(tx, db.Relays, rl)
	})
}

func checkRelayHosts(eps []model.RelayEndpoint, relayDomain string) error {
	for _, ep := range eps {
		if err := validate.RelayHost(ep.Host, relayDomain); err != nil {
			return err
		}
	}
	return nil
}

// cmdRelayRotateTicketKey makes a new relay ticket key. With the default
// overlap (a map lease) no node loses its relays: every node is sent new
// tickets at once, and the old ones expire within a lease. With 0, relays
// drop every registration made with the old key at their next sync, and
// nodes register again once their new map arrives: for a key that leaked.
func cmdRelayRotateTicketKey(e *env, fs *flag.FlagSet, _ []string) error {
	overlap := fs.Lookup("overlap").Value.(flag.Getter).Get().(time.Duration)
	if overlap < 0 || overlap > api.NetMapLeaseValid {
		return fmt.Errorf("--overlap must be between 0 and %v", api.NetMapLeaseValid)
	}
	if err := e.c.RotateTicketKey(e.actor(), overlap); err != nil {
		return err
	}
	if overlap == 0 {
		e.printf("relay ticket key rotated; relays refuse the old key from their next sync\n")
	} else {
		e.printf("relay ticket key rotated; relays accept the old key for %v more\n", overlap)
	}
	return nil
}

func setRelayStatus(e *env, a []string, status string) error {
	if err := need(a, 1, "relay disable|enable <name>"); err != nil {
		return err
	}
	return e.update("relay."+status, func(tx *store.Tx) error {
		n, rl, err := relayByName(tx, a[0])
		if err != nil {
			return err
		}
		if status == model.RelayActive && len(rl.Endpoints) == 0 {
			return fmt.Errorf("relay %s has no endpoints; configure it with relay set first", n.Name)
		}
		rl.Status = status
		e.printf("relay %s is now %s\n", n.Name, status)
		return store.Put(tx, db.Relays, rl)
	})
}

func cmdConfigShow(e *env, _ *flag.FlagSet, _ []string) error {
	return e.c.Store.View(func(v *store.View) error {
		c, _ := store.Get(v, db.Config, db.ConfigID)
		d := c.Deployment
		rd := d.RelayDomain
		if rd == "" {
			rd = "(not set)"
		}
		hk := c.HardwareKeys
		if hk == "" {
			hk = "(not recorded: this store predates the setting; master serve records it at its next start. Not enforced until then)"
		}
		e.printf("control_host     %s\nwebauthn_rp_id   %s\nmesh_domain      %s\nmesh_cidr        %v\ngate_domain      %s\nrelay_domain     %s\nhardware_keys    %s\n",
			d.ControlHost, d.RPID, d.MeshDomain, d.MeshCIDR, d.GateDomain, rd, hk)
		return nil
	})
}

func cmdConfigSet(e *env, fs *flag.FlagSet, a []string) error {
	if err := need(a, 2, "config set relay_domain|gate_domain <domain> | hardware_keys enforce|warn"); err != nil {
		return err
	}
	if a[0] == "hardware_keys" {
		return setHardwareKeys(e, a[1], fs.Lookup("force").Value.(flag.Getter).Get().(bool))
	}
	if a[0] != "relay_domain" && a[0] != "gate_domain" {
		return fmt.Errorf("%q can't be changed after init; only relay_domain, gate_domain and hardware_keys can", a[0])
	}
	val := strings.ToLower(strings.TrimSuffix(a[1], "."))
	return e.update("config.set", func(tx *store.Tx) error {
		c, ok := store.Get(tx, db.Config, db.ConfigID)
		if !ok {
			return errors.New("the coordinator is not initialized")
		}
		if a[0] == "gate_domain" {
			// Every route moves to <label>.<new domain>: the gates get
			// certificates for the new names, browsers sign in again.
			// The running master keeps serving the old domain until it
			// restarts (it reads the deployment once, at start).
			c.GateDomain = val
			if err := c.Deployment.Check(); err != nil {
				return err
			}
			e.printf("gate_domain = %s (restart master to publish routes under it; point *.%s at the gates first)\n", val, val)
			return store.Put(tx, db.Config, c)
		}
		changed := c.RelayDomain != val
		c.RelayDomain = val
		if err := c.Deployment.Check(); err != nil {
			return err
		}
		if changed {
			if err := c.Deployment.CheckNewRelayDomain(); err != nil {
				return err
			}
		}
		// Every configured relay name must stay under the new domain.
		for _, rl := range store.List(tx, db.Relays) {
			if err := checkRelayHosts(rl.Endpoints, val); err != nil {
				n, _ := store.Get(tx, db.Nodes, rl.NodeID)
				return fmt.Errorf("relay %s: %w; change its endpoints first", n.Name, err)
			}
		}
		e.printf("relay_domain = %s\n", val)
		return store.Put(tx, db.Config, c)
	})
}
