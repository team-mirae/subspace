// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// UpstreamHeaderTimeout is how long the gate waits, by default, for an
// upstream to start its answer once the request has been sent. A long poll
// that holds back its headers until it has something to say is served for
// that long; the minute it used to be cut long polls short (round-7 #206).
// Past LongWaitAfter only so many requests of one site wait on (waits.go),
// so this doesn't multiply how long a site's requests to a hung upstream
// path hold their connections. An upstream that sends its headers first is
// waited on for as long as it likes, bounded by the route's in-flight cap
// (limits.go).
const UpstreamHeaderTimeout = 5 * time.Minute

// UpstreamMaxHeader is how many bytes the headers of an upstream's answer
// may hold by default, as many as a request's. The gate keeps them in
// memory, name by name, until the answer goes out. One with more is not
// passed on: the client gets 502. Each interim answer (103 Early Hints) may
// hold as much.
const UpstreamMaxHeader = 64 << 10

// upstreamKey is what a route's connections to its target are: while it
// stays the same across config refreshes the route keeps its transport, and
// with it its open connections; rebuilding every transport at every refresh
// made the next request on each route dial again, for https a full
// handshake over the mesh (finding P8).
//
// The revoked serials are not part of it: a change of them that revokes no
// certificate the transport accepted leaves its connections, and the
// WebSockets on them, alone (round-7 #208). See upstream.admit.
type upstreamKey struct {
	scheme string
	addr   netip.AddrPort
	fqdn   string // the name the target's certificate must be for
	// For https: the mesh root (DER) the target's certificate was checked
	// against. A change of it starts a new transport.
	root string
}

// maxIdleUpstream is how many connections to its target a route keeps while
// no request needs them, for upstreamIdle at most. An HTTP/1.1 connection
// takes one request at a time and a page asks for its parts at once: up to 40
// from one visitor under the default rate. What the pool has no room for is
// closed after its answer and dialed again for the next page: a round trip
// through the mesh for each such request, and for https a handshake. Not more:
// small servers take 100 connections in all, or 150 (see slowAnswer).
const (
	maxIdleUpstream = 64
	upstreamIdle    = 90 * time.Second
)

// maxAccepted is how many certificates an upstream remembers having
// accepted. A target renews its certificate every few days, so this is
// months of renewals; past it the transport is replaced at the next change
// of the revoked serials, as if one of them had been revoked.
const maxAccepted = 64

// upstream is a route's transport to its target.
type upstream struct {
	key upstreamKey
	tr  *http.Transport

	// What tells a target with few workers (workers.go). small is tr for one:
	// it keeps fewIdle connections. held is how many connections have had an
	// answer and are open; first when a connection last had its first one, and
	// newest when the newest of those was opened (sinceStart).
	small         *http.Transport
	few           atomic.Pointer[fewWorkers]
	held          atomic.Int32
	first, newest atomic.Int64

	// mu guards the revoked serials the target's certificate is checked
	// against and the serials of the certificates the transport's
	// connections were opened with. A handshake checks and records under
	// it, and admit replaces and compares under it, so every connection is
	// either recorded before admit looks or checked against the new
	// serials.
	mu       sync.Mutex
	revoked  api.RevokedSet
	revKey   string          // revokedKey of the list revoked was made from
	accepted map[string]bool // serials, as api.RevokedSet holds them
	overflow bool            // more than maxAccepted were accepted

	connect func(ctx context.Context, network, addr string) (net.Conn, error)
	noPort  atomic.Pointer[noPort] // the last time connect found no free local port
}

// noPort is the kernel's word that it has no local port left for another
// connection to an upstream.
type noPort struct {
	at     time.Time
	err    error
	logged atomic.Bool
	asked  atomic.Bool // whether a request asks again, now that it is noPortFor old
	over   atomic.Bool // that one found a port
}

func (n *noPort) Error() string { return n.err.Error() }

const noPortFor = time.Second

// dial opens a connection to the target. A kernel that has no local port
// left for one has looked through all of them to say so (some 28,000, and
// one stays taken for a minute after its connection is closed). With many
// requests at once doing that, the host has time for nothing else, whichever
// route it is for. So its word is taken for noPortFor, then one request asks
// again, and one that needs a connection meanwhile waits for noPortFor: the
// transport gives it the next one that another request is done with. A word
// that is older than that by another noPortFor counts for nothing.
func (u *upstream) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	n := u.noPort.Load()
	if n == nil || n.over.Load() || !u.shortOfPorts() || time.Since(n.at) >= noPortFor && !n.asked.Swap(true) {
		c, err := u.connect(ctx, network, addr)
		if !errors.Is(err, syscall.EADDRNOTAVAIL) {
			if n != nil {
				n.over.Store(true)
			}
			if err != nil {
				return nil, err
			}
			return &upstreamConn{Conn: c, up: u, opened: time.Now()}, nil
		}
		n = &noPort{at: time.Now(), err: err}
		u.noPort.Store(n)
	}
	select {
	case <-time.After(noPortFor):
		if n.over.Load() { // there is one meanwhile
			return u.dial(ctx, network, addr)
		}
	case <-ctx.Done():
	}
	return nil, n
}

// shortOfPorts reports whether the kernel had no port for another connection
// a moment ago: no time to close any.
func (u *upstream) shortOfPorts() bool {
	n := u.noPort.Load()
	return n != nil && time.Since(n.at) < 2*noPortFor
}

// upstreamKeyOf is the key of a route's upstream under a configuration's
// mesh root. A plain http upstream doesn't depend on it.
func upstreamKeyOf(r api.GateRoute, root string) upstreamKey {
	k := upstreamKey{scheme: r.UpstreamScheme, addr: netip.AddrPortFrom(r.TargetIP, r.TargetPort), fqdn: r.TargetFQDN}
	if k.scheme == "https" {
		k.root = root
	}
	return k
}

// revokedKey writes a list of revoked serials as one string that is the
// same for two lists exactly when api.NewRevokedSet makes the same set of
// them: lower case, sorted, each once, and each with its length in front,
// so that no two different sets can read the same whatever bytes a serial
// holds. (Were two sets to share a key, a transport would go on checking
// against the older one.)
func revokedKey(list []string) string {
	serials := make([]string, len(list))
	for i, s := range list {
		serials[i] = strings.ToLower(s)
	}
	slices.Sort(serials)
	var b strings.Builder
	for _, s := range slices.Compact(serials) {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
	}
	return b.String()
}

// newUpstream builds the transport for key. roots and revoked (whose
// revokedKey is revKey) are what an https target's certificate is checked
// against (see verifyUpstream); headerWait is how long the target may take
// to start an answer (UpstreamHeaderTimeout), and maxHeader how many bytes
// of headers one may have (UpstreamMaxHeader).
func newUpstream(key upstreamKey, roots *x509.CertPool, revoked api.RevokedSet, revKey string, headerWait time.Duration, maxHeader int) *upstream {
	u := &upstream{key: key, revoked: revoked, revKey: revKey, accepted: map[string]bool{},
		connect: (&net.Dialer{Timeout: 5 * time.Second}).DialContext}
	u.tr = &http.Transport{
		DialContext:            u.dial,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  headerWait,
		MaxResponseHeaderBytes: int64(maxHeader),
		IdleConnTimeout:        upstreamIdle,
		MaxIdleConnsPerHost:    maxIdleUpstream,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// A new connection to a target seen before resumes its TLS
			// session instead of repeating the whole handshake.
			ClientSessionCache: tls.NewLRUClientSessionCache(4),
			// The standard verification doesn't fit (the certificate is for
			// a mesh name, the connection goes to a mesh address), so it is
			// off and VerifyConnection does all of it. VerifyConnection and
			// not VerifyPeerCertificate: only it also runs when a session is
			// resumed, where the certificate is the remembered one.
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				u.mu.Lock()
				defer u.mu.Unlock()
				if err := verifyUpstream(cs, roots, u.revoked, key.fqdn); err != nil {
					return err
				}
				if s := cs.PeerCertificates[0].SerialNumber.Text(16); u.accepted[s] || len(u.accepted) < maxAccepted {
					u.accepted[s] = true
				} else {
					u.overflow = true
				}
				return nil
			},
		},
	}
	u.small = u.tr.Clone()
	u.small.MaxIdleConnsPerHost = fewIdle
	return u
}

// admit makes revoked (whose revokedKey is revKey) the serials the
// transport checks new connections against, and reports whether the
// connections it already has may stay: none of them was opened with a
// certificate among them. When they may not, the caller replaces the
// transport, and the route's WebSockets end with it. The new serials apply
// to the old transport all the same, so nothing it still dials for a
// request in flight gets through with a revoked certificate.
func (u *upstream) admit(revoked api.RevokedSet, revKey string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if revKey == u.revKey {
		return true
	}
	u.revoked, u.revKey = revoked, revKey
	if u.overflow {
		return false
	}
	for s := range u.accepted {
		if revoked[s] {
			return false
		}
	}
	return true
}

// verifyUpstream checks an https target: it presents a mesh service
// certificate for <service>.<target fqdn> (or the node name itself) that
// chains to the mesh root, is valid now and is not revoked.
func verifyUpstream(cs tls.ConnectionState, roots *x509.CertPool, revoked api.RevokedSet, fqdn string) error {
	certs := cs.PeerCertificates
	if err := api.VerifyPeerChain(certs, roots, x509.ExtKeyUsageServerAuth, time.Now()); err != nil {
		return fmt.Errorf("upstream certificate: %w", err)
	}
	if revoked.Has(certs[0]) {
		return errors.New("upstream certificate is revoked")
	}
	for _, n := range certs[0].DNSNames {
		if n == fqdn || strings.HasSuffix(n, "."+fqdn) {
			return nil
		}
	}
	return fmt.Errorf("upstream certificate is not for %s", fqdn)
}

// bufPool lends the proxy its copy buffers. Without it every response
// allocated a fresh 32 KiB one, most of what a request allocated.
type bufPool struct{ p sync.Pool }

func (b *bufPool) Get() []byte {
	if v, _ := b.p.Get().(*[]byte); v != nil {
		return *v
	}
	return make([]byte, 32<<10)
}

func (b *bufPool) Put(buf []byte) { b.p.Put(&buf) }

// bodyExpected reports whether applications look for a body in a request
// with this method. Many never do in a GET or a DELETE: they answer, and
// what they left unread on the connection is where their server expects the
// next request. So a request with such a body is the last on its connection
// to the upstream, and says so (Connection: close).
func bodyExpected(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
}

// newProxy builds the route's reverse proxy on its upstream's transport.
func (g *Gate) newProxy(rt *route) *httputil.ReverseProxy {
	target := &url.URL{Scheme: rt.UpstreamScheme, Host: rt.up.key.addr.String()}
	return &httputil.ReverseProxy{
		Transport:  patient{g, rt.up},
		BufferPool: &g.bufs,
		ErrorLog:   g.errLog,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = rt.Host // the public name (apps derive origin from Host), never the client's spelling
			// ReverseProxy has already removed Forwarded, X-Forwarded-* and
			// any header the client named in Connection, so the trusted
			// headers are set here, where the client can't strip them.
			x := exchangeOf(pr.In)
			setTrusted(pr.Out.Header, rt.Host, x.ip, x.user)
			// A request's trailers aren't passed on: what goes out was
			// copied before the body, and any trailer behind it, was read.
			// So none is announced, or the upstream would wait for them.
			pr.Out.Trailer = nil
			if pr.Out.Body != nil && pr.Out.Body != http.NoBody && !bodyExpected(pr.Out.Method) {
				pr.Out.Close = true
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if x := exchangeOf(resp.Request); x != nil {
				x.stopWait()
				if endless(resp) {
					g.upgrades.isEndless(x)
				}
			}
			hostOnlyCookies(resp.Header)
			originOnlyClearSiteData(resp.Header)
			g.compress(rt, resp)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			x := exchangeOf(r)
			var none *noPort
			switch {
			case x != nil && x.tooLarge.Load():
				// The upstream has the request and the start of the body by
				// now, and gets an aborted body instead of the rest.
				x.strike(false)
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			case x != nil && x.waitCut.Load():
				g.log.Info("upstream slow to answer; the site's long waits are taken", "route", rt.Host, "client", x.ip, "after", g.waitAfter)
				http.Error(w, "upstream timeout", http.StatusGatewayTimeout)
			case x != nil && x.endCut.Load():
				// Its session, its route or the configuration lease ended
				// before the upstream answered: what a new request gets.
				http.Error(w, "request ended with its session or route", http.StatusServiceUnavailable)
			case x != nil && x.slowBody.Load():
				g.log.Info("request body stalled", "route", rt.Host, "client", x.ip)
				http.Error(w, "request timeout", http.StatusRequestTimeout)
			case r.Context().Err() != nil:
				// The visitor went away before the upstream answered, which
				// says nothing of the upstream; what ended the request here
				// is above. Nobody reads the answer.
				http.Error(w, "upstream unavailable", http.StatusBadGateway)
			case errors.As(err, &none) && none.logged.Swap(true):
				// Another request has logged the same answer of the kernel's.
				http.Error(w, "upstream unavailable", http.StatusBadGateway)
			default:
				g.log.Info("upstream error", "route", rt.Host, "err", err)
				http.Error(w, "upstream unavailable", http.StatusBadGateway)
			}
		},
	}
}
