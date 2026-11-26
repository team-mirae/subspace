// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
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
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// upstreamKey is everything a route's connections to its target depend on.
// While it stays the same across config refreshes the route keeps its
// transport, and with it its open connections; rebuilding every transport
// at every refresh made the next request on each route dial again, for
// https a full handshake over the mesh (finding P8).
type upstreamKey struct {
	scheme string
	addr   netip.AddrPort
	fqdn   string // the name the target's certificate must be for
	// For https: the mesh root (DER) and the revoked serials the target's
	// certificate was checked against. A change of either starts a new
	// transport, so no connection accepted under the old ones takes a new
	// request.
	root, revoked string
}

// upstream is a route's transport to its target.
type upstream struct {
	key upstreamKey
	tr  *http.Transport
}

// upstreamKeyOf is the key of a route's upstream under a configuration's
// mesh root and revoked serials (as revokedKey writes them). A plain http
// upstream depends on neither.
func upstreamKeyOf(r api.GateRoute, root, revoked string) upstreamKey {
	k := upstreamKey{scheme: r.UpstreamScheme, addr: netip.AddrPortFrom(r.TargetIP, r.TargetPort), fqdn: r.TargetFQDN}
	if k.scheme == "https" {
		k.root, k.revoked = root, revoked
	}
	return k
}

// revokedKey writes a list of revoked serials as one string that is the
// same for two lists exactly when api.NewRevokedSet makes the same set of
// them: lower case, sorted, each once, and each with its length in front,
// so that no two different sets can read the same whatever bytes a serial
// holds. (Were two sets to share a key, a route would keep the transport
// that checks against the older one.)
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

// newUpstream builds the transport for key. roots and revoked are what an
// https target's certificate is checked against (see verifyUpstream).
func newUpstream(key upstreamKey, roots *x509.CertPool, revoked api.RevokedSet) *upstream {
	return &upstream{key: key, tr: &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   16,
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
				return verifyUpstream(cs, roots, revoked, key.fqdn)
			},
		},
	}}
}

// verifyUpstream checks an https target: it presents a mesh service
// certificate for <service>.<target fqdn> (or the node name itself) that
// chains to the mesh root, is valid now and is not revoked.
func verifyUpstream(cs tls.ConnectionState, roots *x509.CertPool, revoked api.RevokedSet, fqdn string) error {
	certs := cs.PeerCertificates
	if len(certs) == 0 {
		return errors.New("no upstream certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter}); err != nil {
		return err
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

// newProxy builds the route's reverse proxy on its upstream's transport.
func (g *Gate) newProxy(rt *route) *httputil.ReverseProxy {
	target := &url.URL{Scheme: rt.UpstreamScheme, Host: rt.up.key.addr.String()}
	return &httputil.ReverseProxy{
		Transport:  rt.up.tr,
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
		},
		ModifyResponse: func(resp *http.Response) error {
			hostOnlyCookies(resp.Header)
			originOnlyClearSiteData(resp.Header)
			g.compress(rt, resp)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			x := exchangeOf(r)
			switch {
			case x != nil && x.tooLarge.Load():
				// The upstream has the request and the start of the body by
				// now, and gets an aborted body instead of the rest.
				x.strike(false)
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			case x != nil && x.slowBody.Load():
				g.log.Info("request body stalled", "route", rt.Host, "client", x.ip)
				http.Error(w, "request timeout", http.StatusRequestTimeout)
			default:
				g.log.Info("upstream error", "route", rt.Host, "err", err)
				http.Error(w, "upstream unavailable", http.StatusBadGateway)
			}
		},
	}
}
