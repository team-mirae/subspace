// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/server/ca"
)

// meshTLS holds the coordinator's mesh TLS certificate (core/api coordtls.go):
// issued by the root for api.CoordinatorServerName(mesh_domain), kept in
// memory only, reissued at start and when a third of its life is left.
type meshTLS struct {
	mu   sync.Mutex
	cert *tls.Certificate
}

// MeshServerName is the SNI enrolled clients send to reach the node API
// under the mesh root (hyperspace.<mesh_domain>).
func (c *Coordinator) MeshServerName() string {
	return api.CoordinatorServerName(c.Deploy.MeshDomain)
}

// EnsureMeshTLS issues the mesh TLS certificate if there is none or the
// current one is in its last third. hyperspace serve calls it before
// listening, and RunMaintenance hourly.
func (c *Coordinator) EnsureMeshTLS() error {
	c.meshTLS.mu.Lock()
	defer c.meshTLS.mu.Unlock()
	now := c.Now()
	if cur := c.meshTLS.cert; cur != nil && cur.Leaf != nil && cur.Leaf.NotAfter.Sub(now) > ca.CoordinatorTLSLifetime/3 {
		return nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	chain, leaf, err := c.CA.IssueCoordinatorTLS(c.MeshServerName(), &key.PublicKey, now)
	if err != nil {
		return err
	}
	c.meshTLS.cert = &tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}
	c.Log.Info("issued mesh TLS certificate", "name", c.MeshServerName(), "not_after", leaf.NotAfter)
	return nil
}

// MeshCertificate is a tls.Config.GetCertificate hook: it answers the mesh
// name with the mesh certificate and returns nil (the caller's other
// certificate) for every other name.
func (c *Coordinator) MeshCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if !strings.EqualFold(hello.ServerName, c.MeshServerName()) {
		return nil, nil
	}
	c.meshTLS.mu.Lock()
	cert := c.meshTLS.cert
	c.meshTLS.mu.Unlock()
	if cert == nil {
		return nil, errors.New("coord: mesh TLS certificate not issued")
	}
	return cert, nil
}

// WithMeshCertificate wraps a GetCertificate function (nil: use
// cfg.Certificates) so the mesh name gets the mesh certificate.
func (c *Coordinator) WithMeshCertificate(next func(*tls.ClientHelloInfo) (*tls.Certificate, error)) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if cert, err := c.MeshCertificate(hello); cert != nil || err != nil {
			return cert, err
		}
		if next == nil {
			return nil, nil // crypto/tls falls back to Config.Certificates
		}
		return next(hello)
	}
}

// isEnrolledAPI reports whether path is served only to enrolled nodes and
// relays (everything under the node API except enrollment, which is first
// contact and necessarily uses the public certificate).
func isEnrolledAPI(path string) bool {
	return strings.HasPrefix(path, "/api/v1/node/") || path == api.PathRelaySync
}

// RequireMeshSNI refuses enrolled-node API requests that did not arrive
// under the mesh certificate (TLS SNI = MeshServerName). Clients before the
// mesh-TLS change send control_host as SNI, so this is off by default
// (hyperspace serve -node-api-mesh-only); turn it on once every node and
// relay runs a version that pins the mesh root.
func (c *Coordinator) RequireMeshSNI(h http.Handler) http.Handler {
	name := c.MeshServerName()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isEnrolledAPI(r.URL.Path) && (r.TLS == nil || !strings.EqualFold(r.TLS.ServerName, name)) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMisdirectedRequest)
			w.Write([]byte(`{"error":"the node API is served only under the mesh certificate (` + name + `); update this client"}` + "\n"))
			return
		}
		h.ServeHTTP(w, r)
	})
}
