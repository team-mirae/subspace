// SPDX-License-Identifier: BSD-2-Clause

package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Storage holds the Manager's account key and certificates. Get returns an
// error satisfying errors.Is(err, fs.ErrNotExist) for a missing key. Keys
// are short file-name-safe strings.
type Storage interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key string, data []byte) error
}

// DirStorage is a Storage backed by a directory: one file per key, mode
// 0600, written atomically (temp file + rename). The directory is created
// with mode 0700 on first Put.
type DirStorage string

func (d DirStorage) path(key string) (string, error) {
	if key == "" || key == "." || key == ".." || strings.ContainsAny(key, `/\`) {
		return "", fmt.Errorf("acme: invalid storage key %q", key)
	}
	return filepath.Join(string(d), key), nil
}

// Get reads the file for key.
func (d DirStorage) Get(_ context.Context, key string) ([]byte, error) {
	p, err := d.path(key)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

// Put replaces the file for key.
func (d DirStorage) Put(_ context.Context, key string, data []byte) error {
	p, err := d.path(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(string(d), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(string(d), ".tmp-"+key+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), p)
}

// accountKeyName is the Storage key of the account key (PKCS #8 PEM).
const accountKeyName = "acme-account.key"

// SharedAccount is one ACME account for several Managers. Without it each
// Manager loads the account key from Storage on its own, and Managers that
// start together before a key exists (one per route, on a gate's first
// start) each create and register their own: as many accounts as routes,
// against a CA that limits new accounts per address. With it the key is
// loaded or created, and registered, once, under a lock, by whichever
// Manager needs it first. The zero value is ready to use.
type SharedAccount struct {
	mu     sync.Mutex
	client *Client
}

// Manager keeps one certificate for Names: it loads it from Storage,
// obtains a new one when it is missing, does not cover every name, or
// is due for renewal (RenewBefore), and serves it through GetCertificate.
// Set the fields, wire GetCertificate (and HTTP01, if used) into the
// listeners, then start Run in a goroutine. The account key is created on
// first use and kept in Storage.
type Manager struct {
	DirectoryURL string       // ACME directory; required
	Names        []string     // DNS names on the certificate; required
	Storage      Storage      // required
	Contact      []string     // optional "mailto:" URLs for the account
	HTTPClient   *http.Client // optional, see Client.HTTPClient

	// Account, if set, is shared with other Managers; they must all use the
	// same DirectoryURL, Storage, Contact and HTTPClient.
	Account *SharedAccount

	// RenewBefore is how long before expiry to renew; 0 means 30 days. It
	// is never more than a third of the certificate's lifetime: a
	// certificate that lives 30 days or less would otherwise be due the
	// moment it is issued, and the Manager would order one after another
	// until the CA's rate limit stopped it.
	RenewBefore time.Duration
	// now is the clock that decides whether a certificate is due (tests
	// set it; nil means time.Now).
	now func() time.Time
	// pause waits between Run's rounds (tests set it; init makes it sleep).
	pause func(context.Context, time.Duration) error
	// TLSALPN answers TLS-ALPN-01 through GetCertificate. Nil means a
	// private solver; set it to share one solver between Managers.
	TLSALPN *TLSALPN01Solver
	// HTTP01, if set, is offered as a fallback after TLS-ALPN-01; the
	// caller serves it on port 80.
	HTTP01 *HTTP01Solver
	// Logf, if set, receives the account's URL when it is first used,
	// renewal progress and errors; every line begins with "acme: ".
	Logf func(format string, args ...any)

	initOnce sync.Once
	alpn     *TLSALPN01Solver

	obtainMu sync.Mutex // serializes Obtain
	client   *Client
	unsaved  []byte // the bundle being served, while Storage has not taken it

	mu   sync.RWMutex
	cert *tls.Certificate
}

func (m *Manager) init() {
	m.initOnce.Do(func() {
		m.alpn = m.TLSALPN
		if m.alpn == nil {
			m.alpn = &TLSALPN01Solver{}
		}
		if m.pause == nil {
			m.pause = sleep
		}
	})
}

func (m *Manager) logf(format string, args ...any) {
	if m.Logf != nil {
		m.Logf(format, args...)
	}
}

func (m *Manager) renewBefore() time.Duration {
	if m.RenewBefore > 0 {
		return m.RenewBefore
	}
	return 30 * 24 * time.Hour
}

// certName is the Storage key of the certificate bundle (CertKey of the
// first name).
func (m *Manager) certName() string { return CertKey(m.Names[0]) }

// CertKey is the Storage key under which a Manager whose first name is
// name keeps its certificate bundle (the chain and its private key): the
// name in lower case, with a wildcard's "*" spelled "_", and ".pem".
func CertKey(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "*", "_") + ".pem"
}

// GetCertificate is for tls.Config.GetCertificate. It answers TLS-ALPN-01
// validation connections from the solver and serves the current certificate
// otherwise; before the first certificate exists it returns an error. Add
// ALPNProto to tls.Config.NextProtos so validation can reach it.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.init()
	if IsALPNChallenge(hello) {
		return m.alpn.GetCertificate(hello)
	}
	m.mu.RLock()
	c := m.cert
	m.mu.RUnlock()
	if c == nil {
		return nil, errors.New("acme: no certificate yet for " + strings.Join(m.Names, ", "))
	}
	return c, nil
}

// Certificate returns the current certificate, or nil.
func (m *Manager) Certificate() *tls.Certificate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cert
}

// errNotNow is the error for a certificate from the CA that has ended or not
// begun, while the one held is valid.
var errNotNow = errors.New("acme: the CA issued a certificate that isn't valid now; the one held stays in use; is this host's clock right?")

// Obtain makes sure a valid certificate is loaded: from Storage when the
// stored one is good, otherwise from the CA (then saved to Storage; one that
// Storage doesn't take is served all the same, and saved by a later call).
// It returns the time at which the certificate should be renewed.
func (m *Manager) Obtain(ctx context.Context) (renewAt time.Time, err error) {
	m.init()
	if len(m.Names) == 0 || m.Storage == nil || m.DirectoryURL == "" {
		return time.Time{}, errors.New("acme: Manager needs DirectoryURL, Names and Storage")
	}
	m.obtainMu.Lock()
	defer m.obtainMu.Unlock()

	if c := m.Certificate(); c != nil && m.good(c.Leaf) {
		m.save(ctx)
		return m.renewAt(c.Leaf), nil
	}
	if b, err := m.Storage.Get(ctx, m.certName()); err == nil {
		if c, err := parseBundle(b); err == nil && m.good(c.Leaf) {
			m.set(c)
			m.unsaved = nil
			return m.renewAt(c.Leaf), nil
		} else if err == nil && m.valid(c.Leaf) && !m.validHeld() {
			m.set(c) // due for renewal, and good until there is another
			m.unsaved = nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, err
	}

	cl, err := m.account(ctx)
	if err != nil {
		return time.Time{}, err
	}
	solvers := []Solver{m.alpn}
	if m.HTTP01 != nil {
		solvers = append(solvers, m.HTTP01)
	}
	m.logf("acme: requesting certificate for %s", strings.Join(m.Names, ", "))
	ic, err := cl.ObtainCertificate(ctx, m.Names, solvers...)
	if err != nil {
		return time.Time{}, err
	}
	bundle := append(append([]byte{}, ic.KeyPEM...), ic.ChainPEM...)
	c, err := parseBundle(bundle)
	if err != nil {
		return time.Time{}, err
	}
	// One for other names is no use to anyone who connects: the certificate
	// held, if any, goes on being served, and stays the one in Storage.
	if err := m.covers(c.Leaf); err != nil {
		return time.Time{}, fmt.Errorf("acme: the CA issued a certificate that is not for every name asked for: %w", err)
	}
	// Nor is one that has ended or not begun, as long as the one held is
	// valid. Without such a one it is served: this host's clock may be wrong.
	if !m.valid(c.Leaf) && m.validHeld() {
		return time.Time{}, fmt.Errorf("%w: it is for %s to %s, and here it is %s", errNotNow,
			c.Leaf.NotBefore.UTC().Format(time.RFC3339), c.Leaf.NotAfter.UTC().Format(time.RFC3339), m.time().UTC().Format(time.RFC3339))
	}
	m.set(c)
	m.logf("acme: certificate for %s valid until %s", strings.Join(m.Names, ", "), c.Leaf.NotAfter.UTC().Format(time.RFC3339))
	m.unsaved = bundle
	m.save(ctx)
	return m.renewAt(c.Leaf), nil
}

// save stores the certificate being served, if Storage doesn't have it. That
// it can't be stored (a full disk) is no reason to serve another, or to ask
// the CA for one, whose rate limit each one counts against.
func (m *Manager) save(ctx context.Context) {
	if m.unsaved == nil {
		return
	}
	if err := m.Storage.Put(ctx, m.certName(), m.unsaved); err != nil {
		m.logf("acme: %s: the certificate is in use, but it can't be stored: after a restart there would have to be another: %v", strings.Join(m.Names, ", "), err)
		return
	}
	m.unsaved = nil
}

func (m *Manager) saved() bool {
	m.obtainMu.Lock()
	defer m.obtainMu.Unlock()
	return m.unsaved == nil
}

// Run calls Obtain now and again whenever renewal is due, retrying failures
// with backoff (1 minute doubling to 1 hour), until ctx is done. It always
// returns ctx.Err().
func (m *Manager) Run(ctx context.Context) error {
	backoff := time.Minute
	for {
		next, err := m.Obtain(ctx)
		var wait time.Duration
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			wait = backoff
			backoff = min(2*backoff, time.Hour)
			if errors.Is(err, errNotNow) {
				// The one held is valid, and each try is a certificate that
				// counts against the CA's rate limit.
				wait = min(max(m.Certificate().Leaf.NotAfter.Sub(m.time()), time.Minute), 12*time.Hour)
			}
			m.logf("acme: %s: %v (retrying in %s)", strings.Join(m.Names, ", "), err, wait.Round(time.Second))
		} else if left := next.Sub(m.time()); left <= 0 {
			// Just issued, and due for renewal already: this host's clock is
			// ahead, or the CA dated it in the past. It is served, but
			// asking for another a minute later, and again, would only use
			// up the CA's rate limit.
			m.logf("acme: %s: the certificate just issued is already due for renewal; is this host's clock right? (trying again in %s)", strings.Join(m.Names, ", "), backoff)
			wait = backoff
			backoff = min(2*backoff, time.Hour)
		} else if !m.saved() {
			wait = backoff
			backoff = min(2*backoff, time.Hour)
		} else {
			backoff = time.Minute
			// Re-check at least twice a day so clock jumps and storage
			// changes by another process are picked up.
			wait = min(max(left, time.Minute), 12*time.Hour)
		}
		if err := m.pause(ctx, wait); err != nil {
			return err
		}
	}
}

// time is the time by which a certificate is due.
func (m *Manager) time() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *Manager) set(c *tls.Certificate) {
	m.mu.Lock()
	m.cert = c
	m.mu.Unlock()
}

func (m *Manager) renewAt(leaf *x509.Certificate) time.Time {
	return leaf.NotAfter.Add(-min(m.renewBefore(), leaf.NotAfter.Sub(leaf.NotBefore)/3))
}

// good reports whether leaf covers every name and isn't due for renewal.
func (m *Manager) good(leaf *x509.Certificate) bool {
	return leaf != nil && m.time().Before(m.renewAt(leaf)) && m.covers(leaf) == nil
}

// valid reports whether leaf covers every name and is within its dates.
func (m *Manager) valid(leaf *x509.Certificate) bool {
	now := m.time()
	return leaf != nil && !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter) && m.covers(leaf) == nil
}

// validHeld reports whether the certificate being served is valid.
func (m *Manager) validHeld() bool {
	c := m.Certificate()
	return c != nil && m.valid(c.Leaf)
}

// covers reports the first of Names that leaf is not for.
func (m *Manager) covers(leaf *x509.Certificate) error {
	for _, n := range m.Names {
		if err := leaf.VerifyHostname(n); err != nil {
			return err
		}
	}
	return nil
}

// account returns a registered Client: its own, or the shared account's.
func (m *Manager) account(ctx context.Context) (*Client, error) {
	if m.client != nil {
		return m.client, nil
	}
	if a := m.Account; a != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.client == nil {
			cl, err := m.register(ctx)
			if err != nil {
				return nil, err
			}
			a.client = cl
		}
		m.client = a.client
		return m.client, nil
	}
	cl, err := m.register(ctx)
	if err != nil {
		return nil, err
	}
	m.client = cl
	return cl, nil
}

// register loads the account key from Storage, creating it if there is
// none, and registers it with the CA (which answers with the existing
// account for a key it knows).
func (m *Manager) register(ctx context.Context) (*Client, error) {
	var key *ecdsa.PrivateKey
	b, err := m.Storage.Get(ctx, accountKeyName)
	switch {
	case err == nil:
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("acme: stored account key is not PEM")
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("acme: stored account key: %w", err)
		}
		var ok bool
		if key, ok = k.(*ecdsa.PrivateKey); !ok || checkKey(key) != nil {
			return nil, errKey
		}
	case errors.Is(err, fs.ErrNotExist):
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := m.Storage.Put(ctx, accountKeyName, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	cl := &Client{DirectoryURL: m.DirectoryURL, Key: key, HTTPClient: m.HTTPClient}
	a, err := cl.Register(ctx, m.Contact...)
	if err != nil {
		return nil, err
	}
	// For the names' CAA records, which can bind them to it (RFC 8657).
	m.logf("acme: account %s", a.URL)
	return cl, nil
}

// parseBundle reads a PEM private key followed by the certificate chain.
func parseBundle(b []byte) (*tls.Certificate, error) {
	c, err := tls.X509KeyPair(b, b)
	if err != nil {
		return nil, err
	}
	if c.Leaf == nil {
		if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return nil, err
		}
	}
	return &c, nil
}
