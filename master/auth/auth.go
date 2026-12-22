// SPDX-License-Identifier: BSD-2-Clause

// Package auth implements master sign-in (docs/spec.md §3a, §3b):
// one-time registration links, hardware-key registration and sign-in
// ceremonies, sessions, and the classical-authentication sunset.
package auth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/ratelimit"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/identity"
	"github.com/team-mirae/subspace/master/store"
)

// Durations.
const (
	ChallengeTTL   = 5 * time.Minute
	SessionTTL     = 12 * time.Hour
	DefaultLinkTTL = time.Hour
	MaxLinkTTL     = 7 * 24 * time.Hour
	StepUpWindow   = 5 * time.Minute // spec §3a "Step-up"
)

// Key uses per user: every assertion that verifies (a sign-in, a step-up,
// an approval) is a commit and an audit row. A burst of useBurst, then one
// per useEvery: far more than a person touches a key, far less than a
// script with a software key needs to flush the audit journal (finding
// #43).
const (
	useBurst = 60
	useEvery = 10 * time.Second
)

// Errors shown to users. They are deliberately generic where detail would
// help an attacker (unknown user vs. wrong key).
var (
	ErrLinkInvalid     = errors.New("this registration link is invalid, expired or already used")
	ErrSignInFailed    = errors.New("sign-in failed")
	ErrClassicalSunset = errors.New("classical security keys are no longer accepted (the post-quantum sunset has passed); register a post-quantum key with an admin")
	ErrFlagged         = errors.New("this security key is flagged as possibly cloned; ask an admin to review it")
	ErrNotFresh        = errors.New("please sign in again with your security key to continue")
	ErrNoSession       = errors.New("not signed in")
	ErrBadRequest      = errors.New("bad request")
	ErrTooMany         = errors.New("too many sign-ins and approvals in a short time; wait a minute and try again")
)

// Service is the sign-in service. It is safe for concurrent use.
type Service struct {
	Store *store.Store
	WA    *webauthn.Config
	Env   *hostenv.Env
	// RPName is shown by the browser in its key prompt.
	RPName string
	// Origin is the public base URL, used to build registration links.
	Origin string
	Now    func() time.Time
	// Log receives what maintenance does and fails at (nil: nowhere).
	Log *slog.Logger
	// KeyRules are the role rules for key kinds (master/identity):
	// superadmins (and admins unless AdminPasskeys) register and sign in
	// with hardware keys only, once the network enforces it (keyrule.go).
	KeyRules identity.Settings
	// HardwareAAGUIDs are the authenticator models that count as hardware
	// keys when their attestation chains to one of WA.AttestationRoots
	// (identity.Classify). With none, no new key is a hardware key.
	HardwareAAGUIDs [][16]byte

	secret    []byte     // HMAC key for decoy credential ids (SetDecoyKey)
	decoyKeys []decoyKey // keys nobody holds, one per algorithm (keysToCheck)

	pending ceremonies
	creds   tableCache[*credIndex]
	users   tableCache[*userIndex]
	sunset  sunsetCache
	uses    *ratelimit.Limiter // verified key uses, per user
	recent  recentSignIns
	counted counterLog
}

// New returns a sign-in service.
func New(s *store.Store, wa *webauthn.Config, env *hostenv.Env, origin string) *Service {
	sec := make([]byte, 32)
	rand.Read(sec)
	return &Service{Store: s, WA: wa, Env: env, RPName: "subspace", Origin: origin, Now: time.Now,
		secret: sec, decoyKeys: newDecoyKeys(), uses: ratelimit.New(useEvery, useBurst, 100000)}
}

// SetDecoyKey sets the secret the made-up credentials of unknown usernames
// are derived from. A random one (the default) changes at every start,
// while real credential ids never change: asking for a name before and
// after a restart then tells real from made up (finding #66). master
// derives it from the KEK (ca.KEK.Derive), so it is the same at every
// start and after a restore.
func (s *Service) SetDecoyKey(key []byte) { s.secret = append([]byte(nil), key...) }

// decoyKey is a public key, as a COSE_Key, whose private half was thrown
// away: nothing can be signed for it.
type decoyKey struct {
	alg int
	key []byte
}

// newDecoyKeys returns a decoy key for each algorithm a key may use.
func newDecoyKeys() []decoyKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	pt, err := k.PublicKey.Bytes() // 0x04 | X | Y
	if err != nil {
		panic(err)
	}
	// {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
	es := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	es = append(es, pt[1:33]...)
	es = append(es, 0x22, 0x58, 0x20)
	es = append(es, pt[33:65]...)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	// {1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: x}
	ed := append([]byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20}, pub...)
	return []decoyKey{{webauthn.AlgES256, es}, {webauthn.AlgEdDSA, ed}}
}

// checkedKey is a key an assertion is checked against.
type checkedKey struct {
	key    []byte // COSE_Key
	stored bool   // the credential's own key: the one whose answer counts
}

// keysToCheck returns the keys an assertion naming cred is checked against
// (cred is nil for a credential id nobody has): one of each algorithm, the
// stored key for its own and decoy keys for the others. Every assertion
// then costs the same whichever algorithm the named key uses, and whether
// there is one: checked against a P-256 decoy alone, an assertion naming a
// made-up credential was turned down at once when its signature was 64 raw
// bytes, which a real Ed25519 key spends a whole verification on.
func (s *Service) keysToCheck(cred *model.Credential) []checkedKey {
	out := make([]checkedKey, 0, len(s.decoyKeys)+1)
	stored := false
	for _, d := range s.decoyKeys {
		if cred != nil && cred.COSEAlg == d.alg {
			out = append(out, checkedKey{cred.PublicKey, true})
			stored = true
		} else {
			out = append(out, checkedKey{d.key, false})
		}
	}
	if cred != nil && !stored { // an algorithm without a decoy key
		out = append(out, checkedKey{cred.PublicKey, true})
	}
	return out
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// classicalAllowed reports whether classical credentials may be used now.
func (s *Service) classicalAllowed() bool { return s.Env.ClassicalAllowed(s.Now()) }

// allowedAlgs returns the COSE algorithms registration accepts right now:
// after the sunset only post-quantum ones, of which none are supported yet.
func (s *Service) allowedAlgs() []int {
	if s.classicalAllowed() {
		return []int{webauthn.AlgEdDSA, webauthn.AlgES256}
	}
	return nil
}

func (s *Service) addCeremony(c *ceremony, by Client) (string, error) {
	c.counterSeq = s.counted.begin()
	return s.pending.add(c, by, s.Now())
}

func (s *Service) takeCeremony(id, purpose string) (*ceremony, error) {
	return s.pending.take(id, purpose, s.Now())
}

// ---- Registration links ----

// NewRegistrationLink issues a one-time link for username, valid for ttl.
// Links issued for the user earlier and not used stop working: a link that
// went to the wrong place is dealt with by issuing another.
func (s *Service) NewRegistrationLink(actor store.Actor, username string, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = DefaultLinkTTL
	}
	if ttl > MaxLinkTTL {
		return "", time.Time{}, fmt.Errorf("link lifetime is at most %v", MaxLinkTTL)
	}
	tok := randToken(32)
	var exp time.Time
	err := s.Store.Update(actor, "user.register-link", func(tx *store.Tx) error {
		u, ok := s.userNamed(tx, username)
		if !ok {
			return fmt.Errorf("no user %q", username)
		}
		if u.Status != model.UserActive {
			return fmt.Errorf("user %q is suspended", username)
		}
		if u.Role() == model.RoleService {
			return fmt.Errorf("%q is a service account: service accounts never sign in", username)
		}
		if err := voidLinks(tx, u.ID); err != nil {
			return err
		}
		exp = tx.Now().Add(ttl)
		return store.Insert(tx, db.RegLinks, db.RegistrationLink{ID: hashToken(tok), UserID: u.ID, CreatedAt: tx.Now(), ExpiresAt: exp})
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return s.Origin + "/register/" + tok, exp, nil
}

// voidLinks marks every unused registration link of a user as used.
func voidLinks(tx *store.Tx, userID string) error {
	for _, l := range store.Filter(tx, db.RegLinks, func(l *db.RegistrationLink) bool { return l.UserID == userID && l.UsedAt.IsZero() }) {
		l.UsedAt = tx.Now()
		if err := store.Put(tx, db.RegLinks, l); err != nil {
			return err
		}
	}
	return nil
}

// EndUserAccess ends what a user can still sign in or register with: it
// deletes their sessions and voids their unused registration links. Call
// it in the transaction that suspends the user. Suspension alone only
// makes each use fail while it lasts, so resuming the user would revive a
// session cookie (up to 12 hours old) or a link (up to 7 days) that the
// suspension was meant to kill (finding #67).
func EndUserAccess(tx *store.Tx, userID string) error {
	for _, x := range store.Filter(tx, db.Sessions, func(x *model.Session) bool { return x.UserID == userID }) {
		if err := store.Delete(tx, db.Sessions, x.ID); err != nil {
			return err
		}
	}
	return voidLinks(tx, userID)
}

// LinkUser returns the user a valid registration link is for.
func (s *Service) LinkUser(r store.Reader, tok string) (model.User, error) {
	_, u, err := s.linkFor(r, tok)
	return u, err
}

func (s *Service) linkFor(r store.Reader, tok string) (db.RegistrationLink, model.User, error) {
	l, ok := store.Get(r, db.RegLinks, hashToken(tok))
	if !ok || !l.UsedAt.IsZero() || !s.Now().Before(l.ExpiresAt) {
		return l, model.User{}, ErrLinkInvalid
	}
	u, ok := store.Get(r, db.Users, l.UserID)
	if !ok || u.Status != model.UserActive || u.Role() == model.RoleService {
		return l, model.User{}, ErrLinkInvalid
	}
	return l, u, nil
}

// ---- WebAuthn option documents (JSON for the browser) ----

// CreationOptions mirrors PublicKeyCredentialCreationOptionsJSON.
type CreationOptions struct {
	Challenge string `json:"challenge"`
	RP        struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"rp"`
	User struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
	} `json:"user"`
	PubKeyCredParams       []CredParam  `json:"pubKeyCredParams"`
	Timeout                int          `json:"timeout"`
	ExcludeCredentials     []CredDesc   `json:"excludeCredentials"`
	AuthenticatorSelection AuthSelector `json:"authenticatorSelection"`
	Attestation            string       `json:"attestation"`
}

// CredParam is one acceptable algorithm.
type CredParam struct {
	Type string `json:"type"`
	Alg  int    `json:"alg"`
}

// CredDesc identifies a credential.
type CredDesc struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// AuthSelector is authenticatorSelection.
type AuthSelector struct {
	ResidentKey      string `json:"residentKey"`
	UserVerification string `json:"userVerification"`
	// AuthenticatorAttachment is "cross-platform" (a security key, not
	// the device's own authenticator) for an account that must register a
	// hardware key; absent otherwise.
	AuthenticatorAttachment string `json:"authenticatorAttachment,omitempty"`
}

// RequestOptions mirrors PublicKeyCredentialRequestOptionsJSON.
type RequestOptions struct {
	Challenge        string     `json:"challenge"`
	RPID             string     `json:"rpId"`
	Timeout          int        `json:"timeout"`
	AllowCredentials []CredDesc `json:"allowCredentials"`
	UserVerification string     `json:"userVerification"`
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// creationOptions are the browser's instructions for a new key. hardware:
// the account must register a hardware key, so the browser is told to
// offer security keys and not the device's own passkey store.
func (s *Service) creationOptions(u model.User, challenge []byte, existing []model.Credential, hardware bool) CreationOptions {
	var o CreationOptions
	o.Challenge = b64(challenge)
	o.RP.ID, o.RP.Name = s.WA.RPID, s.RPName
	o.User.ID, o.User.Name = b64([]byte(u.ID)), u.Username
	o.User.DisplayName = u.DisplayName
	if o.User.DisplayName == "" {
		o.User.DisplayName = u.Username
	}
	for _, a := range s.allowedAlgs() {
		o.PubKeyCredParams = append(o.PubKeyCredParams, CredParam{"public-key", a})
	}
	o.Timeout = int(ChallengeTTL / time.Millisecond)
	o.ExcludeCredentials = []CredDesc{}
	for _, c := range existing {
		o.ExcludeCredentials = append(o.ExcludeCredentials, CredDesc{"public-key", b64(c.CredentialID)})
	}
	o.AuthenticatorSelection = AuthSelector{ResidentKey: "preferred", UserVerification: "required"}
	if hardware {
		o.AuthenticatorSelection.AuthenticatorAttachment = "cross-platform"
	}
	// With attestation roots every new key is asked what it is, whatever
	// its owner's role: a user's key that proves to be a hardware key is
	// recorded as one, and still counts if the user is made an admin.
	// A key that sends nothing registers as a passkey.
	o.Attestation = "none"
	if s.WA.AttestationRoots != nil {
		o.Attestation = "direct"
	}
	return o
}

func (s *Service) requestOptions(challenge []byte) RequestOptions {
	return RequestOptions{Challenge: b64(challenge), RPID: s.WA.RPID, Timeout: int(ChallengeTTL / time.Millisecond),
		AllowCredentials: []CredDesc{}, UserVerification: "required"}
}

// credentialsOf returns a user's keys that can be asked to sign in.
func (s *Service) credentialsOf(r store.Reader, userID string) []model.Credential {
	return s.credentialsOfUser(r, userID, func(c *model.Credential) bool { return c.Status == model.CredentialActive })
}

// registeredKeys is every key the user ever registered, whatever its
// status: registration excludes them all, since the store refuses a key
// that is already on file (even a removed one). excludedKeys has the one
// exception.
func (s *Service) registeredKeys(r store.Reader, userID string) []model.Credential {
	return s.credentialsOfUser(r, userID, nil)
}

// ---- Registration ceremony ----

// BeginRegistration starts registering a key through a registration link.
func (s *Service) BeginRegistration(token string) (string, CreationOptions, error) {
	return s.BeginRegistrationFrom(Client{}, token)
}

// BeginRegistrationFrom is BeginRegistration for a known client, whose
// pending ceremonies are capped (see Client).
func (s *Service) BeginRegistrationFrom(by Client, token string) (string, CreationOptions, error) {
	if len(s.allowedAlgs()) == 0 {
		return "", CreationOptions{}, ErrClassicalSunset
	}
	var opts CreationOptions
	c := &ceremony{purpose: "register", challenge: make([]byte, 32)}
	rand.Read(c.challenge)
	err := s.Store.View(func(v *store.View) error {
		l, u, err := s.linkFor(v, token)
		if err != nil {
			return err
		}
		if err := s.mayBeginNewKey(v, u); err != nil {
			return err
		}
		c.userID, c.linkID = u.ID, l.ID
		_, hardware := s.keyRule(v, u, "")
		opts = s.creationOptions(u, c.challenge, s.excludedKeys(v, u), hardware)
		return nil
	})
	if err != nil {
		return "", CreationOptions{}, err
	}
	id, err := s.addCeremony(c, by)
	return id, opts, err
}

// RegistrationResponse is what the browser posts back after create().
type RegistrationResponse struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AttestationObject string `json:"attestationObject"`
	} `json:"response"`
}

func unb64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// FinishRegistration verifies the key and stores it, consuming the link.
func (s *Service) FinishRegistration(token, ceremonyID string, resp RegistrationResponse, nickname string) (model.Credential, error) {
	nickname, err := cleanNickname(nickname)
	if err != nil {
		return model.Credential{}, err
	}
	c, err := s.takeCeremony(ceremonyID, "register")
	if err != nil {
		return model.Credential{}, err
	}
	cred, err := s.verifyNewCredential(c, resp, nickname)
	if err != nil {
		return model.Credential{}, err
	}
	err = s.Store.Update(store.Actor{UserID: c.userID, CredentialID: cred.ID, AuthClass: authClass(&cred)}, "credential.register", func(tx *store.Tx) error {
		l, u, err := s.linkFor(tx, token)
		if err != nil || l.ID != c.linkID || u.ID != c.userID {
			return ErrLinkInvalid
		}
		l.UsedAt = tx.Now()
		if err := store.Put(tx, db.RegLinks, l); err != nil {
			return err
		}
		if err := s.checkNewKey(tx, cred); err != nil {
			return err
		}
		// No cap on keys here (see FinishAddKey): a link is an admin's
		// decision, one key each, and the way back in for a user whose
		// keys are all lost.
		cred.Position = s.nextPosition(tx, cred.UserID)
		return store.Insert(tx, db.Credentials, cred)
	})
	return cred, err
}

func (s *Service) verifyNewCredential(c *ceremony, resp RegistrationResponse, nickname string) (model.Credential, error) {
	if len(s.allowedAlgs()) == 0 {
		return model.Credential{}, ErrClassicalSunset
	}
	cd, err1 := unb64(resp.Response.ClientDataJSON)
	ao, err2 := unb64(resp.Response.AttestationObject)
	if resp.Type != "public-key" || errors.Join(err1, err2) != nil {
		return model.Credential{}, ErrBadRequest
	}
	wa := *s.WA
	wa.AllowedAlgs = s.allowedAlgs()
	reg, err := wa.VerifyRegistration(c.challenge, cd, ao)
	if err != nil {
		return model.Credential{}, err
	}
	// What the key is, is decided here and kept: a hardware key (trusted
	// attestation, an approved model, not backup-eligible) or a passkey.
	// Without roots nothing was checked, and the kind stays empty. Whether
	// the user's role may hold such a key is checked where it is stored
	// (checkNewKey).
	kind := ""
	if s.WA.AttestationRoots != nil {
		kind = string(identity.Classify(reg, s.HardwareAAGUIDs))
	}
	return model.Credential{
		ID: db.NewID(), UserID: c.userID, RPID: s.WA.RPID, CredentialID: reg.CredentialID,
		COSEAlg: reg.Alg, PublicKey: reg.PublicKey, AAGUID: reg.AAGUID[:], Kind: kind, SignCount: reg.SignCount,
		Nickname: nickname, Status: model.CredentialActive, CreatedAt: s.Now().UTC(),
	}, nil
}

func authClass(c *model.Credential) string {
	if c.PQ() {
		return model.AuthPQ
	}
	return model.AuthClassical
}

// ---- Sign-in ceremony ----

// BeginLogin starts a sign-in. With an empty username the browser offers
// discoverable credentials; with a username, that user's keys are listed.
// Unknown usernames get stable decoy credential ids so the response doesn't
// reveal which usernames exist.
func (s *Service) BeginLogin(username string) (string, RequestOptions, error) {
	return s.BeginLoginFrom(Client{}, username)
}

// BeginLoginFrom is BeginLogin for a known client, whose pending ceremonies
// are capped (see Client).
func (s *Service) BeginLoginFrom(by Client, username string) (string, RequestOptions, error) {
	c := &ceremony{purpose: "login", challenge: make([]byte, 32)}
	rand.Read(c.challenge)
	o := s.requestOptions(c.challenge)
	if username != "" {
		// The made-up keys are worked out for every name, real or not, so
		// both cost the same (finding #66: real names took longer).
		decoys := s.decoys(username)
		s.Store.View(func(v *store.View) error {
			if u, ok := s.userNamed(v, username); ok {
				for _, c := range s.credentialsOf(v, u.ID) {
					o.AllowCredentials = append(o.AllowCredentials, CredDesc{"public-key", b64(c.CredentialID)})
				}
			}
			return nil
		})
		if len(o.AllowCredentials) == 0 {
			o.AllowCredentials = decoys
		}
	}
	id, err := s.addCeremony(c, by)
	return id, o, err
}

// decoyLengths are common credential id sizes (resident keys, platform
// authenticators, U2F-style key handles, larger key-wrapped handles).
var decoyLengths = []int{16, 20, 32, 48, 64, 64}

// decoyCounts is how many keys a made-up user has, out of 256: mostly one
// to three, now and then more, up to the cap on a real user's keys. (Real
// users were told apart when decoys always numbered two or three.)
var decoyCounts = [...]struct{ below, count int }{
	{52, 1}, {154, 2}, {205, 3}, {230, 4}, {243, 5}, {248, 6}, {251, 7}, {253, 8}, {255, 9}, {256, MaxKeys},
}

// decoys returns stable, made-up credentials for an unknown username that
// look like a real user's: a likely number of keys with ids of common
// lengths, most of them alike (people buy the same key twice), all derived
// from the name and the decoy key.
func (s *Service) decoys(username string) []CredDesc {
	stream := func(label string, n int) []byte {
		var out []byte
		for i := byte(0); len(out) < n; i++ {
			m := hmac.New(sha256.New, s.secret)
			m.Write([]byte(label))
			m.Write([]byte{0, i})
			m.Write([]byte(username))
			out = m.Sum(out)
		}
		return out[:n]
	}
	shape := stream("shape", 2+2*MaxKeys)
	count := 1
	for _, c := range decoyCounts {
		if int(shape[0]) < c.below {
			count = c.count
			break
		}
	}
	usual := decoyLengths[int(shape[1])%len(decoyLengths)]
	out := make([]CredDesc, 0, count)
	for i := range count {
		n := usual
		if shape[2+2*i]%4 == 0 { // one key in four is another model
			n = decoyLengths[int(shape[3+2*i])%len(decoyLengths)]
		}
		out = append(out, CredDesc{"public-key", b64(stream("id"+string(rune('0'+i)), n))})
	}
	return out
}

// AssertionResponse is what the browser posts back after get().
type AssertionResponse struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle"`
	} `json:"response"`
}

// FinishLogin verifies a sign-in and creates a session. It returns the
// session token for the cookie.
func (s *Service) FinishLogin(ceremonyID string, resp AssertionResponse) (string, model.Session, model.User, error) {
	return s.FinishLoginReplacing(ceremonyID, resp, "")
}

// FinishLoginReplacing is FinishLogin for a browser that already holds a
// session cookie (its token is replaces): a step-up (spec §3a), where a
// signed-in user touches their key again. That session ends in the commit
// that creates the new one. Step-ups used to leave it alive, one more
// 12-hour session per touch (finding #67); and the new token takes the old
// one's place rather than the old one being made fresh, so a copy of the
// old cookie gains nothing from the user's touch. Another user's session
// ends too (someone else signing in on a shared browser): its cookie is
// overwritten, and the row would only serve a copy of it.
func (s *Service) FinishLoginReplacing(ceremonyID string, resp AssertionResponse, replaces string) (string, model.Session, model.User, error) {
	c, err := s.takeCeremony(ceremonyID, "login")
	if err != nil {
		return "", model.Session{}, model.User{}, err
	}
	s.recent.load(s.Store) // before this sign-in is in the journal
	cred, user, err := s.verifyAssertion(c, resp, "auth.login")
	if err != nil {
		return "", model.Session{}, model.User{}, err
	}
	tok := randToken(32)
	now := s.Now().UTC()
	sess := model.Session{ID: hashToken(tok), UserID: user.ID, CredentialID: cred.ID, AuthClass: authClass(&cred),
		IssuedAt: now, ExpiresAt: now.Add(SessionTTL)}
	// spec §3b: classical sessions end exactly at the cutoff.
	if sess.AuthClass == model.AuthClassical && sess.ExpiresAt.After(s.Env.Cutoff) {
		sess.ExpiresAt = s.Env.Cutoff
	}
	by := store.Actor{UserID: user.ID, CredentialID: cred.ID, AuthClass: sess.AuthClass}
	err = s.Store.Update(by, "session.create", func(tx *store.Tx) error {
		// The user and the key are read again here: a suspension (or a
		// key removed or flagged) that committed since the assertion was
		// checked has ended every session the user had, and must not
		// leave this one behind, to come back when the user is resumed.
		if !s.Stands(tx, by) {
			return ErrSignInFailed
		}
		if replaces != "" {
			if old, ok := store.Get(tx, db.Sessions, hashToken(replaces)); ok {
				if err := store.Delete(tx, db.Sessions, old.ID); err != nil {
					return err
				}
			}
		}
		return store.Insert(tx, db.Sessions, sess)
	})
	if err != nil {
		return "", model.Session{}, model.User{}, err
	}
	s.recent.add(user.ID, SignIn{Time: cred.LastUsedAt, CredentialID: cred.ID})
	return tok, sess, user, nil
}

// Stands reports whether what by, a user and the key they touched, signed
// for still counts as r has them: the user is active, and the key one they
// could sign in with now. An assertion is checked before the transaction
// that acts on it, and another commit may come in between (the user
// suspended, their keys reset, this one removed or flagged): whatever acts
// on one asks again in its own transaction.
func (s *Service) Stands(r store.Reader, by store.Actor) bool {
	u, ok := store.Get(r, db.Users, by.UserID)
	if !ok || u.Status != model.UserActive || u.Role() == model.RoleService {
		return false
	}
	c, ok := store.Get(r, db.Credentials, by.CredentialID)
	return ok && c.UserID == u.ID && s.usableBy(r, u, &c)
}

// testHookBeforeUse, if set, runs between an assertion's verification and
// the commit that records it (tests put another commit there).
var testHookBeforeUse func()

// verifyAssertion checks an assertion against the stored credential and
// records the use (counter, last used, or the clone flag).
//
// Until the signature has verified, every failure is ErrSignInFailed and
// costs the same: the caller has shown nothing yet, and a different answer
// for a key that is unknown, removed, flagged or past the sunset would tell
// anyone which credential ids (and so which usernames) are real (finding
// #66). Once it has verified, the caller holds the key and is told what is
// wrong with it.
func (s *Service) verifyAssertion(c *ceremony, resp AssertionResponse, action string) (model.Credential, model.User, error) {
	rawID, err1 := unb64(resp.RawID)
	cd, err2 := unb64(resp.Response.ClientDataJSON)
	ad, err3 := unb64(resp.Response.AuthenticatorData)
	sig, err4 := unb64(resp.Response.Signature)
	uh, err5 := unb64(resp.Response.UserHandle)
	if resp.Type != "public-key" || errors.Join(err1, err2, err3, err4, err5) != nil {
		return model.Credential{}, model.User{}, ErrBadRequest
	}
	var cred model.Credential
	var user model.User
	var known bool
	// The hardware-key rule, as it stands for this key and its owner's
	// role now (not as it stood when the key registered: a user who was
	// made an admin since is held to it).
	var short, refused bool
	s.Store.View(func(v *store.View) error {
		if cred, known = s.credentialByRawID(v, s.WA.RPID, rawID); known {
			user, known = store.Get(v, db.Users, cred.UserID)
		}
		if known {
			short, refused = s.keyRule(v, user, cred.Kind)
		}
		return nil
	})
	// The same checks whether a key is on file or not, and whichever
	// algorithm it uses (keysToCheck).
	var named *model.Credential
	if known {
		named = &cred
	}
	var as *webauthn.Assertion
	err := error(ErrSignInFailed)
	for _, k := range s.keysToCheck(named) {
		if k.stored {
			as, err = s.WA.VerifyAssertion(c.challenge, cd, ad, sig, k.key, cred.SignCount)
		} else {
			s.WA.VerifyAssertion(c.challenge, cd, ad, sig, k.key, 0)
		}
	}
	if !known {
		return model.Credential{}, model.User{}, ErrSignInFailed
	}
	if err != nil {
		return cred, user, ErrSignInFailed
	}
	switch {
	case cred.Status != model.CredentialActive || user.Status != model.UserActive || user.Role() == model.RoleService:
		return cred, user, ErrSignInFailed
	case c.userID != "" && c.userID != user.ID:
		return cred, user, ErrSignInFailed
	case len(uh) > 0 && string(uh) != user.ID:
		return cred, user, ErrSignInFailed
	case refused:
		// A superadmin's or admin's key that is not a hardware key. The
		// caller holds it and is told why it does nothing for them.
		return cred, user, ErrHardwareKeyNeeded
	case cred.Flagged != "":
		return cred, user, ErrFlagged
	case !cred.PQ() && !s.classicalAllowed():
		return cred, user, ErrClassicalSunset
	}
	// Counted only now: a limit that anyone could run into with a
	// credential id alone would let them keep its owner out.
	if ok, _ := s.uses.Allow(user.ID, s.Now()); !ok {
		return cred, user, ErrTooMany
	}
	actor := store.Actor{UserID: user.ID, CredentialID: cred.ID, AuthClass: authClass(&cred)}
	if testHookBeforeUse != nil {
		testHookBeforeUse()
	}
	// The counter is judged here, in the commit, where nothing can come in
	// between: the assertion was checked against the counter read above,
	// and another assertion of the same key may have been recorded since
	// (as.CloneWarning says only that this one is not past that reading).
	// Writing a lower counter over a higher one would move it backwards,
	// and the clone check with it.
	var raced bool
	var regressed uint32 // the counter this assertion did not get past
	err = s.Store.Update(actor, action, func(tx *store.Tx) error {
		cur, ok := store.Get(tx, db.Credentials, cred.ID)
		if !ok || cur.Status != model.CredentialActive || cur.Flagged != "" {
			return ErrSignInFailed
		}
		if (as.SignCount != 0 || cur.SignCount != 0) && as.SignCount <= cur.SignCount {
			// Not past the stored counter. If it isn't past the counter
			// stored when this ceremony's challenge was issued either, the
			// key went backwards: spec §3a, flag the credential and alert
			// an admin; refuse the sign-in (fail closed). Otherwise the key
			// signed this assertion before another of its own that was
			// recorded first (two tabs, a sign-in and an approval):
			// refused, and no reason to call the key cloned.
			then, known := s.counted.atBegin(cur.ID, c.counterSeq, cur.SignCount)
			if !known || as.SignCount > then {
				raced = true
				return ErrSignInFailed
			}
			regressed = then
			return errCounterRegressed
		}
		s.counted.record(cur.ID, cur.SignCount)
		cur.SignCount, cur.LastUsedAt = as.SignCount, tx.Now()
		cred = cur
		return store.Put(tx, db.Credentials, cur)
	})
	switch {
	case raced:
		return cred, user, ErrSignInFailed
	case err == nil && short && action == "auth.login" && s.Log != nil:
		s.Log.Warn("a superadmin or admin signed in with a key that is not a hardware key (allowed: hardware_keys is not enforced)",
			"user", user.Username, "role", user.Role(), "key", cred.Label())
	case errors.Is(err, errCounterRegressed):
		s.Store.Update(actor, "credential.flag", func(tx *store.Tx) error {
			cur, ok := store.Get(tx, db.Credentials, cred.ID)
			if !ok || cur.Flagged != "" {
				return nil
			}
			cur.Flagged = fmt.Sprintf("signature counter %d did not increase past %d at %s", as.SignCount, regressed, tx.Now().Format(time.RFC3339))
			return store.Put(tx, db.Credentials, cur)
		})
		return cred, user, ErrFlagged
	}
	return cred, user, err
}

// errCounterRegressed ends the commit of an assertion whose signature
// counter went backwards; the flag is committed on its own.
var errCounterRegressed = errors.New("signature counter went backwards")

// ---- Sessions ----

// Session returns the live session and user for a cookie token.
func (s *Service) Session(token string) (model.Session, model.User, error) {
	var sess model.Session
	var user model.User
	err := s.Store.View(func(v *store.View) error {
		var ok bool
		sess, ok = store.Get(v, db.Sessions, hashToken(token))
		if !ok || !s.Now().Before(sess.ExpiresAt) {
			return ErrNoSession
		}
		if sess.AuthClass == model.AuthClassical && !s.classicalAllowed() {
			return ErrNoSession
		}
		if user, ok = store.Get(v, db.Users, sess.UserID); !ok || user.Status != model.UserActive {
			return ErrNoSession
		}
		c, ok := store.Get(v, db.Credentials, sess.CredentialID)
		if !ok || c.Status != model.CredentialActive || c.Flagged != "" {
			return ErrNoSession
		}
		// A session made with a key that could not sign the user in now
		// ends: when the hardware-key rule starts to be enforced, and
		// when a user becomes an admin.
		if _, refused := s.keyRule(v, user, c.Kind); refused {
			return ErrNoSession
		}
		return nil
	})
	return sess, user, err
}

// Fresh reports whether a session was created within the step-up window.
func (s *Service) Fresh(sess model.Session) bool { return s.Now().Sub(sess.IssuedAt) <= StepUpWindow }

// Logout deletes the session, live or not: one refused only for now (its
// key flagged, the hardware-key rule enforced, the classical cutoff
// reached) would come back for any copy of the cookie when that is undone.
func (s *Service) Logout(token string) error {
	var sess model.Session
	var ok bool
	s.Store.View(func(v *store.View) error {
		sess, ok = store.Get(v, db.Sessions, hashToken(token))
		return nil
	})
	if !ok {
		return nil
	}
	return s.Store.Update(store.Actor{UserID: sess.UserID, CredentialID: sess.CredentialID, AuthClass: sess.AuthClass}, "session.logout", func(tx *store.Tx) error {
		if _, ok := store.Get(tx, db.Sessions, sess.ID); !ok {
			return nil // ended meanwhile
		}
		return store.Delete(tx, db.Sessions, sess.ID)
	})
}

// ---- Adding another key while signed in ----

// Purposes of the bound ceremonies (BeginBound) that approve changes to
// what can sign in or join the mesh as a user: adding a key, removing one,
// approving an enrollment. A fresh session approved these until round 8
// (#210), and anyone holding the cookie in its first five minutes could
// add a key of their own, remove the user's others, or enroll a device of
// theirs as the user's. Renaming one of the user's nodes is one too: the
// node's certificates are revoked, and its old name is free for others.
const (
	PurposeAddKey     = "key-add"
	PurposeRemoveKey  = "key-remove"
	PurposeEnroll     = "enroll-approve"
	PurposeRenameNode = "node-rename"
)

// Approval is an assertion made in a bound ceremony (BeginBound) for one
// act: the ceremony id and the key's answer.
type Approval struct {
	Ceremony  string            `json:"ceremony"`
	Assertion AssertionResponse `json:"credential"`
}

// ErrApprovalNeeded means an act was asked for without the key assertion
// made for it (a page from before this change, still open).
var ErrApprovalNeeded = errors.New("this page is out of date; reload it and try again")

// Approve verifies ap, made in a ceremony BeginBound started for purpose
// and binding, and returns who approved (FinishBound). The transaction that
// makes the change asks Stands whether that still counts.
func (s *Service) Approve(sess model.Session, ap Approval, purpose string, binding []byte) (store.Actor, error) {
	if ap.Ceremony == "" {
		return store.Actor{}, ErrApprovalNeeded
	}
	by, err := s.FinishBound(sess, ap.Ceremony, ap.Assertion, purpose, binding)
	if err == nil && testHookApproved != nil {
		testHookApproved()
	}
	return by, err
}

// testHookApproved, if set, runs once an approval has been verified, before
// the commit it is for (tests put another commit there).
var testHookApproved func()

// BeginAddKey starts registering an additional key: id and opts are the
// new key's registration, and approval and approvalOpts the assertion by
// one of the user's keys that approves adding it (PurposeAddKey, bound to
// this registration). FinishAddKey needs both.
func (s *Service) BeginAddKey(sess model.Session, user model.User) (id string, opts CreationOptions, approval string, approvalOpts RequestOptions, err error) {
	id, opts, err = s.beginAddKey(sess, user)
	if err != nil {
		return "", CreationOptions{}, "", RequestOptions{}, err
	}
	approval, approvalOpts, err = s.BeginBound(sess, user, PurposeAddKey, []byte(id))
	if err != nil {
		return "", CreationOptions{}, "", RequestOptions{}, err
	}
	return id, opts, approval, approvalOpts, nil
}

func (s *Service) beginAddKey(sess model.Session, user model.User) (string, CreationOptions, error) {
	if sess.UserID != user.ID {
		return "", CreationOptions{}, ErrNoSession
	}
	if len(s.allowedAlgs()) == 0 {
		return "", CreationOptions{}, ErrClassicalSunset
	}
	c := &ceremony{purpose: "addkey", challenge: make([]byte, 32), userID: user.ID}
	rand.Read(c.challenge)
	var opts CreationOptions
	err := s.Store.View(func(v *store.View) error {
		if err := s.mayAddKey(v, user.ID); err != nil {
			return err
		}
		if err := s.mayBeginNewKey(v, user); err != nil {
			return err
		}
		_, hardware := s.keyRule(v, user, "")
		opts = s.creationOptions(user, c.challenge, s.excludedKeys(v, user), hardware)
		return nil
	})
	if err != nil {
		return "", CreationOptions{}, err
	}
	id, err := s.addCeremony(c, Client{UserID: user.ID})
	return id, opts, err
}

// FinishAddKey stores the additional key registered in ceremony
// ceremonyID, on ap: an assertion by one of the user's keys made for it
// (BeginAddKey). The registration ceremony is spent whatever the outcome.
func (s *Service) FinishAddKey(sess model.Session, ceremonyID string, resp RegistrationResponse, nickname string, ap Approval) (model.Credential, error) {
	nickname, err := cleanNickname(nickname)
	if err != nil {
		return model.Credential{}, err
	}
	c, err := s.takeCeremony(ceremonyID, "addkey")
	if err != nil {
		return model.Credential{}, err
	}
	if c.userID != sess.UserID {
		return model.Credential{}, ErrNoSession
	}
	approver, err := s.Approve(sess, ap, PurposeAddKey, []byte(ceremonyID))
	if err != nil {
		return model.Credential{}, err
	}
	cred, err := s.verifyNewCredential(c, resp, nickname)
	if err != nil {
		return model.Credential{}, err
	}
	err = s.Store.Update(approver, "credential.add", func(tx *store.Tx) error {
		// A key added after its user was cut off would outlast it.
		if !s.Stands(tx, approver) {
			return ErrSignInFailed
		}
		if err := s.mayAddKey(tx, cred.UserID); err != nil {
			return err
		}
		if err := s.checkNewKey(tx, cred); err != nil {
			return err
		}
		cred.Position = s.nextPosition(tx, cred.UserID)
		return store.Insert(tx, db.Credentials, cred)
	})
	return cred, err
}
