// SPDX-License-Identifier: BSD-2-Clause

// Package auth implements hyperspace sign-in (docs/spec.md §3a, §3b):
// one-time registration links, hardware-key registration and sign-in
// ceremonies, sessions, and the classical-authentication sunset.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/hostenv"
	"github.com/team-mirae/subspace/server/store"
	"github.com/team-mirae/subspace/server/webauthn"
)

// Durations.
const (
	ChallengeTTL       = 5 * time.Minute
	SessionTTL         = 12 * time.Hour
	DefaultLinkTTL     = time.Hour
	MaxLinkTTL         = 7 * 24 * time.Hour
	StepUpWindow       = 5 * time.Minute // spec §3a "Step-up"
	maxPendingCeremony = 10000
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

	secret []byte // HMAC key for decoy credential ids

	mu         sync.Mutex
	ceremonies map[string]*ceremony
	order      []string // ceremony ids, oldest first (may hold taken ones)
}

type ceremony struct {
	purpose   string // "register", "login", "addkey"
	challenge []byte
	userID    string
	linkID    string // register
	expires   time.Time
}

// New returns a sign-in service.
func New(s *store.Store, wa *webauthn.Config, env *hostenv.Env, origin string) *Service {
	sec := make([]byte, 32)
	rand.Read(sec)
	return &Service{Store: s, WA: wa, Env: env, RPName: "subspace", Origin: origin, Now: time.Now,
		secret: sec, ceremonies: map[string]*ceremony{}}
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

func (s *Service) addCeremony(c *ceremony) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	for id, x := range s.ceremonies {
		if now.After(x.expires) {
			delete(s.ceremonies, id)
		}
	}
	// Full: shed the oldest entries, never a random one, so a flood can
	// only push out ceremonies older than the flood (the web layer also
	// limits begin calls per client address).
	for len(s.ceremonies) >= maxPendingCeremony && len(s.order) > 0 {
		delete(s.ceremonies, s.order[0])
		s.order = s.order[1:]
	}
	if len(s.order) > 2*maxPendingCeremony { // drop ids already taken
		live := make([]string, 0, len(s.ceremonies))
		for _, id := range s.order {
			if _, ok := s.ceremonies[id]; ok {
				live = append(live, id)
			}
		}
		s.order = live
	}
	id := randToken(16)
	c.expires = now.Add(ChallengeTTL)
	s.ceremonies[id] = c
	s.order = append(s.order, id)
	return id
}

// takeCeremony removes and returns a pending ceremony: every challenge is
// single use, whether the attempt succeeds or not.
func (s *Service) takeCeremony(id, purpose string) (*ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.ceremonies[id]
	delete(s.ceremonies, id)
	if !ok || c.purpose != purpose || s.Now().After(c.expires) {
		return nil, errors.New("the request expired; please try again")
	}
	return c, nil
}

// ---- Registration links ----

// NewRegistrationLink issues a one-time link for username, valid for ttl.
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
		u, ok := userByName(tx, username)
		if !ok {
			return fmt.Errorf("no user %q", username)
		}
		if u.Status != model.UserActive {
			return fmt.Errorf("user %q is suspended", username)
		}
		exp = tx.Now().Add(ttl)
		return store.Insert(tx, db.RegLinks, db.RegistrationLink{ID: hashToken(tok), UserID: u.ID, CreatedAt: tx.Now(), ExpiresAt: exp})
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return s.Origin + "/register/" + tok, exp, nil
}

func userByName(r store.Reader, name string) (model.User, bool) {
	us := store.Filter(r, db.Users, func(u *model.User) bool { return u.Username == name })
	if len(us) != 1 {
		return model.User{}, false
	}
	return us[0], true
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
	if !ok || u.Status != model.UserActive {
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

func (s *Service) creationOptions(u model.User, challenge []byte, existing []model.Credential) CreationOptions {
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
	o.Attestation = "none"
	if s.WA.AttestationRoots != nil {
		o.Attestation = "direct"
	}
	return o
}

func credentialsOf(r store.Reader, userID string) []model.Credential {
	return store.Filter(r, db.Credentials, func(c *model.Credential) bool {
		return c.UserID == userID && c.Status == model.CredentialActive
	})
}

// registeredKeys is every key the user ever registered, whatever its
// status: registration excludes them all, since the store refuses a key
// that is already on file (even a removed one).
func registeredKeys(r store.Reader, userID string) []model.Credential {
	return store.Filter(r, db.Credentials, func(c *model.Credential) bool { return c.UserID == userID })
}

// ---- Registration ceremony ----

// BeginRegistration starts registering a key through a registration link.
func (s *Service) BeginRegistration(token string) (string, CreationOptions, error) {
	if len(s.allowedAlgs()) == 0 {
		return "", CreationOptions{}, ErrClassicalSunset
	}
	var opts CreationOptions
	var id string
	err := s.Store.View(func(v *store.View) error {
		l, u, err := s.linkFor(v, token)
		if err != nil {
			return err
		}
		ch := make([]byte, 32)
		rand.Read(ch)
		opts = s.creationOptions(u, ch, registeredKeys(v, u.ID))
		id = s.addCeremony(&ceremony{purpose: "register", challenge: ch, userID: u.ID, linkID: l.ID})
		return nil
	})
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
		cred.Position = nextPosition(tx, cred.UserID)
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
	return model.Credential{
		ID: db.NewID(), UserID: c.userID, RPID: s.WA.RPID, CredentialID: reg.CredentialID,
		COSEAlg: reg.Alg, PublicKey: reg.PublicKey, AAGUID: reg.AAGUID[:], SignCount: reg.SignCount,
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
	ch := make([]byte, 32)
	rand.Read(ch)
	o := RequestOptions{Challenge: b64(ch), RPID: s.WA.RPID, Timeout: int(ChallengeTTL / time.Millisecond),
		AllowCredentials: []CredDesc{}, UserVerification: "required"}
	if username != "" {
		s.Store.View(func(v *store.View) error {
			if u, ok := userByName(v, username); ok {
				for _, c := range credentialsOf(v, u.ID) {
					o.AllowCredentials = append(o.AllowCredentials, CredDesc{"public-key", b64(c.CredentialID)})
				}
			}
			return nil
		})
		if len(o.AllowCredentials) == 0 {
			o.AllowCredentials = s.decoys(username)
		}
	}
	return s.addCeremony(&ceremony{purpose: "login", challenge: ch}), o, nil
}

// decoyLengths are common credential id sizes (resident keys, platform
// authenticators, U2F-style key handles, larger key-wrapped handles).
var decoyLengths = []int{16, 20, 32, 48, 64, 64}

// decoys returns stable, made-up credentials for an unknown username that
// look like a real user's: two or three keys (users are asked to register
// at least two) with ids of common lengths, all derived from the name.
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
	shape := stream("shape", 4)
	count := 2
	if shape[0]%4 == 0 {
		count = 3
	}
	out := make([]CredDesc, 0, count)
	for i := range count {
		n := decoyLengths[int(shape[1+i])%len(decoyLengths)]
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
	c, err := s.takeCeremony(ceremonyID, "login")
	if err != nil {
		return "", model.Session{}, model.User{}, err
	}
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
	err = s.Store.Update(store.Actor{UserID: user.ID, CredentialID: cred.ID, AuthClass: sess.AuthClass}, "session.create", func(tx *store.Tx) error {
		return store.Insert(tx, db.Sessions, sess)
	})
	if err != nil {
		return "", model.Session{}, model.User{}, err
	}
	return tok, sess, user, nil
}

// verifyAssertion checks an assertion against the stored credential and
// records the use (counter, last used, or the clone flag).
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
	err := s.Store.View(func(v *store.View) error {
		cs := store.Filter(v, db.Credentials, func(x *model.Credential) bool {
			return x.RPID == s.WA.RPID && hmac.Equal(x.CredentialID, rawID)
		})
		if len(cs) != 1 {
			return ErrSignInFailed
		}
		cred = cs[0]
		var ok bool
		if user, ok = store.Get(v, db.Users, cred.UserID); !ok {
			return ErrSignInFailed
		}
		return nil
	})
	if err != nil {
		return cred, user, err
	}
	switch {
	case cred.Status != model.CredentialActive || user.Status != model.UserActive:
		return cred, user, ErrSignInFailed
	case c.userID != "" && c.userID != user.ID:
		return cred, user, ErrSignInFailed
	case len(uh) > 0 && string(uh) != user.ID:
		return cred, user, ErrSignInFailed
	case cred.Flagged != "":
		return cred, user, ErrFlagged
	case !cred.PQ() && !s.classicalAllowed():
		return cred, user, ErrClassicalSunset
	}
	as, err := s.WA.VerifyAssertion(c.challenge, cd, ad, sig, cred.PublicKey, cred.SignCount)
	if err != nil {
		return cred, user, ErrSignInFailed
	}
	actor := store.Actor{UserID: user.ID, CredentialID: cred.ID, AuthClass: authClass(&cred)}
	if as.CloneWarning {
		// spec §3a: flag the credential and alert an admin; refuse the
		// sign-in (fail closed).
		s.Store.Update(actor, "credential.flag", func(tx *store.Tx) error {
			cur, ok := store.Get(tx, db.Credentials, cred.ID)
			if !ok {
				return nil
			}
			cur.Flagged = fmt.Sprintf("signature counter %d did not increase past %d at %s", as.SignCount, cred.SignCount, tx.Now().Format(time.RFC3339))
			return store.Put(tx, db.Credentials, cur)
		})
		return cred, user, ErrFlagged
	}
	err = s.Store.Update(actor, action, func(tx *store.Tx) error {
		cur, ok := store.Get(tx, db.Credentials, cred.ID)
		if !ok {
			return ErrSignInFailed
		}
		cur.SignCount, cur.LastUsedAt = as.SignCount, tx.Now()
		cred = cur
		return store.Put(tx, db.Credentials, cur)
	})
	return cred, user, err
}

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
		if c, ok := store.Get(v, db.Credentials, sess.CredentialID); !ok || c.Status != model.CredentialActive || c.Flagged != "" {
			return ErrNoSession
		}
		return nil
	})
	return sess, user, err
}

// Fresh reports whether a session was created within the step-up window.
func (s *Service) Fresh(sess model.Session) bool { return s.Now().Sub(sess.IssuedAt) <= StepUpWindow }

// Logout deletes the session.
func (s *Service) Logout(token string) error {
	sess, user, err := s.Session(token)
	if err != nil {
		return nil
	}
	return s.Store.Update(store.Actor{UserID: user.ID, CredentialID: sess.CredentialID, AuthClass: sess.AuthClass}, "session.logout", func(tx *store.Tx) error {
		return store.Delete(tx, db.Sessions, sess.ID)
	})
}

// ---- Adding another key while signed in ----

// BeginAddKey starts registering an additional key. It needs a fresh
// session (signed in within the step-up window).
func (s *Service) BeginAddKey(sess model.Session, user model.User) (string, CreationOptions, error) {
	if !s.Fresh(sess) {
		return "", CreationOptions{}, ErrNotFresh
	}
	if len(s.allowedAlgs()) == 0 {
		return "", CreationOptions{}, ErrClassicalSunset
	}
	ch := make([]byte, 32)
	rand.Read(ch)
	var opts CreationOptions
	s.Store.View(func(v *store.View) error {
		opts = s.creationOptions(user, ch, registeredKeys(v, user.ID))
		return nil
	})
	return s.addCeremony(&ceremony{purpose: "addkey", challenge: ch, userID: user.ID}), opts, nil
}

// FinishAddKey stores the additional key.
func (s *Service) FinishAddKey(sess model.Session, ceremonyID string, resp RegistrationResponse, nickname string) (model.Credential, error) {
	nickname, err := cleanNickname(nickname)
	if err != nil {
		return model.Credential{}, err
	}
	c, err := s.takeCeremony(ceremonyID, "addkey")
	if err != nil {
		return model.Credential{}, err
	}
	if c.userID != sess.UserID || !s.Fresh(sess) {
		return model.Credential{}, ErrNotFresh
	}
	cred, err := s.verifyNewCredential(c, resp, nickname)
	if err != nil {
		return model.Credential{}, err
	}
	err = s.Store.Update(sessionActor(sess), "credential.add", func(tx *store.Tx) error {
		cred.Position = nextPosition(tx, cred.UserID)
		return store.Insert(tx, db.Credentials, cred)
	})
	return cred, err
}
