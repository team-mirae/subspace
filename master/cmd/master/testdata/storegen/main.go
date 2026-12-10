// SPDX-License-Identifier: BSD-2-Clause

// Writes a master store as the baseline version leaves it: a network with
// a superadmin (two keys), an admin and a user (one key each), all
// registered and signed in through the baseline sign-in service.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/store"
)

const rp, origin = "control.example.test", "https://control.example.test"

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func unb64(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func key(name string) *webauthntest.Key {
	seed := sha256.Sum256([]byte("subspace test fixture key: " + name))
	id := sha256.Sum256([]byte("subspace test fixture credential: " + name))
	return webauthntest.FromSeed(rp, origin, seed[:], id[:])
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	dir := os.Args[1]
	host := store.Actor{Host: "host:fixture"}
	s, _, err := store.Open(dir, db.Schema, store.Options{})
	must(err)
	d := validate.Deployment{ControlHost: rp, RPID: rp, MeshDomain: "mesh.example.test",
		GateDomain: "gate.example.test", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	_, err = db.Init(s, host, d, "admin")
	must(err)
	for name, role := range map[string]string{"ops": model.RoleAdmin, "bob": model.RoleUser} {
		must(s.Update(host, "user.add", func(tx *store.Tx) error {
			return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: name, Status: model.UserActive,
				Roles: []string{role}, CreatedAt: tx.Now()})
		}))
	}
	he, err := hostenv.FromVars(nil)
	must(err)
	a := auth.New(s, &webauthn.Config{RPID: rp, Origin: origin, RequireUV: true}, he, origin)
	n := 0
	for _, reg := range [][2]string{{"admin", "admin-1"}, {"admin", "admin-2"}, {"ops", "ops-1"}, {"bob", "bob-1"}} {
		user, kname := reg[0], reg[1]
		k := key(kname)
		link, _, err := a.NewRegistrationLink(host, user, 0)
		must(err)
		tok := link[strings.LastIndex(link, "/")+1:]
		n++
		by := auth.Client{Host: fmt.Sprintf("192.0.2.%d", n), Net: fmt.Sprintf("192.0.%d.0/24", n)}
		cer, opts, err := a.BeginRegistrationFrom(by, tok)
		must(err)
		if opts.Attestation != "none" {
			panic("baseline asked for attestation " + opts.Attestation)
		}
		cd, ao := k.Create(unb64(opts.Challenge), unb64(opts.User.ID))
		var rr auth.RegistrationResponse
		rr.ID, rr.RawID, rr.Type = b64(k.CredentialID), b64(k.CredentialID), "public-key"
		rr.Response.ClientDataJSON, rr.Response.AttestationObject = b64(cd), b64(ao)
		cred, err := a.FinishRegistration(tok, cer, rr, kname)
		must(err)
		if cred.Kind != "" {
			panic("baseline classified the key: " + cred.Kind)
		}
		// One sign-in each, as a deployment in use has.
		cer, ro, err := a.BeginLoginFrom(by, user)
		must(err)
		cd, ad, sig := k.Get(unb64(ro.Challenge))
		var ar auth.AssertionResponse
		ar.ID, ar.RawID, ar.Type = b64(k.CredentialID), b64(k.CredentialID), "public-key"
		ar.Response.ClientDataJSON, ar.Response.AuthenticatorData, ar.Response.Signature = b64(cd), b64(ad), b64(sig)
		_, _, u, err := a.FinishLogin(cer, ar)
		must(err)
		fmt.Printf("%s (%s) registered %s and signed in\n", u.Username, u.Role(), kname)
	}
	must(s.Close())
}
