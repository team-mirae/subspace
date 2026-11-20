// SPDX-License-Identifier: BSD-2-Clause

package acme

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ACME error types (RFC 8555 §6.7) that callers commonly branch on.
const (
	ErrTypeAccountDoesNotExist = "urn:ietf:params:acme:error:accountDoesNotExist"
	ErrTypeBadNonce            = "urn:ietf:params:acme:error:badNonce"
	ErrTypeRateLimited         = "urn:ietf:params:acme:error:rateLimited"
	ErrTypeUnauthorized        = "urn:ietf:params:acme:error:unauthorized"
	ErrTypeRejectedIdentifier  = "urn:ietf:params:acme:error:rejectedIdentifier"
)

// Problem is an RFC 7807 problem document returned by an ACME server, or
// embedded in an order, authorization or challenge. Use errors.As to get one
// from an error returned by this package.
type Problem struct {
	Type        string       `json:"type"`
	Title       string       `json:"title,omitempty"`
	Detail      string       `json:"detail,omitempty"`
	Status      int          `json:"status,omitempty"`
	Instance    string       `json:"instance,omitempty"`
	Subproblems []Subproblem `json:"subproblems,omitempty"`
}

// Subproblem is one entry of a Problem's subproblems (RFC 8555 §6.7.1).
type Subproblem struct {
	Type       string     `json:"type"`
	Detail     string     `json:"detail,omitempty"`
	Identifier Identifier `json:"identifier"`
}

// Identifier is an ACME identifier; this package only issues for type "dns".
type Identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

func (p *Problem) Error() string {
	var b strings.Builder
	b.WriteString("acme: ")
	if p.Status != 0 {
		fmt.Fprintf(&b, "%d ", p.Status)
	}
	b.WriteString(strings.TrimPrefix(p.Type, "urn:ietf:params:acme:error:"))
	if p.Detail != "" {
		b.WriteString(": " + p.Detail)
	} else if p.Title != "" {
		b.WriteString(": " + p.Title)
	}
	for _, s := range p.Subproblems {
		fmt.Fprintf(&b, "; %s: %s", s.Identifier.Value, s.Detail)
	}
	return b.String()
}

// parseProblem turns an error response into a *Problem. A body that is not
// a problem document still yields one, carrying the status and a bounded
// excerpt of the body, so callers always get the typed error.
func parseProblem(status int, body []byte) *Problem {
	p := &Problem{}
	if err := json.Unmarshal(body, p); err != nil || p.Type == "" {
		ex := strings.TrimSpace(string(body))
		if len(ex) > 200 {
			ex = ex[:200] + "..."
		}
		p = &Problem{Type: "about:blank", Detail: ex}
	}
	if p.Status == 0 {
		p.Status = status
	}
	return p
}
