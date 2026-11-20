// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bufio"

	"encoding/json"
	"errors"
	"github.com/team-mirae/subspace/core/api"
	"net"
	"time"
)

// Request is a CLI command sent over the socket.
type Request struct {
	Cmd     string `json:"cmd"` // up, down, logout, status
	Server  string `json:"server,omitempty"`
	CAFile  string `json:"ca_file,omitempty"`
	Tranche string `json:"tranche,omitempty"`
	Name    string `json:"name,omitempty"`
	// For "sshcert" and "sshhost".
	SSH *api.SSHCertRequest `json:"ssh,omitempty"`
	Key string              `json:"key,omitempty"`
}

// Response carries the status after the command, or an error.
type Response struct {
	Status Status `json:"status"`
	Error  string `json:"error,omitempty"`
	// For "root" and "cert".
	CertPEM []byte               `json:"cert_pem,omitempty"`
	KeyPEM  []byte               `json:"key_pem,omitempty"`
	Name    string               `json:"name,omitempty"`
	SSH     *api.SSHCertResponse `json:"ssh,omitempty"`
	SSHHost *api.SSHHostResponse `json:"ssh_host,omitempty"`
	Gate    *api.GateConfig      `json:"gate,omitempty"`
	Release *ReleaseInfo         `json:"release,omitempty"`
}

func (d *Daemon) serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			var req Request
			if err := json.NewDecoder(bufio.NewReader(c)).Decode(&req); err != nil {
				return
			}
			if req.Cmd == "release" {
				c.SetDeadline(time.Now().Add(LongCallTimeout))
			}
			var resp Response
			switch req.Cmd {
			case "up":
				st, err := d.Up(req.Server, req.CAFile, req.Tranche, req.Name)
				resp.Status = st
				if err != nil {
					resp.Error = err.Error()
				}
			case "down":
				resp.Status = d.Down()
			case "logout":
				resp.Status = d.Logout()
			case "status":
				resp.Status = d.Status()
			case "root":
				var err error
				resp.CertPEM, resp.Name, err = d.RootPEM()
				if err != nil {
					resp.Error = err.Error()
				}
			case "cert":
				var err error
				resp.CertPEM, resp.KeyPEM, resp.Name, err = d.ServiceCert(req.Name)
				if err != nil {
					resp.Error = err.Error()
				}
			case "sshcert":
				var err error
				if req.SSH == nil {
					err = errors.New("missing request")
				} else {
					resp.SSH, err = d.SSHCert(*req.SSH)
				}
				if err != nil {
					resp.Error = err.Error()
				}
			case "gate":
				var err error
				resp.Gate, err = d.GateConfig()
				if err != nil {
					resp.Error = err.Error()
				}
			case "release": // Name "check": manifest only; otherwise also stage the binary
				var err error
				resp.Release, err = d.FetchRelease(req.Name == "check")
				if err != nil {
					resp.Error = err.Error()
				}
			case "reexec":
				if err := d.Reexec(); err != nil {
					resp.Error = err.Error()
				}
			case "sshserver":
				var err error
				switch req.Name {
				case "on", "off":
					resp.Status, err = d.SetSSHServer(req.Name == "on")
				case "", "status":
					resp.Status = d.Status()
				default:
					err = errors.New("ssh server: want on, off or status")
				}
				if err != nil {
					resp.Error = err.Error()
				}
			case "sshhost":
				var err error
				resp.SSHHost, err = d.SSHHostCert(req.Key)
				if err != nil {
					resp.Error = err.Error()
				}
			default:
				resp.Error = "unknown command"
			}
			json.NewEncoder(c).Encode(resp)
		}()
	}
}

// ErrNoDaemon means the daemon isn't running (or the socket isn't
// accessible).
var ErrNoDaemon = errors.New("cannot reach the subspace daemon (is it running? are you in the subspace group?)")

// LongCallTimeout bounds commands that download (release).
const LongCallTimeout = 6 * time.Minute

// Call sends a request to the daemon.
func Call(socket string, req Request) (Response, error) {
	return CallTimeout(socket, req, 30*time.Second)
}

// CallTimeout is Call with a different deadline.
func CallTimeout(socket string, req Request, timeout time.Duration) (Response, error) {
	c, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return Response{}, ErrNoDaemon
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return Response{}, err
	}
	var resp Response
	err = json.NewDecoder(c).Decode(&resp)
	return resp, err
}
