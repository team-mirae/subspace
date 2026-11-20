// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bufio"
	"encoding/json"
	"errors"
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
}

// Response carries the status after the command, or an error.
type Response struct {
	Status Status `json:"status"`
	Error  string `json:"error,omitempty"`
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

// Call sends a request to the daemon.
func Call(socket string, req Request) (Response, error) {
	c, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return Response{}, ErrNoDaemon
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return Response{}, err
	}
	var resp Response
	err = json.NewDecoder(c).Decode(&resp)
	return resp, err
}
