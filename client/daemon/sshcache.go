// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
)

// sshDir is where the managed sshd keeps its host key, its certificate
// and the user CA it trusts (the session's sshd.Manager.Dir).
func (d *Daemon) sshDir() string { return filepath.Join(d.cfg.StateDir, "sshd") }

// sshEnrollment names the node's current enrollment for the managed
// sshd's cache (sshd.Manager.Enrollment): the coordinator it is with (the
// pinned root and coordinator key) and the node that coordinator made of
// it. Any later enrollment differs in at least the node. "" when the node
// isn't enrolled. The daemon's lock is held.
func (d *Daemon) sshEnrollment() string {
	if !d.st.Enrolled || d.st.NodeID == "" || len(d.st.RootCA) == 0 {
		return ""
	}
	h := sha256.New()
	for _, part := range [][]byte{[]byte("subspace managed sshd cache v1"), d.st.RootCA, d.st.CoordinatorKey, []byte(d.st.NodeID)} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil))
}
