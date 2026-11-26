// SPDX-License-Identifier: BSD-2-Clause

package ca

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Finding #69: every backup was sealed with the same associated data, so
// nothing bound a file to its sequence or its age. The header now says
// both in the clear and is part of what is sealed.
func TestBackupHeaderIsBoundToItsContent(t *testing.T) {
	k := kek(t)
	at := time.Date(2026, 11, 26, 3, 5, 11, 123456789, time.UTC)
	data := []byte("the store's snapshot and journal")
	blob := k.SealBackup(data, 48211, at)

	// Readable without the KEK, and returned by the open.
	h, err := ReadBackupHeader(blob)
	if err != nil || h.Format != 2 || h.Seq != 48211 || !h.Time.Equal(at) {
		t.Fatalf("header: %+v %v", h, err)
	}
	pt, oh, err := k.OpenBackup(blob)
	if err != nil || !bytes.Equal(pt, data) || oh != h {
		t.Fatalf("open: %q %+v %v", pt, oh, err)
	}

	// An older backup's content under a newer header, and the other way
	// round: neither opens.
	old := k.SealBackup([]byte("an older snapshot"), 100, at.Add(-240*time.Hour))
	split := func(b []byte) (head, sealed []byte) {
		n := 6 + 4 + int(binary.BigEndian.Uint32(b[6:10]))
		return b[:n], b[n:]
	}
	newHead, newSealed := split(blob)
	oldHead, oldSealed := split(old)
	for name, forged := range map[string][]byte{
		"old content under the new header": append(append([]byte{}, newHead...), oldSealed...),
		"new content under the old header": append(append([]byte{}, oldHead...), newSealed...),
	} {
		if _, _, err := k.OpenBackup(forged); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	// A header edited in place (the sequence raised by one digit).
	edited := bytes.Replace(blob, []byte(`"seq":48211`), []byte(`"seq":98211`), 1)
	if bytes.Equal(edited, blob) {
		t.Fatal("test bug: header not edited")
	}
	if h, err := ReadBackupHeader(edited); err != nil || h.Seq != 98211 {
		t.Fatalf("edited header: %+v %v", h, err)
	}
	if _, _, err := k.OpenBackup(edited); err == nil {
		t.Error("a backup with an edited header opened")
	}
	// The wrong KEK, damage, truncation, junk.
	other, _ := NewKEK(append(make([]byte, 31), 1))
	if _, _, err := other.OpenBackup(blob); err == nil {
		t.Error("opened with another KEK")
	}
	flipped := append([]byte{}, blob...)
	flipped[len(flipped)-1] ^= 1
	for name, b := range map[string][]byte{
		"a flipped bit": flipped, "cut in the header": blob[:12], "cut in the length": blob[:8], "no magic": blob[1:],
		"an oversized header": append([]byte("SSBK2\n\xff\xff\xff\xff"), blob[10:]...), "empty": nil,
	} {
		if _, _, err := k.OpenBackup(b); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	// A header from a later format is refused by name, not opened as if
	// it were this one.
	later, _ := json.Marshal(BackupHeader{Format: 3, Seq: 1, Time: at})
	future := append(append([]byte("SSBK2\n"), binary.BigEndian.AppendUint32(nil, uint32(len(later)))...), later...)
	if _, err := ReadBackupHeader(future); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Errorf("a format 3 header: %v", err)
	}
}

// Backups made before v0.5.8 (no header) still open.
func TestOldBackupFormatStillOpens(t *testing.T) {
	k := kek(t)
	data := []byte("a v0.5.7 backup")
	old := append([]byte("SSBK1\n"), k.Seal("backup", data)...) // as SealBackup wrote it until v0.5.7
	h, err := ReadBackupHeader(old)
	if err != nil || h.Format != 1 || h.Seq != 0 || !h.Time.IsZero() {
		t.Fatalf("header of an old backup: %+v %v", h, err)
	}
	pt, oh, err := k.OpenBackup(old)
	if err != nil || !bytes.Equal(pt, data) || oh.Format != 1 {
		t.Fatalf("open: %q %+v %v", pt, oh, err)
	}
	// And a new backup is not readable as an old one: the two seals differ
	// in their associated data, so neither can be passed off as the other.
	blob := k.SealBackup(data, 7, time.Unix(1, 0))
	n := 6 + 4 + int(binary.BigEndian.Uint32(blob[6:10]))
	if _, _, err := k.OpenBackup(append([]byte("SSBK1\n"), blob[n:]...)); err == nil {
		t.Error("a new backup's sealed part opened under the old format")
	}
}

// Derive gives the same secret for the same KEK and label every time (it is
// how the sign-in decoys stay the same across restarts, finding #66), and
// unrelated ones otherwise.
func TestKEKDerive(t *testing.T) {
	k := kek(t)
	a := k.Derive("auth-decoys")
	again, _ := NewKEK(make([]byte, 32))
	if len(a) != 32 || !bytes.Equal(a, again.Derive("auth-decoys")) {
		t.Fatal("the same KEK and label gave different secrets")
	}
	if bytes.Equal(a, k.Derive("auth-decoy")) {
		t.Fatal("different labels gave the same secret")
	}
	other, _ := NewKEK(append(make([]byte, 31), 1))
	if bytes.Equal(a, other.Derive("auth-decoys")) {
		t.Fatal("different KEKs gave the same secret")
	}
	if bytes.Contains(a, make([]byte, 16)) {
		t.Fatal("the derived secret looks like the all-zero test KEK")
	}
}
