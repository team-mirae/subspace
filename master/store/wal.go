// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
)

// On-disk framing, used for both log records and the snapshot:
//
//	magic "SSR1" | length uint32 LE | crc32c(magic+length) | crc32c(payload) | payload (JSON)
//
// The header has its own checksum so a damaged length can't be mistaken for
// a record that runs past the end of the file (a torn write), which would
// otherwise silently discard every later record.
const (
	frameMagic  = "SSR1"
	frameHeader = 16
)

// maxFramePayload is the largest frame readFrame accepts; writers refuse
// anything bigger (a variable only so tests can lower it).
var maxFramePayload = 256 << 20

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// ErrCorrupt means the store's files are damaged somewhere other than a
// final log record cut short by a crash. The store refuses to open; nothing
// is discarded.
var ErrCorrupt = errors.New("store: corrupt data")

func appendFrame(dst, payload []byte) []byte {
	var h [frameHeader]byte
	copy(h[:4], frameMagic)
	binary.LittleEndian.PutUint32(h[4:8], uint32(len(payload)))
	binary.LittleEndian.PutUint32(h[8:12], crc32.Checksum(h[:8], crcTable))
	binary.LittleEndian.PutUint32(h[12:16], crc32.Checksum(payload, crcTable))
	dst = append(dst, h[:]...)
	return append(dst, payload...)
}

// frameResult classifies one read attempt.
type frameResult int

const (
	frameOK      frameResult = iota
	frameEOF                 // clean end of data
	frameTorn                // a record cut short at the very end: what a crash leaves
	frameBad                 // damage followed by more data, or a header that can't be read
	frameBadLast             // a whole record at the very end that fails its checksum
)

// readFrame parses the frame at the start of b and returns its payload and
// total size (for frameBadLast: no payload, and the size of the record).
//
// What a reader can tell apart at the end of a file, and what it can't: an
// append that a crash interrupted leaves fewer bytes
// than the record's header announces, or a file the filesystem had already
// grown over data that never arrived, which reads as zeros. Both are
// frameTorn: such a commit was never acknowledged, and dropping it loses
// nothing. A last record that is there at full length, ends as written
// records do, and fails its checksum is not what an interrupted append
// leaves: it may be a commit that was acknowledged and damaged afterwards.
// That is frameBadLast, and the caller must not drop it quietly. (A tail
// that something cut short or zeroed on purpose looks like a crash here;
// Open's comparison with the journal is what catches that.)
func readFrame(b []byte) ([]byte, int, frameResult) {
	if len(b) == 0 {
		return nil, 0, frameEOF
	}
	if len(b) < frameHeader {
		return nil, 0, frameTorn
	}
	if string(b[:4]) != frameMagic || crc32.Checksum(b[:8], crcTable) != binary.LittleEndian.Uint32(b[8:12]) {
		return nil, 0, frameBad
	}
	n := int(binary.LittleEndian.Uint32(b[4:8]))
	if n > maxFramePayload {
		return nil, 0, frameBad
	}
	end := frameHeader + n
	if end > len(b) {
		return nil, 0, frameTorn
	}
	payload := b[frameHeader:end]
	if crc32.Checksum(payload, crcTable) != binary.LittleEndian.Uint32(b[12:16]) {
		if end != len(b) {
			return nil, 0, frameBad
		}
		if n > 0 && payload[n-1] == 0 {
			// No written record ends in a zero byte (payloads are JSON):
			// the file was grown and its data never arrived.
			return nil, 0, frameTorn
		}
		return nil, end, frameBadLast
	}
	return payload, end, frameOK
}

// writeFileAtomic writes data to path via a temporary file, fsyncs it,
// renames it into place and fsyncs the directory.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

// WriteFile writes data to path the way the store writes its own files: whole
// and on the disk before it has its name, and nothing left of it otherwise.
// (A process that is killed meanwhile leaves a file named .tmp-<name>-*.)
func WriteFile(path string, data []byte) error { return writeFileAtomic(path, data) }

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// readAll reads a file, treating a missing file as empty.
func readAll(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// walFile is the open, append-only log.
type walFile struct {
	f *os.File
}

func openWAL(path string, truncateTo int64) (*walFile, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.Size() != truncateTo {
		if err := f.Truncate(truncateTo); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return nil, err
		}
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		f.Close()
		return nil, err
	}
	return &walFile{f: f}, nil
}

// append writes one framed record and fsyncs before returning. On a short
// or failed write the file is truncated back so the log stays well formed.
func (w *walFile) append(payload []byte) error {
	if len(payload) > maxFramePayload {
		return ErrTooLarge // readFrame would refuse it: never write one
	}
	off, err := w.f.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	frame := appendFrame(nil, payload)
	if _, err := w.f.Write(frame); err != nil {
		w.f.Truncate(off)
		w.f.Seek(off, io.SeekStart)
		return fmt.Errorf("store: log write: %w", err)
	}
	return w.sync()
}

// sync has what was written to the log put on the disk. After a failure the
// page cache state is unknown; the store must not be used further (see
// Store.broken).
func (w *walFile) sync() error {
	if err := w.f.Sync(); err != nil {
		return fmt.Errorf("store: log fsync: %w", err)
	}
	return nil
}

func (w *walFile) close() error { return w.f.Close() }
