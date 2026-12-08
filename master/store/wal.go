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

// ErrCorrupt means the store's files are damaged somewhere other than a torn
// final log record. The store refuses to open; nothing is discarded.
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
	frameOK   frameResult = iota
	frameEOF              // clean end of data
	frameTorn             // incomplete or failed record at the very end
	frameBad              // damage followed by more data
)

// readFrame parses the frame at the start of b and returns its payload and
// total size.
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
		if end == len(b) {
			return nil, 0, frameTorn // last record: a write that never completed
		}
		return nil, 0, frameBad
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
	if err := w.f.Sync(); err != nil {
		// After a failed fsync the page cache state is unknown; the store
		// must not be used further (see Store.broken).
		return fmt.Errorf("store: log fsync: %w", err)
	}
	return nil
}

func (w *walFile) close() error { return w.f.Close() }
