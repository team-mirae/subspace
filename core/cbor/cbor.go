// SPDX-License-Identifier: BSD-2-Clause

// Package cbor is a minimal, strict CBOR (RFC 8949) decoder for the
// structures WebAuthn uses: attestation objects, COSE keys and authenticator
// extensions.
//
// It is deliberately narrow. It accepts only definite-length items, integer
// and text map keys, no duplicate map keys, and bounded nesting, and it
// returns plain Go values:
//
//	unsigned / negative integer  int64 (values outside int64 are errors)
//	byte string                  []byte
//	text string                  string (must be valid UTF-8)
//	array                        []any
//	map                          map[any]any with int64 or string keys
//	false / true / null          bool / bool / nil
//	float16/32/64                float64
//	tag                          Tag
package cbor

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

// Limits that keep hostile input from exhausting memory or stack.
const (
	MaxDepth = 16
	// MaxItems bounds the number of elements a single array or map may
	// declare; the input length bounds the rest.
	MaxItems = 1 << 16
	// prealloc bounds what an array or map reserves for the count it
	// declares, before any of its items is read. The count is the sender's
	// word: reserving all of it let a 48 KiB input (16 nested arrays, each
	// claiming everything that was left) make the decoder allocate over
	// 13 MB before it failed, in a request anyone may send (finding #68).
	// Past this, a container grows as its items actually arrive.
	prealloc = 16
)

// Tag is a tagged data item.
type Tag struct {
	Number uint64
	Value  any
}

// ErrTrailing is returned by Decode when bytes follow the first item.
var ErrTrailing = errors.New("cbor: trailing bytes after item")

// Decode decodes exactly one data item that must span all of b.
func Decode(b []byte) (any, error) {
	v, rest, err := DecodeFirst(b)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, ErrTrailing
	}
	return v, nil
}

// DecodeFirst decodes the first data item in b and returns the remaining
// bytes. WebAuthn needs this because a COSE key is followed by more data in
// authenticator data.
func DecodeFirst(b []byte) (any, []byte, error) {
	d := decoder{b: b}
	v, err := d.item(0)
	if err != nil {
		return nil, nil, err
	}
	return v, d.b[d.off:], nil
}

type decoder struct {
	b   []byte
	off int
}

func (d *decoder) errf(format string, a ...any) error {
	return fmt.Errorf("cbor: at byte %d: "+format, append([]any{d.off}, a...)...)
}

// head reads an initial byte and its argument.
func (d *decoder) head() (major byte, info byte, arg uint64, err error) {
	if d.off >= len(d.b) {
		return 0, 0, 0, d.errf("unexpected end of data")
	}
	ib := d.b[d.off]
	d.off++
	major, info = ib>>5, ib&0x1f
	switch {
	case info < 24:
		return major, info, uint64(info), nil
	case info <= 27:
		n := 1 << (info - 24)
		if len(d.b)-d.off < n {
			return 0, 0, 0, d.errf("truncated argument")
		}
		p := d.b[d.off : d.off+n]
		d.off += n
		switch n {
		case 1:
			arg = uint64(p[0])
		case 2:
			arg = uint64(binary.BigEndian.Uint16(p))
		case 4:
			arg = uint64(binary.BigEndian.Uint32(p))
		case 8:
			arg = binary.BigEndian.Uint64(p)
		}
		return major, info, arg, nil
	case info == 31:
		return 0, 0, 0, d.errf("indefinite-length items are not accepted")
	default:
		return 0, 0, 0, d.errf("reserved additional information %d", info)
	}
}

func (d *decoder) bytes(n uint64) ([]byte, error) {
	if n > uint64(len(d.b)-d.off) {
		return nil, d.errf("length %d exceeds remaining %d bytes", n, len(d.b)-d.off)
	}
	p := make([]byte, n) // non-nil even when empty
	copy(p, d.b[d.off:])
	d.off += int(n)
	return p, nil
}

func (d *decoder) item(depth int) (any, error) {
	if depth > MaxDepth {
		return nil, d.errf("nesting deeper than %d", MaxDepth)
	}
	major, info, arg, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0: // unsigned integer
		if arg > math.MaxInt64 {
			return nil, d.errf("integer %d out of range", arg)
		}
		return int64(arg), nil
	case 1: // negative integer: -1 - arg
		if arg > math.MaxInt64 {
			return nil, d.errf("negative integer out of range")
		}
		return -1 - int64(arg), nil
	case 2:
		return d.bytes(arg)
	case 3:
		b, err := d.bytes(arg)
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(b) {
			return nil, d.errf("text string is not valid UTF-8")
		}
		return string(b), nil
	case 4:
		if arg > MaxItems || arg > uint64(len(d.b)-d.off) {
			return nil, d.errf("array of %d items is too large", arg)
		}
		a := make([]any, 0, min(arg, prealloc))
		for i := uint64(0); i < arg; i++ {
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		return a, nil
	case 5:
		if arg > MaxItems || arg*2 > uint64(len(d.b)-d.off) {
			return nil, d.errf("map of %d pairs is too large", arg)
		}
		m := make(map[any]any, min(arg, prealloc))
		for i := uint64(0); i < arg; i++ {
			k, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, d.errf("map key of type %T is not accepted", k)
			}
			if _, dup := m[k]; dup {
				return nil, d.errf("duplicate map key %v", k)
			}
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		return m, nil
	case 6:
		v, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		return Tag{Number: arg, Value: v}, nil
	default: // 7: simple values and floats
		switch info {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		case 25:
			return halfToFloat(uint16(arg)), nil
		case 26:
			return float64(math.Float32frombits(uint32(arg))), nil
		case 27:
			return math.Float64frombits(arg), nil
		}
		return nil, d.errf("simple value %d is not accepted", arg)
	}
}

func halfToFloat(h uint16) float64 {
	exp := int(h>>10) & 0x1f
	mant := float64(h & 0x3ff)
	var v float64
	switch exp {
	case 0:
		v = math.Ldexp(mant, -24)
	case 31:
		if mant == 0 {
			v = math.Inf(1)
		} else {
			v = math.NaN()
		}
	default:
		v = math.Ldexp(mant+1024, exp-25)
	}
	if h&0x8000 != 0 {
		return -v
	}
	return v
}

// Helpers for reading decoded maps with typed results.

// Map asserts v is a map.
func Map(v any) (map[any]any, error) {
	m, ok := v.(map[any]any)
	if !ok {
		return nil, fmt.Errorf("cbor: expected map, got %T", v)
	}
	return m, nil
}

// key normalizes Go int constants to the int64 keys Decode produces.
func key(k any) any {
	if i, ok := k.(int); ok {
		return int64(i)
	}
	return k
}

// Get returns m[k], accepting int keys for convenience.
func Get(m map[any]any, k any) (any, bool) {
	v, ok := m[key(k)]
	return v, ok
}

// Int returns m[k] as int64.
func Int(m map[any]any, k any) (int64, error) {
	k = key(k)
	v, ok := m[k].(int64)
	if !ok {
		return 0, fmt.Errorf("cbor: key %v: expected integer, got %T", k, m[k])
	}
	return v, nil
}

// Bytes returns m[k] as a byte string.
func Bytes(m map[any]any, k any) ([]byte, error) {
	k = key(k)
	v, ok := m[k].([]byte)
	if !ok {
		return nil, fmt.Errorf("cbor: key %v: expected byte string, got %T", k, m[k])
	}
	return v, nil
}

// Text returns m[k] as a text string.
func Text(m map[any]any, k any) (string, error) {
	k = key(k)
	v, ok := m[k].(string)
	if !ok {
		return "", fmt.Errorf("cbor: key %v: expected text string, got %T", k, m[k])
	}
	return v, nil
}
