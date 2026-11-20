// SPDX-License-Identifier: BSD-2-Clause

// Package dotenv parses the coordinator host's .env file (docs/spec.md §0):
// KEY=VALUE lines and full-line # comments, with no shell expansion of any
// kind. One pair of matching surrounding quotes is stripped from a value;
// nothing inside it is interpreted.
package dotenv

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// MaxLine bounds a single line, so a corrupt file can't exhaust memory.
const MaxLine = 4096

// Parse reads r and returns the variables it defines. Duplicate keys,
// malformed keys, lines without '=', and shell syntax such as a leading
// "export" are errors, reported with their line number.
func Parse(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 256), MaxLine)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(strings.TrimSuffix(sc.Text(), "\r"))
		if line == "" || line[0] == '#' {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected KEY=VALUE", n)
		}
		key = strings.TrimSpace(key)
		if err := checkKey(key); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("line %d: %s defined twice", n, key)
		}
		out[key] = unquote(strings.TrimSpace(val))
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("line %d: %w", n+1, err)
	}
	return out, nil
}

// ParseFile parses the file at path.
func ParseFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

func checkKey(k string) error {
	if k == "" {
		return fmt.Errorf("empty key")
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= 'A' && c <= 'Z' || c == '_' || i > 0 && c >= '0' && c <= '9') {
			return fmt.Errorf("invalid key %q (want [A-Z_][A-Z0-9_]*; no shell syntax)", k)
		}
	}
	return nil
}

func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}
