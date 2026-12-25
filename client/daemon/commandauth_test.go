// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// groupCommands are the only commands a member of the CLI socket's group may
// run without root, as typed with no argument (TestAuthorize has the
// arguments that need root). A new command that is not here must need root.
var groupCommands = map[string]bool{"status": true, "root": true, "gate": true, "sshcert": true,
	"up": true, "down": true, "sshserver": true, "exit": true, "path": true}

func TestEveryCommandNeedsRootOrIsListed(t *testing.T) {
	for cmd := range groupCommands {
		if _, ok := commands[cmd]; !ok {
			t.Errorf("groupCommands has %q, which the daemon doesn't know", cmd)
		}
	}
	for cmd := range commands {
		req := Request{Cmd: cmd}
		if err := authorize(req, true, true, false); err != nil {
			t.Errorf("%s as root: %v", cmd, err)
		}
		if err := authorize(req, false, true, false); (err == nil) != groupCommands[cmd] {
			t.Errorf("%s without root: %v, want allowed=%v", cmd, err, groupCommands[cmd])
		}
		for _, root := range []bool{false, true} {
			if err := authorize(req, root, true, true); (err == nil) != (cmd == "gate") {
				t.Errorf("%s on the gate socket (root=%v): %v", cmd, root, err)
			}
		}
	}
}

// byName are the functions that look at the name of the command a request
// asks for. A command that something else knows by its name is not in
// commands, and the test above knows nothing of it.
var byName = map[string]bool{"command": true, "authorize": true}

func TestCommandsAreOnlyInTheTable(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	seen := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn := "a variable"
			if f, ok := d.(*ast.FuncDecl); ok {
				fn = f.Name.Name
			}
			ast.Inspect(d, func(n ast.Node) bool {
				s, ok := n.(*ast.SelectorExpr)
				if !ok || s.Sel.Name != "Cmd" {
					return true
				}
				if x, ok := s.X.(*ast.Ident); ok && x.Name == "exec" {
					return true // os/exec's type
				}
				if seen[fn] = true; !byName[fn] {
					t.Errorf("%s: %s looks at the name of a command: put the command in commands", name, fn)
				}
				return true
			})
		}
	}
	if len(seen) == 0 {
		t.Fatal("nothing looks at the name of a command")
	}
}
