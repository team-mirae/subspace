// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"
)

// groupCommands are the only commands a member of the CLI socket's group may
// run without root, as typed with no argument (TestAuthorize has the
// arguments that need root). A new command that is not here must need root.
var groupCommands = map[string]bool{"status": true, "root": true, "gate": true, "sshcert": true,
	"up": true, "down": true, "sshserver": true, "exit": true}

func TestEveryCommandNeedsRootOrIsListed(t *testing.T) {
	cmds := daemonCommands(t)
	for cmd := range groupCommands {
		if !cmds[cmd] {
			t.Errorf("groupCommands has %q, which the daemon doesn't know", cmd)
		}
	}
	for cmd := range cmds {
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

// daemonCommands reads the commands handleFrom answers from its source.
func daemonCommands(t *testing.T) map[string]bool {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "socket.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	cmds := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if fn, ok := n.(*ast.FuncDecl); ok {
			return fn.Name.Name == "handleFrom"
		}
		sw, ok := n.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		if on, ok := sw.Tag.(*ast.SelectorExpr); !ok || on.Sel.Name != "Cmd" {
			return true
		}
		for _, c := range sw.Body.List {
			for _, e := range c.(*ast.CaseClause).List {
				l, ok := e.(*ast.BasicLit)
				if !ok {
					t.Fatalf("a command of handleFrom is not a string (%T): teach this test to read it", e)
				}
				s, _ := strconv.Unquote(l.Value)
				cmds[s] = true
			}
		}
		return true
	})
	if len(cmds) == 0 {
		t.Fatal("no commands found in handleFrom")
	}
	return cmds
}
