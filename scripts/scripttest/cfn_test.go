// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The templates of deploy/next are read here as CloudFormation reads them,
// as far as they go: the YAML they use, the intrinsic functions, and then
// what an IAM policy refuses and what an EventBridge pattern matches. So the
// tests can ask what a rule does, not how its text looks, without an account
// to try it on. Anything not known here fails the test.

// ---- YAML: block and flow collections, scalars, tags, comments ----

type yamlDoc struct {
	lines []string
	i     int
}

func (d *yamlDoc) fail(format string, args ...any) {
	panic(fmt.Sprintf("line %d: ", d.i+1) + fmt.Sprintf(format, args...))
}

func indentOf(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }

// next moves to the next line that says something and returns its indentation,
// or -1 at the end.
func (d *yamlDoc) next() int {
	for ; d.i < len(d.lines); d.i++ {
		if l := strings.TrimSpace(d.lines[d.i]); l != "" && !strings.HasPrefix(l, "#") {
			return indentOf(d.lines[d.i])
		}
	}
	return -1
}

var yamlKey = regexp.MustCompile(`^("[^"]*"|[A-Za-z0-9_.$-]+(?:::[A-Za-z0-9]+)*):(?: +(.*))?$`)

// block reads the collection that starts at the next line, indented by ind.
func (d *yamlDoc) block(ind int) any {
	if strings.HasPrefix(d.lines[d.i][ind:], "- ") {
		list := []any{}
		for d.next() == ind && strings.HasPrefix(d.lines[d.i][ind:], "- ") {
			// What follows the dash is read as if it stood on a line of its own.
			rest := strings.TrimLeft(d.lines[d.i][ind+1:], " ")
			in := len(d.lines[d.i]) - len(rest)
			if yamlKey.MatchString(rest) || strings.HasPrefix(rest, "- ") {
				d.lines[d.i] = strings.Repeat(" ", in) + rest
				list = append(list, d.block(in))
			} else {
				d.i++
				list = append(list, d.value(rest, ind))
			}
		}
		return list
	}
	m := map[string]any{}
	for d.next() == ind {
		k := yamlKey.FindStringSubmatch(d.lines[d.i][ind:])
		if k == nil {
			d.fail("no key: %s", d.lines[d.i])
		}
		key := strings.Trim(k[1], "\"")
		if _, ok := m[key]; ok {
			d.fail("%q is there twice", key)
		}
		d.i++
		m[key] = d.value(k[2], ind)
	}
	if n := d.next(); n > ind {
		d.fail("indented by %d inside a block of %d", n, ind)
	}
	return m
}

// value reads what follows a key or a dash of a block indented by ind.
func (d *yamlDoc) value(s string, ind int) any {
	switch {
	case s == "" || strings.HasPrefix(s, "#"):
		if n := d.next(); n > ind || n == ind && strings.HasPrefix(d.lines[d.i][ind:], "- ") {
			return d.block(n)
		}
		return ""
	case s[0] == '!':
		tag, rest, _ := strings.Cut(s, " ")
		return tagged(tag, d.value(strings.TrimLeft(rest, " "), ind))
	case s[0] == '|' || s[0] == '>':
		var text []string
		for d.i < len(d.lines) && (strings.TrimSpace(d.lines[d.i]) == "" || indentOf(d.lines[d.i]) > ind) {
			text = append(text, d.lines[d.i])
			d.i++
		}
		in := 0
		for _, l := range text {
			if strings.TrimSpace(l) != "" {
				in = indentOf(l)
				break
			}
		}
		for j, l := range text {
			text[j] = l[min(in, len(l)):]
		}
		if s[0] == '>' {
			return strings.TrimSpace(strings.Join(text, " "))
		}
		return strings.TrimRight(strings.Join(text, "\n"), "\n") + "\n"
	}
	f := &yamlFlow{s: s}
	for s[0] == '[' || s[0] == '{' { // a flow collection may go on on the next lines
		if v, err := f.try(); err == nil {
			f.done(d)
			return v
		}
		if d.i == len(d.lines) {
			d.fail("%s: not closed", s)
		}
		f.s, f.i = f.s+" "+strings.TrimSpace(d.lines[d.i]), 0
		d.i++
	}
	v := f.scalar("")
	f.done(d)
	for d.next() > ind { // plain text goes on as well
		text, ok := v.(string)
		if l := strings.TrimSpace(d.lines[d.i]); ok && s[0] != '"' && !yamlKey.MatchString(l) {
			v = text + " " + l
			d.i++
			continue
		}
		d.fail("not part of the value above")
	}
	return v
}

func tagged(tag string, v any) any {
	switch tag {
	case "!Ref", "!Condition":
		return map[string]any{tag[1:]: v}
	}
	return map[string]any{"Fn::" + tag[1:]: v}
}

type yamlFlow struct {
	s string
	i int
}

func (f *yamlFlow) try() (v any, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	return f.value(), nil
}

func (f *yamlFlow) done(d *yamlDoc) {
	if rest := strings.TrimSpace(f.s[f.i:]); rest != "" && !strings.HasPrefix(rest, "#") {
		d.fail("%q after a value", rest)
	}
}

func (f *yamlFlow) skip() byte {
	for f.i < len(f.s) && f.s[f.i] == ' ' {
		f.i++
	}
	if f.i == len(f.s) {
		panic("not closed")
	}
	return f.s[f.i]
}

func (f *yamlFlow) value() any {
	switch f.skip() {
	case '!':
		tag, _, _ := strings.Cut(f.s[f.i:], " ")
		f.i += len(tag)
		return tagged(tag, f.value())
	case '[':
		list := []any{}
		for f.i++; f.skip() != ']'; {
			list = append(list, f.value())
			if f.skip() == ',' {
				f.i++
			}
		}
		f.i++
		return list
	case '{':
		m := map[string]any{}
		for f.i++; f.skip() != '}'; {
			key := fmt.Sprint(f.scalar(":"))
			if f.skip() != ':' || f.i+1 == len(f.s) || f.s[f.i+1] != ' ' {
				panic("no colon after " + key)
			}
			f.i++
			if _, ok := m[key]; ok {
				panic(key + " is there twice")
			}
			m[key] = f.value()
			if f.skip() == ',' {
				f.i++
			}
		}
		f.i++
		return m
	}
	return f.scalar(",]}")
}

// scalar reads a quoted string, or plain text up to one of the bytes in end
// (a colon only where a space follows it).
func (f *yamlFlow) scalar(end string) any {
	start := f.i
	if f.s[f.i] == '"' {
		for f.i++; f.i < len(f.s) && f.s[f.i] != '"'; f.i++ {
			if f.s[f.i] == '\\' {
				f.i++
			}
		}
		if f.i >= len(f.s) {
			panic("not closed")
		}
		f.i++
		s, err := strconv.Unquote(f.s[start:f.i])
		if err != nil {
			panic(err.Error())
		}
		return s
	}
	for ; f.i < len(f.s); f.i++ {
		if c := f.s[f.i]; strings.IndexByte(end, c) >= 0 && (c != ':' || strings.HasPrefix(f.s[f.i:], ": ")) || strings.HasPrefix(f.s[f.i:], " #") {
			break
		}
	}
	switch s := strings.TrimSpace(f.s[start:f.i]); s {
	case "true":
		return true
	case "false":
		return false
	default:
		return s
	}
}

// ---- CloudFormation: parameters, conditions, intrinsic functions ----

type template struct {
	t      *testing.T
	file   string
	doc    map[string]any
	params map[string]string
}

const testRegion, testAccount = "eu-west-1", "123456789012"

// nextTemplates are the templates deploy-next.sh deploys.
var nextTemplates = []string{"../../deploy/next/base.yaml", "../../deploy/next/host.yaml", "../../deploy/next/alerts.yaml", "../../deploy/next/guard.yaml",
	"../../deploy/aws/iam-alerts.yaml", "../../deploy/aws/instance-guard.yaml"}

// loadedDoc is a template as written, its functions not worked out.
func loadedDoc(t *testing.T, file string) map[string]any {
	t.Helper()
	d := &yamlDoc{lines: strings.Split(readFile(t, file), "\n")}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("%s: %v", file, r)
		}
	}()
	doc := d.block(d.next()).(map[string]any)
	if d.next() != -1 {
		d.fail("text after the document")
	}
	return doc
}

// loadTemplate reads a template with the parameters given; the others have
// their defaults. A value its parameter's pattern refuses fails the test.
func loadTemplate(t *testing.T, file string, params map[string]string) *template {
	t.Helper()
	tm := &template{t: t, file: file, doc: loadedDoc(t, file), params: map[string]string{}}
	defs, _ := tm.doc["Parameters"].(map[string]any)
	for name, def := range defs {
		def := def.(map[string]any)
		v, given := params[name]
		if !given {
			if _, ok := def["Default"]; !ok {
				t.Fatalf("%s: parameter %s needs a value", file, name)
			}
			v = fmt.Sprint(def["Default"])
		}
		if p, ok := def["AllowedPattern"].(string); ok && !regexp.MustCompile("^(?:"+p+")$").MatchString(v) {
			t.Fatalf("%s: parameter %s doesn't take %q", file, name, v)
		}
		if vs, ok := def["AllowedValues"].([]any); ok && !hasString(vs, v) {
			t.Fatalf("%s: parameter %s doesn't take %q", file, name, v)
		}
		tm.params[name] = v
	}
	for name := range params {
		if _, ok := defs[name]; !ok {
			t.Fatalf("%s has no parameter %s", file, name)
		}
	}
	return tm
}

func hasString(list []any, s string) bool {
	for _, v := range list {
		if fmt.Sprint(v) == s {
			return true
		}
	}
	return false
}

type noValue struct{}

// resource is a resource of the template with every function worked out, or
// nil when its condition is not met.
func (tm *template) resource(name string) map[string]any {
	tm.t.Helper()
	res, ok := tm.doc["Resources"].(map[string]any)[name].(map[string]any)
	if !ok {
		tm.t.Fatalf("%s: no resource %s", tm.file, name)
	}
	if c, ok := res["Condition"].(string); ok && !tm.condition(map[string]any{"Condition": c}) {
		return nil
	}
	return tm.resolve(res).(map[string]any)
}

func (tm *template) ref(name string) string {
	switch name {
	case "AWS::Partition":
		return "aws"
	case "AWS::Region":
		return testRegion
	case "AWS::AccountId":
		return testAccount
	case "AWS::StackName":
		return "test-stack"
	}
	if v, ok := tm.params[name]; ok {
		return v
	}
	res, ok := tm.doc["Resources"].(map[string]any)[name].(map[string]any)
	if !ok {
		tm.t.Fatalf("%s refers to %s, which it doesn't define", tm.file, name)
	}
	switch res["Type"] {
	case "AWS::SecretsManager::Secret":
		return "arn:aws:secretsmanager:" + testRegion + ":" + testAccount + ":secret:" + name + "-abc123-XyZ987"
	case "AWS::SNS::Topic":
		return "arn:aws:sns:" + testRegion + ":" + testAccount + ":" + name
	case "AWS::SQS::Queue":
		return "https://sqs." + testRegion + ".amazonaws.com/" + testAccount + "/" + name
	}
	return strings.ToLower(name)
}

func (tm *template) getAtt(s string) string {
	name, attr, _ := strings.Cut(s, ".")
	id := tm.ref(name)
	switch {
	case attr == "Arn" && tm.doc["Resources"].(map[string]any)[name].(map[string]any)["Type"] == "AWS::S3::Bucket":
		return "arn:aws:s3:::" + id
	case attr == "Arn":
		return "arn:aws:service:" + testRegion + ":" + testAccount + ":" + id
	}
	return name + "." + attr
}

var subst = regexp.MustCompile(`\$\{([^!}][^}]*)\}`)

func (tm *template) resolve(v any) any {
	switch v := v.(type) {
	case []any:
		out := []any{}
		for _, e := range v {
			if r := tm.resolve(e); r != (noValue{}) {
				out = append(out, r)
			}
		}
		return out
	case map[string]any:
		if len(v) == 1 {
			for fn, arg := range v {
				if r, ok := tm.function(fn, arg); ok {
					return r
				}
			}
		}
		out := map[string]any{}
		for k, e := range v {
			if r := tm.resolve(e); r != any(noValue{}) {
				out[k] = r
			}
		}
		return out
	}
	return v
}

func (tm *template) function(fn string, arg any) (any, bool) {
	list, _ := arg.([]any)
	str := func(v any) string { return tm.resolve(v).(string) }
	switch fn {
	case "Ref":
		if arg == "AWS::NoValue" {
			return noValue{}, true
		}
		return tm.ref(arg.(string)), true
	case "Fn::GetAtt":
		return tm.getAtt(arg.(string)), true
	case "Fn::If":
		if len(list) != 3 {
			tm.t.Fatalf("%s: !If takes three values: %v", tm.file, arg)
		}
		if tm.condition(map[string]any{"Condition": list[0]}) {
			return tm.resolve(list[1]), true
		}
		return tm.resolve(list[2]), true
	case "Fn::Sub":
		text, vars := "", map[string]any{}
		if list != nil {
			text, vars = list[0].(string), list[1].(map[string]any)
		} else {
			text = arg.(string)
		}
		return subst.ReplaceAllStringFunc(text, func(m string) string {
			name := m[2 : len(m)-1]
			if v, ok := vars[name]; ok {
				return str(v)
			}
			if strings.Contains(name, ".") {
				return tm.getAtt(name)
			}
			return tm.ref(name)
		}), true
	case "Fn::Split":
		var out []any
		for _, p := range strings.Split(str(list[1]), list[0].(string)) {
			out = append(out, p)
		}
		return out, true
	case "Fn::Select":
		n, err := strconv.Atoi(fmt.Sprint(list[0]))
		from := tm.resolve(list[1]).([]any)
		if err != nil || n >= len(from) {
			tm.t.Fatalf("%s: !Select %v", tm.file, arg)
		}
		return from[n], true
	case "Fn::Join":
		var parts []string
		for _, p := range tm.resolve(list[1]).([]any) {
			parts = append(parts, p.(string))
		}
		return strings.Join(parts, list[0].(string)), true
	case "Fn::ImportValue":
		return "import-" + str(arg), true
	}
	if strings.HasPrefix(fn, "Fn::") {
		tm.t.Fatalf("%s: %s is not known to this test", tm.file, fn)
	}
	return nil, false
}

func (tm *template) condition(c any) bool {
	tm.t.Helper()
	m, ok := c.(map[string]any)
	if !ok || len(m) != 1 {
		tm.t.Fatalf("%s: not a condition: %v", tm.file, c)
	}
	for fn, arg := range m {
		if fn == "Condition" {
			def, ok := tm.doc["Conditions"].(map[string]any)[arg.(string)]
			if !ok {
				tm.t.Fatalf("%s: no condition %v", tm.file, arg)
			}
			return tm.condition(def)
		}
		list := arg.([]any)
		switch fn {
		case "Fn::Equals":
			return tm.resolve(list[0]) == tm.resolve(list[1])
		case "Fn::Not":
			return !tm.condition(list[0])
		case "Fn::Or":
			return tm.condition(list[0]) || tm.condition(list[1])
		case "Fn::And":
			return tm.condition(list[0]) && tm.condition(list[1])
		}
		tm.t.Fatalf("%s: condition %s is not known to this test", tm.file, fn)
	}
	return false
}

// at is the value under the keys given, one below the other.
func at(t *testing.T, v any, keys ...string) any {
	t.Helper()
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok || m[k] == nil {
			t.Fatalf("no %s in %v", strings.Join(keys, "."), v)
		}
		v = m[k]
	}
	return v
}

func anyOf(v any) []string {
	var out []string
	if list, ok := v.([]any); ok {
		for _, e := range list {
			out = append(out, fmt.Sprint(e))
		}
		return out
	}
	return []string{fmt.Sprint(v)}
}

// ---- IAM: does a policy refuse a request? ----

// caller is who asks: the values of the condition keys. A key that is not
// there is one the request doesn't carry.
type caller map[string]string

const mfaKey, whoKey = "aws:MultiFactorAuthPresent", "aws:PrincipalArn"

func like(pattern, s string) bool {
	ok, err := path.Match(strings.NewReplacer("/", "\x00", "[", "\\[", "\\", "\\\\").Replace(pattern), strings.ReplaceAll(s, "/", "\x00"))
	return err == nil && ok
}

func holds(t *testing.T, op, key string, want []string, who caller) bool {
	t.Helper()
	if len(want) == 0 {
		t.Fatalf("%s %s with nothing to compare with", op, key)
	}
	have, there := who[key]
	among := func(same func(a, b string) bool) bool {
		for _, w := range want {
			if same(w, have) {
				return true
			}
		}
		return false
	}
	exact := func(a, b string) bool { return a == b }
	switch op {
	case "Bool", "StringEquals":
		return there && among(exact)
	case "BoolIfExists":
		return !there || among(exact)
	case "ArnLike", "ArnEquals":
		return there && among(like)
	case "ArnNotLike", "ArnNotEquals":
		return !there || !among(like)
	case "NumericGreaterThanIfExists":
		n, _ := strconv.Atoi(have)
		w, err := strconv.Atoi(want[0])
		if err != nil {
			t.Fatal(err)
		}
		return !there || n > w
	}
	t.Fatalf("condition operator %s is not known to this test", op)
	return false
}

// refuses says whether a Deny of the policy document applies to the request,
// and by which statement.
func refuses(t *testing.T, policy any, action, resource string, who caller) (string, bool) {
	t.Helper()
	for _, s := range at(t, policy, "Statement").([]any) {
		st := s.(map[string]any)
		if st["Effect"] != "Deny" {
			continue
		}
		if p, ok := st["Principal"]; ok && p != "*" {
			t.Fatalf("a Deny for %v", p)
		}
		covers := func(field, asked string) bool {
			for _, p := range anyOf(at(t, st, field)) {
				if like(p, asked) {
					return true
				}
			}
			return false
		}
		if !covers("Action", action) || !covers("Resource", resource) {
			continue
		}
		all := true
		if conds, ok := st["Condition"].(map[string]any); ok {
			for op, keys := range conds {
				for key, want := range keys.(map[string]any) {
					all = all && holds(t, op, key, anyOf(want), who)
				}
			}
		}
		if all {
			return fmt.Sprint(st["Sid"]), true
		}
	}
	return "", false
}

// ---- EventBridge: does a rule's pattern match an event? ----

// matches says whether an event pattern matches an event: every field of the
// pattern is in the event, with one of the values listed, or one of the
// patterns under $or. A list in the event matches by any of its members.
func matches(t *testing.T, pattern, event any) bool {
	t.Helper()
	if list, ok := event.([]any); ok {
		for _, e := range list {
			if matches(t, pattern, e) {
				return true
			}
		}
		return false
	}
	if values, ok := pattern.([]any); ok {
		for _, v := range values {
			op, ok := v.(map[string]any)
			if !ok {
				if v == event {
					return true
				}
				continue
			}
			for name, arg := range op {
				s, isString := event.(string)
				switch name {
				case "prefix":
					if isString && strings.HasPrefix(s, arg.(string)) {
						return true
					}
				case "anything-but":
					if event != nil && !hasString(arg.([]any), fmt.Sprint(event)) {
						return true
					}
				default:
					t.Fatalf("event pattern %s is not known to this test", name)
				}
			}
		}
		return false
	}
	fields, _ := event.(map[string]any)
	for key, p := range pattern.(map[string]any) {
		if key == "$or" {
			one := false
			for _, branch := range p.([]any) {
				one = one || matches(t, branch, event)
			}
			if !one {
				return false
			}
			continue
		}
		if v, ok := fields[key]; !ok || !matches(t, p, v) {
			return false
		}
	}
	return true
}

// ---- the parser against itself ----

func TestTemplatesAreRead(t *testing.T) {
	d := &yamlDoc{lines: strings.Split(`# a comment
A: one   # another
"b:c": !If
  - X
  - k: v
    l: [1, "two, 2", !Ref AWS::NoValue, { m: !GetAtt N.Arn, "o:p": q }]
  - - nested
    - !Sub "${A}: b"
Text: |
  line one
    line two

Folded: >-
  several
  words
List:
- flat: true
  "aws:X": "false"
Open: [a,
  b]
Plain: more
  than one line
`, "\n")}
	got, _ := json.Marshal(d.block(d.next()))
	want := `{"A":"one","Folded":"several words","List":[{"aws:X":"false","flat":true}],"Open":["a","b"],"Plain":"more than one line","Text":"line one\n  line two\n",` +
		`"b:c":{"Fn::If":["X",{"k":"v","l":["1","two, 2",{"Ref":"AWS::NoValue"},{"m":{"Fn::GetAtt":"N.Arn"},"o:p":"q"}]},["nested",{"Fn::Sub":"${A}: b"}]]}}`
	if string(got) != want {
		t.Errorf("read as\n%s\nwant\n%s", got, want)
	}
	for _, bad := range []string{"a: 1\na: 2", "a: 1\n  b: 2", "a: [1", "a: {b: 1, b: 2}", "a\nb: 1"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%q was read", bad)
				}
			}()
			d := &yamlDoc{lines: strings.Split(bad, "\n")}
			d.block(d.next())
		}()
	}
	if out := os.Getenv("SCRIPTTEST_TEMPLATES"); out != "" { // to compare with another reader
		for _, f := range nextTemplates {
			j, _ := json.Marshal(loadedDoc(t, f))
			os.WriteFile(out+"/"+strings.ReplaceAll(strings.TrimPrefix(f, "../../"), "/", "_")+".json", j, 0o644)
		}
	}
}
