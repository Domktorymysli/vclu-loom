package mcrypto

// Loader for the connectedhomeip test vector headers vendored unchanged in
// third_party/connectedhomeip/crypto-tests (src/crypto/tests at commit
// 3e201930b3019c69194a6cc46f3505584dffdde0). It reads the subset of C they use:
// byte arrays, designated initialisers, string literals and lists of vectors.

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

const chipDir = "../third_party/connectedhomeip/crypto-tests/"

type cKind int

const (
	cNum cKind = iota
	cIdent
	cString
	cList
	cCall
	cRef
)

type cval struct {
	kind   cKind
	num    uint64
	str    string // identifier, string literal, call or reference target
	items  []cval
	fields map[string]cval
	line   int
}

type cfile struct {
	name  string
	decls map[string]cval
}

type ctok struct {
	s    string
	str  bool // string literal, s holds the decoded bytes
	line int
}

func loadC(t *testing.T, name string) *cfile {
	t.Helper()
	src, err := os.ReadFile(chipDir + name)
	if err != nil {
		t.Fatal(err)
	}
	toks := tokenizeC(t, string(src))
	f := &cfile{name: name, decls: map[string]cval{}}
	for i := 0; i < len(toks); {
		switch toks[i].s {
		case "namespace": // namespace x {
			i += 3
			continue
		case "}":
			i++
			continue
		}
		// a declaration runs to '=' or ';' at depth 0
		depth, j, eq := 0, i, -1
		for ; j < len(toks); j++ {
			s := toks[j].s
			if toks[j].str {
				continue
			}
			switch s {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				depth--
			}
			if depth == 0 && (s == "=" || s == ";") {
				if s == "=" {
					eq = j
				}
				break
			}
		}
		if eq < 0 {
			i = j + 1
			continue
		}
		name := declName(toks[i:eq])
		p := &cparser{toks: toks, i: eq + 1, t: t}
		v := p.value()
		if p.i < len(toks) && toks[p.i].s == ";" {
			p.i++
		}
		v.line = toks[i].line
		f.decls[name] = v
		i = p.i
	}
	return f
}

// declName is the last identifier outside brackets.
func declName(toks []ctok) string {
	name, depth := "", 0
	for _, tk := range toks {
		switch tk.s {
		case "[":
			depth++
		case "]":
			depth--
		default:
			if depth == 0 && isIdent(tk.s) {
				name = tk.s
			}
		}
	}
	return name
}

func isIdent(s string) bool {
	if s == "" {
		return false
	}
	c := s[0]
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func tokenizeC(t *testing.T, src string) []ctok {
	var toks []ctok
	line := 1
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			line += strings.Count(src[i:i+2+end], "\n")
			i += end + 4
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '"':
			var b strings.Builder
			i++
			for src[i] != '"' {
				if src[i] == '\\' {
					switch src[i+1] {
					case 'x':
						n, err := strconv.ParseUint(src[i+2:i+4], 16, 8)
						if err != nil {
							t.Fatalf("line %d: %v", line, err)
						}
						b.WriteByte(byte(n))
						i += 4
					case 'n':
						b.WriteByte('\n')
						i += 2
					default:
						b.WriteByte(src[i+1])
						i += 2
					}
					continue
				}
				b.WriteByte(src[i])
				i++
			}
			i++
			// adjacent literals concatenate
			if n := len(toks); n > 0 && toks[n-1].str {
				toks[n-1].s += b.String()
			} else {
				toks = append(toks, ctok{s: b.String(), str: true, line: line})
			}
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9':
			j := i
			for j < len(src) && (src[j] == '_' || src[j] == ':' || src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z' || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			toks = append(toks, ctok{s: src[i:j], line: line})
			i = j
		default:
			toks = append(toks, ctok{s: string(c), line: line})
			i++
		}
	}
	return toks
}

type cparser struct {
	toks []ctok
	i    int
	t    *testing.T
}

func (p *cparser) peek() ctok { return p.toks[p.i] }

func (p *cparser) next() ctok {
	tk := p.toks[p.i]
	p.i++
	return tk
}

func (p *cparser) expect(s string) {
	if tk := p.next(); tk.s != s || tk.str {
		p.t.Fatalf("line %d: want %q, got %q", tk.line, s, tk.s)
	}
}

func (p *cparser) value() cval {
	tk := p.next()
	switch {
	case tk.str:
		return cval{kind: cString, str: tk.s, line: tk.line}
	case tk.s == "{":
		v := cval{kind: cList, fields: map[string]cval{}, line: tk.line}
		for p.peek().s != "}" {
			if p.peek().s == "." && !p.peek().str {
				p.next()
				field := p.next().s
				p.expect("=")
				v.fields[field] = p.value()
			} else {
				v.items = append(v.items, p.value())
			}
			if p.peek().s == "," {
				p.next()
			}
		}
		p.next()
		return v
	case tk.s == "&":
		target := p.next().s
		if p.peek().s == "[" {
			for p.next().s != "]" {
			}
		}
		return cval{kind: cRef, str: target, line: tk.line}
	case tk.s[0] >= '0' && tk.s[0] <= '9':
		n, err := strconv.ParseUint(strings.TrimRight(tk.s, "uUlL"), 0, 64)
		if err != nil {
			p.t.Fatalf("line %d: %v", tk.line, err)
		}
		return cval{kind: cNum, num: n, line: tk.line}
	case isIdent(tk.s):
		if p.peek().s == "<" {
			for p.next().s != ">" {
			}
		}
		if p.peek().s == "(" {
			p.next()
			v := cval{kind: cCall, str: tk.s, line: tk.line}
			for p.peek().s != ")" {
				v.items = append(v.items, p.value())
				if p.peek().s == "," {
					p.next()
				}
			}
			p.next()
			return v
		}
		return cval{kind: cIdent, str: tk.s, line: tk.line}
	}
	p.t.Fatalf("line %d: unexpected %q", tk.line, tk.s)
	return cval{}
}

// vec is one test vector struct with its origin.
type vec struct {
	f      *cfile
	name   string
	line   int
	fields map[string]cval
	t      *testing.T
}

func (v vec) String() string { return fmt.Sprintf("%s:%d %s", v.f.name, v.line, v.name) }

// vectors resolves the named list of vectors (pointers, names or inline structs).
func (f *cfile) vectors(t *testing.T, list string) []vec {
	t.Helper()
	l, ok := f.decls[list]
	if !ok {
		t.Fatalf("%s: no %s", f.name, list)
	}
	var out []vec
	for i, it := range l.items {
		switch it.kind {
		case cRef, cIdent:
			d, ok := f.decls[it.str]
			if !ok {
				t.Fatalf("%s: no %s", f.name, it.str)
			}
			out = append(out, vec{f: f, name: it.str, line: d.line, fields: d.fields, t: t})
		case cList:
			out = append(out, vec{f: f, name: fmt.Sprintf("%s[%d]", list, i), line: it.line, fields: it.fields, t: t})
		}
	}
	return out
}

func (f *cfile) bytes(t *testing.T, v cval) []byte {
	switch v.kind {
	case cString:
		return []byte(v.str)
	case cList:
		b := make([]byte, 0, len(v.items))
		for _, it := range v.items {
			if it.kind != cNum || it.num > 0xff {
				t.Fatalf("%s:%d: not a byte array", f.name, v.line)
			}
			b = append(b, byte(it.num))
		}
		return b
	case cIdent, cRef:
		if v.str == "nullptr" {
			return nil
		}
		d, ok := f.decls[v.str]
		if !ok {
			t.Fatalf("%s:%d: no %s", f.name, v.line, v.str)
		}
		return f.bytes(t, d)
	case cCall:
		return f.bytes(t, v.items[0]) // from_const_char("..."), reinterpret_cast<...>("...")
	}
	t.Fatalf("%s:%d: not bytes", f.name, v.line)
	return nil
}

// b returns a byte field, cut to its length field when there is one; nullptr is nil.
func (v vec) b(field string, lenField ...string) []byte {
	fv, ok := v.fields[field]
	if !ok {
		v.t.Fatalf("%s: no field %s", v, field)
	}
	b := v.f.bytes(v.t, fv)
	if len(lenField) > 0 && b != nil {
		n := v.n(lenField[0])
		if n > uint64(len(b)) {
			v.t.Fatalf("%s: %s longer than its data", v, lenField[0])
		}
		b = b[:n]
	}
	return b
}

func (v vec) n(field string) uint64 {
	fv, ok := v.fields[field]
	if !ok {
		v.t.Fatalf("%s: no field %s", v, field)
	}
	switch fv.kind {
	case cNum:
		return fv.num
	case cCall:
		if fv.str == "sizeof" {
			return uint64(len(v.f.bytes(v.t, fv.items[0])))
		}
	}
	v.t.Fatalf("%s: %s is not a number", v, field)
	return 0
}

func (v vec) ident(field string) string { return v.fields[field].str }
