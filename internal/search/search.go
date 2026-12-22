// Package search parses the Servers search box: words, quoted phrases,
// field:value terms, AND / OR / NOT and parentheses. It produces a tree and
// can compile it to a parameterised SQL condition, so nothing a user types
// reaches the SQL as text.
//
//	web                     name, address or tag contains "web"
//	prod dc                 both (a space is AND)
//	web | db                either ("OR" works too)
//	-test                   not ("NOT test" works too)
//	(web|db) prod -test     (web or db) and prod and not test
//	tag:prod "web server"   one field; a quoted phrase
//
// Fields: name, addr (address), tag, os, group. Order of evaluation: NOT,
// then AND, then OR; parentheses override it.
package search

import (
	"fmt"
	"strings"
	"unicode"
)

// Limits keep a pasted or hostile expression from building a huge query.
const (
	MaxLength = 500
	MaxTerms  = 30
	MaxDepth  = 12
)

// Error is a malformed expression; its text is safe to show to the user.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func errf(format string, a ...any) *Error { return &Error{Msg: "search: " + fmt.Sprintf(format, a...)} }

// Node is one part of the expression tree.
type Node interface{ node() }

type (
	// And and Or hold two or more children.
	And struct{ Kids []Node }
	Or  struct{ Kids []Node }
	Not struct{ Kid Node }
	// Term is a substring match; Field "" means name, address or tag.
	Term struct{ Field, Text string }
)

func (And) node()  {}
func (Or) node()   {}
func (Not) node()  {}
func (Term) node() {}

var fields = map[string]string{
	"name": "name", "addr": "addr", "address": "addr", "tag": "tag", "os": "os", "group": "group",
}

type tok struct {
	kind string // "(" ")" "|" "&" "-" "word" "phrase"
	text string
	pos  int
}

func lex(q string) ([]tok, error) {
	var out []tok
	rs := []rune(q)
	for i := 0; i < len(rs); {
		r := rs[i]
		switch {
		case unicode.IsSpace(r):
			i++
		case r == '(' || r == ')' || r == '|' || r == '&':
			out = append(out, tok{kind: string(r), pos: i})
			i++
		case r == '"':
			j := i + 1
			for j < len(rs) && rs[j] != '"' {
				j++
			}
			if j >= len(rs) {
				return nil, errf("a quote is not closed")
			}
			out = append(out, tok{kind: "phrase", text: string(rs[i+1 : j]), pos: i})
			i = j + 1
		default:
			j := i
			for j < len(rs) && !unicode.IsSpace(rs[j]) && !strings.ContainsRune(`()|&"`, rs[j]) {
				// a quoted value may follow field: directly
				if rs[j] == ':' && j+1 < len(rs) && rs[j+1] == '"' {
					j++
					break
				}
				j++
			}
			out = append(out, tok{kind: "word", text: string(rs[i:j]), pos: i})
			i = j
		}
	}
	return out, nil
}

type parser struct {
	toks  []tok
	i     int
	terms int
}

func (p *parser) peek() *tok {
	if p.i < len(p.toks) {
		return &p.toks[p.i]
	}
	return nil
}

// Parse turns the search text into a tree. Empty text returns nil, nil.
func Parse(q string) (Node, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return nil, nil
	}
	if len([]rune(q)) > MaxLength {
		return nil, errf("the expression is longer than %d characters", MaxLength)
	}
	toks, err := lex(q)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	n, err := p.or(0)
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t != nil {
		return nil, errf("unexpected %q", t.kind)
	}
	return n, nil
}

func isWord(t *tok, w string) bool { return t != nil && t.kind == "word" && t.text == w }

func (p *parser) or(depth int) (Node, error) {
	first, err := p.and(depth)
	if err != nil {
		return nil, err
	}
	kids := []Node{first}
	for {
		t := p.peek()
		if t != nil && (t.kind == "|" || isWord(t, "OR")) {
			p.i++
			n, err := p.and(depth)
			if err != nil {
				return nil, err
			}
			kids = append(kids, n)
			continue
		}
		break
	}
	if len(kids) == 1 {
		return first, nil
	}
	return Or{kids}, nil
}

func (p *parser) and(depth int) (Node, error) {
	first, err := p.not(depth)
	if err != nil {
		return nil, err
	}
	kids := []Node{first}
	for {
		t := p.peek()
		if t == nil || t.kind == ")" || t.kind == "|" || isWord(t, "OR") {
			break
		}
		if t.kind == "&" || isWord(t, "AND") {
			p.i++
		}
		n, err := p.not(depth)
		if err != nil {
			return nil, err
		}
		kids = append(kids, n)
	}
	if len(kids) == 1 {
		return first, nil
	}
	return And{kids}, nil
}

func (p *parser) not(depth int) (Node, error) {
	t := p.peek()
	if t == nil {
		return nil, errf("the expression ends where a term is expected")
	}
	if isWord(t, "NOT") || (t.kind == "word" && (t.text == "-" || t.text == "!")) {
		p.i++
		n, err := p.not(depth)
		if err != nil {
			return nil, err
		}
		return Not{n}, nil
	}
	if t.kind == "word" && len(t.text) > 1 && (t.text[0] == '-' || t.text[0] == '!') {
		// "-test": negate the rest of the word as a term
		p.toks[p.i].text = t.text[1:]
		n, err := p.not(depth)
		if err != nil {
			return nil, err
		}
		return Not{n}, nil
	}
	return p.atom(depth)
}

func (p *parser) atom(depth int) (Node, error) {
	t := p.peek()
	switch {
	case t == nil:
		return nil, errf("the expression ends where a term is expected")
	case t.kind == "(":
		if depth >= MaxDepth {
			return nil, errf("parentheses nest deeper than %d", MaxDepth)
		}
		p.i++
		n, err := p.or(depth + 1)
		if err != nil {
			return nil, err
		}
		if c := p.peek(); c == nil || c.kind != ")" {
			return nil, errf("a parenthesis is not closed")
		}
		p.i++
		return n, nil
	case t.kind == ")":
		return nil, errf("a closing parenthesis has no opening one")
	case t.kind == "|" || t.kind == "&":
		return nil, errf("%q needs a term on both sides", t.kind)
	}
	p.i++
	p.terms++
	if p.terms > MaxTerms {
		return nil, errf("more than %d terms", MaxTerms)
	}
	if t.kind == "phrase" {
		return Term{Text: t.text}, nil
	}
	field, text := "", t.text
	if k := strings.IndexByte(text, ':'); k > 0 {
		if f, ok := fields[strings.ToLower(text[:k])]; ok {
			field, text = f, text[k+1:]
			if text == "" { // field:"quoted phrase"
				if n := p.peek(); n != nil && n.kind == "phrase" {
					text = n.text
					p.i++
				} else {
					return nil, errf("%s: needs a value", f)
				}
			}
		}
	}
	return Term{Field: field, Text: text}, nil
}

// Compile returns a SQL condition over the servers table (alias s). arg
// registers a bound value and returns its placeholder.
func Compile(n Node, arg func(any) string) string {
	switch v := n.(type) {
	case And:
		return join(v.Kids, " AND ", arg)
	case Or:
		return join(v.Kids, " OR ", arg)
	case Not:
		return "NOT " + Compile(v.Kid, arg)
	case Term:
		ph := arg("%" + escapeLike(v.Text) + "%")
		tag := "EXISTS (SELECT 1 FROM unnest(s.tags) AS t(tag) WHERE t.tag ILIKE " + ph + ")"
		switch v.Field {
		case "name":
			return "(s.name ILIKE " + ph + ")"
		case "addr":
			return "(s.address ILIKE " + ph + ")"
		case "tag":
			return "(" + tag + ")"
		case "os":
			return "(COALESCE(s.os_name,'') ILIKE " + ph + " OR COALESCE(s.os_family,'') ILIKE " + ph + " OR COALESCE(s.os_id,'') ILIKE " + ph + ")"
		case "group":
			return "EXISTS (SELECT 1 FROM group_servers gs JOIN groups g ON g.id = gs.group_id WHERE gs.server_id = s.id AND g.name ILIKE " + ph + ")"
		}
		return "(s.name ILIKE " + ph + " OR s.address ILIKE " + ph + " OR " + tag + ")"
	}
	return "TRUE"
}

func join(kids []Node, sep string, arg func(any) string) string {
	parts := make([]string, len(kids))
	for i, k := range kids {
		parts[i] = Compile(k, arg)
	}
	return "(" + strings.Join(parts, sep) + ")"
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
