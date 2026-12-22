package search

import (
	"fmt"
	"strings"
	"testing"
)

func sql(t *testing.T, q string) (string, []any) {
	t.Helper()
	n, err := Parse(q)
	if err != nil {
		t.Fatalf("%q: %v", q, err)
	}
	var args []any
	out := Compile(n, func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) })
	return out, args
}

func TestPrecedenceAndOperators(t *testing.T) {
	// OR binds looser than AND: a b | c  is  (a AND b) OR c.
	got, _ := sql(t, "a b | c")
	if !strings.HasPrefix(got, "((") || !strings.Contains(got, ") OR (") {
		t.Fatalf("a b | c = %s", got)
	}
	n, _ := Parse("a b | c")
	if o, ok := n.(Or); !ok || len(o.Kids) != 2 {
		t.Fatalf("tree %#v", n)
	}
	if _, ok := n.(Or).Kids[0].(And); !ok {
		t.Fatalf("left of OR should be an AND: %#v", n)
	}
	// Parentheses override.
	n, _ = Parse("a (b | c)")
	if a, ok := n.(And); !ok || len(a.Kids) != 2 {
		t.Fatalf("tree %#v", n)
	}
	// Word and symbol forms are the same tree.
	for _, pair := range [][2]string{{"a AND b", "a b"}, {"a & b", "a b"}, {"a OR b", "a | b"}, {"NOT a", "-a"}, {"!a", "-a"}, {"- a", "-a"}} {
		x, _ := Parse(pair[0])
		y, _ := Parse(pair[1])
		if fmt.Sprintf("%#v", x) != fmt.Sprintf("%#v", y) {
			t.Errorf("%q != %q: %#v vs %#v", pair[0], pair[1], x, y)
		}
	}
}

func TestFieldsPhrasesAndLiterals(t *testing.T) {
	n, _ := Parse(`tag:prod "web server" name:"my host" web-01`)
	a := n.(And)
	want := []Term{{"tag", "prod"}, {"", "web server"}, {"name", "my host"}, {"", "web-01"}}
	for i, w := range want {
		if a.Kids[i] != Node(w) {
			t.Errorf("kid %d = %#v, want %#v", i, a.Kids[i], w)
		}
	}
	// An unknown field name is just text (a time like 10:30, an IPv6 address).
	n, _ = Parse("fe80::1")
	if n.(Term).Text != "fe80::1" || n.(Term).Field != "" {
		t.Fatalf("%#v", n)
	}
}

func TestBoundValuesNeverInlined(t *testing.T) {
	out, args := sql(t, `name:"x'; DROP TABLE servers; --" 50%_off`)
	if strings.Contains(out, "DROP") || strings.Contains(out, "50") {
		t.Fatalf("user text leaked into SQL: %s", out)
	}
	if len(args) != 2 || args[1] != `%50\%\_off%` {
		t.Fatalf("args %#v", args)
	}
}

func TestErrors(t *testing.T) {
	for _, q := range []string{"(a", "a)", "()", "a |", "| a", `"open`, "NOT", "tag:", "((((((((((((((a))))))))))))))", strings.Repeat("a ", 40), strings.Repeat("x", 600)} {
		if _, err := Parse(q); err == nil {
			t.Errorf("%q should fail", q)
		} else if _, ok := err.(*Error); !ok {
			t.Errorf("%q: error type %T", q, err)
		}
	}
	if n, err := Parse("   "); n != nil || err != nil {
		t.Fatalf("blank: %v %v", n, err)
	}
}
