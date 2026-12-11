package model

import "testing"

func TestRedundancy(t *testing.T) {
	cases := []struct {
		in        string
		text      string
		size      int
		minOnline int
	}{
		{"", "N+1", 4, 3},
		{"n+1", "N+1", 4, 3},
		{"N+2", "N+2", 5, 3},
		{"N", "N", 3, 3},
		{"Majority", "Majority", 4, 3},
		{"majority", "Majority", 5, 3},
		{"50%+1", "Majority", 4, 3}, // same rule, normalized
		{"50% + 1", "Majority", 5, 3},
		{"50%+1", "Majority", 3, 2},
		{"50%", "50%", 4, 2},
		{"66%", "66%", 3, 2},
		{"100%", "100%", 3, 3},
		{"2", "2", 5, 2},
		{"N+5", "N+5", 3, 0}, // clamped
		{"7", "7", 3, 3},     // clamped
	}
	for _, c := range cases {
		r, err := ParseRedundancy(c.in)
		if err != nil {
			t.Fatalf("%q: %v", c.in, err)
		}
		if r.Text != c.text || r.MinOnline(c.size) != c.minOnline {
			t.Errorf("%q: text %q min %d, want %q %d", c.in, r.Text, r.MinOnline(c.size), c.text, c.minOnline)
		}
	}
	for _, bad := range []string{"N-1", "x", "150%", "0%", "50%-1", "N+", "-2"} {
		if _, err := ParseRedundancy(bad); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
	r, _ := ParseRedundancy("N+1")
	if got := r.MaxDown(3, 1); got != 0 {
		t.Errorf("N+1 with one node already down: MaxDown = %d, want 0", got)
	}
	r, _ = ParseRedundancy("50%+1")
	if got := r.MaxDown(2, 0); got != 0 {
		t.Errorf("2-node quorum cannot lose a node: MaxDown = %d", got)
	}
}
