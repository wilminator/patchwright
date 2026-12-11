package model

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Redundancy is an HA cluster's availability rule: how many members must
// stay online while others are patched. Admins write it the way clusters
// are usually described:
//
//	N+1     one spare: at most 1 member down at a time (N+2: 2, N: none)
//	Majority a strict majority online (quorum); same as 50%+1
//	66%     at least two thirds online (rounded up)
//	3       at least 3 members online
//
// Percentages are of all members of the group, not only those in a
// deployment. "P%" rounds up so the rule is never weaker than written;
// "P%+k" is the quorum idiom (floor of P% plus k), so 50%+1 is a strict
// majority for any size.
type Redundancy struct {
	Spares  int     // "N+k": k; -1 when the rule is not of this form
	Percent float64 // "P%[+k]": P; 0 when not used
	Plus    int     // "P%+k": k
	Min     int     // plain number: minimum online; -1 when not used
	Text    string  // normalized form, e.g. "N+1", "Majority", "3"
}

// DefaultRedundancy is N+1: one node at a time.
const DefaultRedundancy = "N+1"

// ParseRedundancy reads a redundancy rule (see Redundancy).
func ParseRedundancy(s string) (Redundancy, error) {
	t := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	if t == "" {
		t = DefaultRedundancy
	}
	r := Redundancy{Spares: -1, Min: -1}
	bad := fmt.Errorf("redundancy %q: use N+k (spares), Majority, or a minimum number online (percent forms like 66%% or 50%%+1 also work)", s)
	switch {
	case t == "MAJORITY":
		r.Percent, r.Plus = 50, 1 // strict majority, the same as 50%+1
	case strings.HasPrefix(t, "N"):
		rest := strings.TrimPrefix(t, "N")
		if rest == "" {
			r.Spares = 0
			break
		}
		if !strings.HasPrefix(rest, "+") {
			return r, bad
		}
		k, err := strconv.Atoi(rest[1:])
		if err != nil || k < 0 {
			return r, bad
		}
		r.Spares = k
	case strings.Contains(t, "%"):
		pct, plus, _ := strings.Cut(t, "%")
		p, err := strconv.ParseFloat(pct, 64)
		if err != nil || p <= 0 || p > 100 {
			return r, bad
		}
		r.Percent = p
		if plus != "" {
			if !strings.HasPrefix(plus, "+") {
				return r, bad
			}
			k, err := strconv.Atoi(plus[1:])
			if err != nil || k < 0 {
				return r, bad
			}
			r.Plus = k
		}
	default:
		k, err := strconv.Atoi(t)
		if err != nil || k < 0 {
			return r, bad
		}
		r.Min = k
	}
	r.Text = r.String()
	return r, nil
}

func (r Redundancy) String() string {
	switch {
	case r.Spares >= 0:
		if r.Spares == 0 {
			return "N"
		}
		return fmt.Sprintf("N+%d", r.Spares)
	case r.Percent == 50 && r.Plus == 1:
		return "Majority"
	case r.Percent > 0:
		p := strconv.FormatFloat(r.Percent, 'f', -1, 64)
		if r.Plus > 0 {
			return fmt.Sprintf("%s%%+%d", p, r.Plus)
		}
		return p + "%"
	default:
		return strconv.Itoa(r.Min)
	}
}

// MinOnline is how many of size members must stay online.
func (r Redundancy) MinOnline(size int) int {
	var m int
	switch {
	case r.Spares >= 0:
		m = size - r.Spares
	case r.Percent > 0:
		// "P%" rounds up (never weaker than written). "P%+k" is the
		// quorum idiom: the floor of P% plus k, so 50%+1 is a strict
		// majority for any size (2 of 3, 3 of 4, 3 of 5). The epsilon keeps
		// 50% of 4 at exactly 2.
		exact := r.Percent * float64(size) / 100
		if r.Plus > 0 {
			m = int(math.Floor(exact+1e-9)) + r.Plus
		} else {
			m = int(math.Ceil(exact - 1e-9))
		}
	default:
		m = r.Min
	}
	return min(max(m, 0), size)
}

// MaxDown is how many more members may be taken down when size members
// exist and alreadyDown of them are known to be offline. It can be 0 (or
// less): then no member may be rebooted right now.
func (r Redundancy) MaxDown(size, alreadyDown int) int {
	return size - r.MinOnline(size) - alreadyDown
}
