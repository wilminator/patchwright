package catalog

import (
	"strconv"
	"strings"
	"unicode"
)

// CompareVersions orders two application version strings and returns -1, 0
// or +1 (a < b, a == b, a > b).
//
// Why not semver? Third-party apps do not follow one scheme. Windows MSI
// DisplayVersions have four parts ("24.08.00.0"), GitHub tags carry a "v"
// prefix ("v8.6.4"), Java uses "jdk-21.0.5+11", and VMware Tools uses
// "12.5.0-24276846". So the rules are deliberately forgiving:
//
//   - A leading "v" or any other non-digit prefix ("jdk-", "release-") is
//     ignored.
//   - The numeric core is digits separated by ".", "_", "+" or a "-" that is
//     followed by a digit. Segments compare as numbers, so 1.2.10 > 1.2.9,
//     and missing segments count as zero, so 24.08 == 24.08.00.0.
//   - If the core is followed by "-" + letter, or directly by a letter
//     ("1.0-beta2", "1.0rc1"), that is a pre-release and sorts BELOW the
//     same core without a suffix. Two pre-releases compare naturally.
//   - Any other trailing text (".windows.1", " (x64)") is ignored.
//
// Strings with no digits at all compare as plain strings, which at least
// makes the result deterministic.
func CompareVersions(a, b string) int {
	pa, pb := parseVersion(a), parseVersion(b)
	if !pa.ok || !pb.ok {
		return sign(strings.Compare(strings.TrimSpace(a), strings.TrimSpace(b)))
	}
	n := max(len(pa.nums), len(pb.nums))
	for i := 0; i < n; i++ {
		x, y := seg(pa.nums, i), seg(pb.nums, i)
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case pa.pre == "" && pb.pre == "":
		return 0
	case pa.pre == "":
		return 1 // release beats pre-release
	case pb.pre == "":
		return -1
	}
	return naturalCompare(pa.pre, pb.pre)
}

// IsNewer reports whether latest is strictly newer than installed. Empty
// strings never count as newer, so an unknown latest version never shows
// a false "update available".
func IsNewer(latest, installed string) bool {
	if strings.TrimSpace(latest) == "" || strings.TrimSpace(installed) == "" {
		return false
	}
	return CompareVersions(latest, installed) > 0
}

type parsedVersion struct {
	nums []uint64
	pre  string
	ok   bool
}

func parseVersion(s string) parsedVersion {
	s = strings.ToLower(strings.TrimSpace(s))
	// Skip any prefix up to the first digit ("v", "jdk-", "release-").
	start := strings.IndexFunc(s, unicode.IsDigit)
	if start < 0 {
		return parsedVersion{}
	}
	s = s[start:]
	var p parsedVersion
	p.ok = true
	i := 0
	for {
		j := i
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		n, err := strconv.ParseUint(s[i:j], 10, 64)
		if err != nil {
			n = ^uint64(0) // absurdly long number: treat as huge
		}
		p.nums = append(p.nums, n)
		i = j
		if i >= len(s) {
			return p
		}
		c := s[i]
		nextIsDigit := i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9'
		switch {
		case (c == '.' || c == '_' || c == '+' || c == '-') && nextIsDigit:
			i++ // separator; read the next numeric segment
			continue
		case c == '-' && i+1 < len(s) && unicode.IsLetter(rune(s[i+1])):
			p.pre = trimPre(s[i+1:])
		case unicode.IsLetter(rune(c)):
			p.pre = trimPre(s[i:])
		}
		return p
	}
}

// trimPre keeps a pre-release label up to the first space so trailing
// noise like " (x64)" does not affect ordering.
func trimPre(s string) string {
	if k := strings.IndexAny(s, " \t("); k >= 0 {
		s = s[:k]
	}
	return s
}

func seg(n []uint64, i int) uint64 {
	if i < len(n) {
		return n[i]
	}
	return 0
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// naturalCompare compares strings so that digit runs compare as numbers:
// "rc10" > "rc9", "beta" < "rc".
func naturalCompare(a, b string) int {
	for a != "" && b != "" {
		da, db := unicode.IsDigit(rune(a[0])), unicode.IsDigit(rune(b[0]))
		if da && db {
			na, ra := leadingRun(a, true)
			nb, rb := leadingRun(b, true)
			x, _ := strconv.ParseUint(na, 10, 64)
			y, _ := strconv.ParseUint(nb, 10, 64)
			if x != y {
				if x < y {
					return -1
				}
				return 1
			}
			a, b = ra, rb
			continue
		}
		if a[0] != b[0] {
			if a[0] < b[0] {
				return -1
			}
			return 1
		}
		a, b = a[1:], b[1:]
	}
	return sign(len(a) - len(b))
}

func leadingRun(s string, digits bool) (run, rest string) {
	i := 0
	for i < len(s) && unicode.IsDigit(rune(s[i])) == digits {
		i++
	}
	return s[:i], s[i:]
}
