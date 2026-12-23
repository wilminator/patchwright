// Package repoindex reads vendor package repository indexes directly, so
// Patchwright can tell which updates exist (and later download them) without
// asking the host's own package manager.
package repoindex

import "strings"

// CompareDeb compares two Debian package versions using the dpkg algorithm
// ([epoch:]upstream[-revision]). It returns -1, 0 or +1.
func CompareDeb(a, b string) int {
	ea, ua, ra := splitDeb(a)
	eb, ub, rb := splitDeb(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := debPart(ua, ub); c != 0 {
		return c
	}
	return debPart(ra, rb)
}

func splitDeb(v string) (epoch int, upstream, rev string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ':'); i >= 0 {
		for _, c := range v[:i] {
			if c < '0' || c > '9' {
				i = -1
				break
			}
			epoch = epoch*10 + int(c-'0')
		}
		if i >= 0 {
			v = v[i+1:]
		} else {
			epoch = 0
		}
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

// debOrder is dpkg's character weight: '~' sorts before everything
// (even the end of the string), letters before other characters.
func debOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c >= '0' && c <= '9':
		return 0
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		return int(c)
	default:
		return int(c) + 256
	}
}

func debPart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		// Compare the non-digit prefix.
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			var oa, ob int
			if i < len(a) && !isDigit(a[i]) {
				oa = debOrder(a[i])
			}
			if j < len(b) && !isDigit(b[j]) {
				ob = debOrder(b[j])
			}
			if oa != ob {
				if oa < ob {
					return -1
				}
				return 1
			}
			if i < len(a) && !isDigit(a[i]) {
				i++
			}
			if j < len(b) && !isDigit(b[j]) {
				j++
			}
		}
		// Compare the digit run numerically.
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		di, dj := i, j
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		la, lb := i-di, j-dj
		if la != lb {
			if la < lb {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a[di:i], b[dj:j]); c != 0 {
			return c
		}
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
