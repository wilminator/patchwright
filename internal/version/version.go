// Package version holds build metadata, set at link time with -ldflags.
package version

import (
	"strconv"
	"strings"
)

// Version is overridden in release builds:
//
//	go build -ldflags "-X github.com/wilminator/patchwright/internal/version.Version=v0.1.0"
var Version = "dev"

// Compare orders two release versions of the form v1.2.3 (an optional
// leading "v", an optional "-prerelease" suffix that sorts before the
// release, "+build" ignored). It returns -1, 0 or +1, and false when either
// side is not such a version (for example "dev"): callers then only know
// whether the strings are equal.
func Compare(a, b string) (int, bool) {
	pa, ok := parse(a)
	if !ok {
		return 0, false
	}
	pb, ok := parse(b)
	if !ok {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		switch {
		case pa.num[i] < pb.num[i]:
			return -1, true
		case pa.num[i] > pb.num[i]:
			return 1, true
		}
	}
	switch {
	case pa.pre == pb.pre:
		return 0, true
	case pa.pre == "":
		return 1, true
	case pb.pre == "":
		return -1, true
	case pa.pre < pb.pre:
		return -1, true
	}
	return 1, true
}

type semver struct {
	num [3]int
	pre string
}

func parse(s string) (semver, bool) {
	s = strings.TrimPrefix(s, "v")
	s, _, _ = strings.Cut(s, "+")
	core, pre, _ := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	v := semver{pre: pre}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return semver{}, false
		}
		v.num[i] = n
	}
	return v, true
}
