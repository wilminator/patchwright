package catalog

import "testing"

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.10", "1.2.9", 1},
		{"1.2.9", "1.2.10", -1},
		{"v8.6.4", "8.6.4", 0},
		{"24.08", "24.08.00.0", 0},
		{"1.0.0-beta", "1.0.0", -1},
		{"1.0.0", "1.0.0-rc1", 1},
		{"1.0.0-rc10", "1.0.0-rc9", 1},
		{"1.0rc1", "1.0", -1},
		{"jdk-21.0.5+11", "21.0.5.11", 0},
		{"jdk-21.0.6+7", "21.0.5.11", 1},
		{"12.5.0-24276846", "12.4.5.23787635", 1},
		{"2.47.1.windows.1", "2.47.1", 0},
		{"131.0.6778.86", "131.0.6778.109", -1},
		{"7.4.6.0", "7.5.0", -1},
		{"", "1.0", -1},
		{"abc", "abc", 0},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestIsNewer(t *testing.T) {
	if !IsNewer("1.2.10", "1.2.9") {
		t.Error("1.2.10 should be newer than 1.2.9")
	}
	if IsNewer("", "1.0") || IsNewer("1.0", "") {
		t.Error("empty versions must never be newer")
	}
	if IsNewer("1.0", "1.0.0") {
		t.Error("equal versions are not newer")
	}
}
