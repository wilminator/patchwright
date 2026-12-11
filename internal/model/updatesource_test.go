package model

import "testing"

func TestResolveUpdateSource(t *testing.T) {
	g := func(name string, s UpdateSource) GroupUpdateSource {
		return GroupUpdateSource{GroupName: name, Source: s}
	}
	cases := []struct {
		name   string
		server UpdateSource
		groups []GroupUpdateSource
		want   UpdateSource
	}{
		{"nothing set", UpdateSourceInherit, nil, UpdateSourceDevice},
		{"empty server value", "", nil, UpdateSourceDevice},
		{"server wins over groups", UpdateSourceWindowsUpdate, []GroupUpdateSource{g("a", UpdateSourceMicrosoftUpdate)}, UpdateSourceWindowsUpdate},
		{"server can force device", UpdateSourceDevice, []GroupUpdateSource{g("a", UpdateSourceMicrosoftUpdate)}, UpdateSourceDevice},
		{"one group", UpdateSourceInherit, []GroupUpdateSource{g("a", UpdateSourceMicrosoftUpdate), g("b", UpdateSourceInherit)}, UpdateSourceMicrosoftUpdate},
		{"groups agree", UpdateSourceInherit, []GroupUpdateSource{g("a", UpdateSourceMicrosoftUpdate), g("b", UpdateSourceMicrosoftUpdate)}, UpdateSourceMicrosoftUpdate},
		{"groups disagree", UpdateSourceInherit, []GroupUpdateSource{g("a", UpdateSourceMicrosoftUpdate), g("b", UpdateSourceDevice)}, UpdateSourceDevice},
	}
	for _, c := range cases {
		got, why := ResolveUpdateSource(c.server, c.groups)
		if got != c.want || why == "" {
			t.Errorf("%s: got %s (%q), want %s", c.name, got, why, c.want)
		}
	}
}

func TestUpdateSourceValid(t *testing.T) {
	for _, s := range UpdateSources {
		if !s.Valid() {
			t.Errorf("%s should be valid", s)
		}
	}
	if UpdateSource("wsus").Valid() || UpdateSource("").Valid() {
		t.Error("unexpected valid value")
	}
	if !UpdateSourceMicrosoftUpdate.BypassesWSUS() || UpdateSourceDevice.BypassesWSUS() {
		t.Error("BypassesWSUS")
	}
}
