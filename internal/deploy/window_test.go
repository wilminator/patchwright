package deploy

import (
	"testing"
	"time"
)

func TestTimeWindow(t *testing.T) {
	// Saturday 22:00 to 04:00 UTC (crosses midnight into Sunday).
	w := TimeWindow{Weekdays: []time.Weekday{time.Saturday}, Start: "22:00", End: "04:00"}
	if err := w.Validate(); err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		tm, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	// 2026-12-12 is a Saturday.
	cases := []struct {
		t    string
		in   bool
		next string
	}{
		{"2026-12-12 21:59", false, "2026-12-12 22:00"},
		{"2026-12-12 22:00", true, "2026-12-12 22:00"},
		{"2026-12-13 03:59", true, "2026-12-13 03:59"}, // Sunday early morning
		{"2026-12-13 04:00", false, "2026-12-19 22:00"},
		{"2026-12-10 12:00", false, "2026-12-12 22:00"}, // Thursday
	}
	for _, c := range cases {
		if got := w.Contains(at(c.t)); got != c.in {
			t.Errorf("Contains(%s) = %v", c.t, got)
		}
		if got, _ := w.NextOpen(at(c.t)); !got.Equal(at(c.next)) {
			t.Errorf("NextOpen(%s) = %s, want %s", c.t, got, c.next)
		}
	}
}

func TestTimeWindowTZAndValidate(t *testing.T) {
	w := TimeWindow{Start: "01:00", End: "02:00", TZ: "America/New_York"}
	// 06:30 UTC on a winter day is 01:30 in New York.
	if !w.Contains(time.Date(2026, 1, 5, 6, 30, 0, 0, time.UTC)) {
		t.Fatal("expected window to contain 01:30 New York")
	}
	for _, bad := range []TimeWindow{
		{Start: "1:00", End: "02:00"},
		{Start: "25:00", End: "02:00"},
		{Start: "01:00", End: "02:00", TZ: "Mars/Olympus"},
		{Start: "01:00", End: "02:00", Weekdays: []time.Weekday{7}},
	} {
		if bad.Validate() == nil {
			t.Errorf("expected %+v invalid", bad)
		}
	}
}
