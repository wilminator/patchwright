package deploy

import (
	"errors"
	"fmt"
	"time"
)

// TimeWindow is a recurring weekly time range, such as "Saturday and
// Sunday, 22:00 to 04:00 Europe/Berlin". It is used both for a plan's
// reboot window and for a schedule's maintenance window.
//
// When End is earlier than Start the window crosses midnight; the weekday
// list refers to the day the window *opens* (so "Sat 22:00–04:00" includes
// early Sunday morning). Times are wall-clock in TZ, which keeps "22:00"
// meaning 22:00 across daylight-saving changes.
type TimeWindow struct {
	Weekdays []time.Weekday `json:"weekdays"` // 0 = Sunday … 6 = Saturday; empty = every day
	Start    string         `json:"start"`    // "HH:MM"
	End      string         `json:"end"`      // "HH:MM"; End == Start means 24h
	TZ       string         `json:"tz"`       // IANA name; "" = UTC
}

// TZServer as a window's TZ means "each server's own local time zone".
const TZServer = "server"

// PerServer reports whether the window follows each server's own zone.
func (w TimeWindow) PerServer() bool { return w.TZ == TZServer }

// ForServer returns the window pinned to a server's zone (UTC when the
// zone is not known yet); other windows are returned unchanged.
func (w TimeWindow) ForServer(zone string) TimeWindow {
	if w.PerServer() {
		if _, err := loadTZ(zone); err != nil || zone == "" {
			zone = "UTC"
		}
		w.TZ = zone
	}
	return w
}

// Validate checks the window's fields.
func (w TimeWindow) Validate() error {
	if _, err := parseHHMM(w.Start); err != nil {
		return fmt.Errorf("window start: %w", err)
	}
	if _, err := parseHHMM(w.End); err != nil {
		return fmt.Errorf("window end: %w", err)
	}
	if !w.PerServer() {
		if _, err := loadTZ(w.TZ); err != nil {
			return err
		}
	}
	for _, d := range w.Weekdays {
		if d < time.Sunday || d > time.Saturday {
			return fmt.Errorf("window weekday %d out of range 0-6", d)
		}
	}
	return nil
}

// Contains reports whether t falls inside the window.
func (w TimeWindow) Contains(t time.Time) bool {
	loc, err := loadTZ(w.TZ)
	if err != nil {
		return false
	}
	t = t.In(loc)
	// The window that contains t opened either today or yesterday (if it
	// crosses midnight), so check both candidate openings.
	for _, back := range []int{0, -1} {
		open, close, ok := w.occurrence(t, back)
		if ok && !t.Before(open) && t.Before(close) {
			return true
		}
	}
	return false
}

// NextOpen returns t itself if the window is open at t, otherwise the next
// time it opens. The second result is when that occurrence closes.
func (w TimeWindow) NextOpen(t time.Time) (time.Time, time.Time) {
	loc, err := loadTZ(w.TZ)
	if err != nil {
		return t, t
	}
	t = t.In(loc)
	for back := -1; back <= 8; back++ {
		open, close, ok := w.occurrence(t, back)
		if !ok || !t.Before(close) {
			continue
		}
		if t.Before(open) {
			return open, close
		}
		return t, close
	}
	return t, t // unreachable for a valid window
}

// occurrence returns the window instance opening on the day t+days (in
// t's location), if the window is active on that weekday.
func (w TimeWindow) occurrence(t time.Time, days int) (open, close time.Time, ok bool) {
	day := time.Date(t.Year(), t.Month(), t.Day()+days, 0, 0, 0, 0, t.Location())
	if len(w.Weekdays) > 0 && !containsWeekday(w.Weekdays, day.Weekday()) {
		return time.Time{}, time.Time{}, false
	}
	s, err1 := parseHHMM(w.Start)
	e, err2 := parseHHMM(w.End)
	if err1 != nil || err2 != nil {
		return time.Time{}, time.Time{}, false
	}
	open = time.Date(day.Year(), day.Month(), day.Day(), s/60, s%60, 0, 0, day.Location())
	endDay := day.Day()
	if e <= s {
		endDay++ // crosses midnight (or a full 24h when equal)
	}
	close = time.Date(day.Year(), day.Month(), endDay, e/60, e%60, 0, 0, day.Location())
	return open, close, true
}

func containsWeekday(ds []time.Weekday, d time.Weekday) bool {
	for _, x := range ds {
		if x == d {
			return true
		}
	}
	return false
}

// parseHHMM returns minutes after midnight.
func parseHHMM(s string) (int, error) {
	var h, m int
	if len(s) != 5 || s[2] != ':' {
		return 0, errors.New(`time must be "HH:MM"`)
	}
	if _, err := fmt.Sscanf(s, "%02d:%02d", &h, &m); err != nil || h > 23 || m > 59 || h < 0 || m < 0 {
		return 0, fmt.Errorf("invalid time %q", s)
	}
	return h*60 + m, nil
}

func loadTZ(name string) (*time.Location, error) {
	if name == "" {
		return time.UTC, nil
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("unknown time zone %q", name)
	}
	return loc, nil
}
