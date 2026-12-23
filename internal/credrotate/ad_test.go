package credrotate

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/wilminator/patchwright/internal/gmsa"
)

func TestParseIdentity(t *testing.T) {
	for _, c := range []struct {
		in      string
		want    Identity
		wantErr bool
		url     string
	}{
		{in: `CORP\svc-patch`, want: Identity{Domain: "CORP", SAM: "svc-patch"}},
		{in: `svc-patch@corp.example.com`, want: Identity{Domain: "corp.example.com", UPN: "svc-patch@corp.example.com"}, url: "ldaps://corp.example.com"},
		{in: `root`, wantErr: true},
		{in: `\x`, wantErr: true},
		{in: `x@`, wantErr: true},
	} {
		got, err := ParseIdentity(c.in)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%q: got %+v, %v", c.in, got, err)
		}
		if err == nil && got.DefaultURL() != c.url {
			t.Errorf("%q: default url %q", c.in, got.DefaultURL())
		}
	}
}

func TestFilterEscapes(t *testing.T) {
	id := Identity{SAM: `a)(uid=*`}
	if f := id.Filter(); strings.Contains(f, ")(uid=*") {
		t.Errorf("filter injection: %s", f)
	}
}

func TestEncodePassword(t *testing.T) {
	got := EncodePassword("ab")
	want := "\"\x00a\x00b\x00\"\x00"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestFileTimeAndInterval(t *testing.T) {
	// 2021-01-01T00:00:00Z in FILETIME ticks.
	if ft := FileTime("132539328000000000"); !ft.Equal(time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("FileTime = %v", ft)
	}
	for _, v := range []string{"0", "", "9223372036854775807", "x"} {
		if !FileTime(v).IsZero() {
			t.Errorf("FileTime(%q) should be zero", v)
		}
	}
	// One day: -864000000000 ticks.
	if d := Interval("-864000000000"); d != 24*time.Hour {
		t.Errorf("Interval = %v", d)
	}
	if Interval("0") != 0 || Interval("-9223372036854775808") != 0 {
		t.Error("zero / never intervals")
	}
}

// sdWithDeny builds a minimal security descriptor holding one ACE.
func sdWithDeny(aceType byte, mask uint32, objType [16]byte, sid []byte, flags byte) []byte {
	ace := []byte{aceType, flags, 0, 0}
	ace = binary.LittleEndian.AppendUint32(ace, mask)
	ace = binary.LittleEndian.AppendUint32(ace, 1) // ObjectType present
	ace = append(ace, objType[:]...)
	ace = append(ace, sid...)
	binary.LittleEndian.PutUint16(ace[2:], uint16(len(ace)))
	acl := []byte{2, 0, 0, 0, 1, 0, 0, 0}
	acl = append(acl, ace...)
	binary.LittleEndian.PutUint16(acl[2:], uint16(len(acl)))
	sd := make([]byte, 20)
	sd[0] = 1
	binary.LittleEndian.PutUint32(sd[16:], 20)
	return append(sd, acl...)
}

func TestCannotChangePassword(t *testing.T) {
	everyone, _ := gmsa.SIDBytes("S-1-1-0")
	self, _ := gmsa.SIDBytes("S-1-5-10")
	other, _ := gmsa.SIDBytes("S-1-5-21-1-2-3-500")
	var otherRight [16]byte
	for _, c := range []struct {
		name string
		sd   []byte
		want bool
	}{
		{"deny everyone", sdWithDeny(0x06, 0x100, guidChangePassword, everyone, 0), true},
		{"deny self", sdWithDeny(0x06, 0x100, guidChangePassword, self, 0), true},
		{"deny someone else", sdWithDeny(0x06, 0x100, guidChangePassword, other, 0), false},
		{"deny another right", sdWithDeny(0x06, 0x100, otherRight, everyone, 0), false},
		{"allow ace", sdWithDeny(0x05, 0x100, guidChangePassword, everyone, 0), false},
		{"inherit only", sdWithDeny(0x06, 0x100, guidChangePassword, everyone, 0x08), false},
		{"no control access bit", sdWithDeny(0x06, 0x20, guidChangePassword, everyone, 0), false},
	} {
		got, err := CannotChangePassword(c.sd)
		if err != nil || got != c.want {
			t.Errorf("%s: got %v, %v", c.name, got, err)
		}
	}
	if _, err := CannotChangePassword([]byte{1, 2}); err == nil {
		t.Error("short descriptor should error")
	}
}

func TestGeneratePassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		pw, err := GeneratePassword(32)
		if err != nil || len(pw) != 32 || seen[pw] {
			t.Fatalf("bad password %q %v", pw, err)
		}
		seen[pw] = true
		var lo, up, dg int
		for _, r := range pw {
			switch {
			case unicode.IsLower(r):
				lo++
			case unicode.IsUpper(r):
				up++
			case unicode.IsDigit(r):
				dg++
			default:
				t.Fatalf("unexpected character %q", r)
			}
		}
		if lo < 3 || up < 3 || dg < 3 {
			t.Fatalf("classes too thin: %q", pw)
		}
	}
	if pw, _ := GeneratePassword(4); len(pw) != 16 {
		t.Errorf("minimum length not enforced: %d", len(pw))
	}
}

func TestEvaluate(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	codes := func(p Preflight) string {
		var s []string
		for _, f := range p.Findings {
			s = append(s, f.Level+":"+f.Code)
		}
		return strings.Join(s, ",")
	}
	ok := Account{CannotChangeKnown: true, PwdLastSet: now.Add(-72 * time.Hour), MinAge: 24 * time.Hour}
	if p := Evaluate(ok, now); p.Blocked() {
		t.Errorf("should pass: %s", codes(p))
	}
	young := ok
	young.PwdLastSet = now.Add(-2 * time.Hour)
	p := Evaluate(young, now)
	if !p.Blocked() || p.RetryAt == nil || !p.RetryAt.After(now.Add(21*time.Hour)) || !strings.Contains(codes(p), "blocker:min_age") {
		t.Errorf("min age: %s %v", codes(p), p.RetryAt)
	}
	must := young
	must.MustChange, must.PwdLastSet = true, time.Time{}
	if p := Evaluate(must, now); p.Blocked() {
		t.Errorf("must-change skips min age: %s", codes(p))
	}
	for name, a := range map[string]Account{
		"cannot_change": {CannotChange: true, CannotChangeKnown: true},
		"disabled":      {Disabled: true, CannotChangeKnown: true},
		"locked_out":    {LockedOut: true, CannotChangeKnown: true},
	} {
		p := Evaluate(a, now)
		if !p.Blocked() || p.RetryAt != nil || !strings.Contains(codes(p), "blocker:"+name) {
			t.Errorf("%s: %s", name, codes(p))
		}
	}
	if p := Evaluate(Account{}, now); p.Blocked() || !strings.Contains(codes(p), "info:cannot_change_unknown") {
		t.Errorf("unknown perms should only inform: %s", codes(p))
	}
}
