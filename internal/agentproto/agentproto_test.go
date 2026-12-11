package agentproto

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestJSONRoundTripLeavesRawBytes(t *testing.T) {
	var buf bytes.Buffer
	h := Header{Op: OpPut, Dst: "/tmp/x", Mode: 0o644, Size: 5}
	if err := WriteJSON(&buf, h); err != nil {
		t.Fatal(err)
	}
	buf.WriteString("hello") // raw body right after the header
	var got Header
	if err := ReadJSON(&buf, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, h) {
		t.Fatalf("got %+v want %+v", got, h)
	}
	if rest, _ := io.ReadAll(&buf); string(rest) != "hello" {
		t.Fatalf("raw body = %q; ReadJSON must not read ahead", rest)
	}
}

func TestFrames(t *testing.T) {
	var buf bytes.Buffer
	_ = WriteFrame(&buf, FrameStdout, []byte("out"))
	_ = WriteFrame(&buf, FrameStderr, []byte("err"))
	_ = WriteExit(&buf, -3)
	want := []struct {
		t FrameType
		p string
	}{{FrameStdout, "out"}, {FrameStderr, "err"}}
	for _, w := range want {
		ft, p, err := ReadFrame(&buf)
		if err != nil || ft != w.t || string(p) != w.p {
			t.Fatalf("got %v %q %v", ft, p, err)
		}
	}
	ft, p, err := ReadFrame(&buf)
	if err != nil || ft != FrameExit {
		t.Fatalf("got %v %v", ft, err)
	}
	if code, _ := ExitCode(p); code != -3 {
		t.Fatalf("exit code %d", code)
	}
	if _, _, err := ReadFrame(&buf); err != io.EOF {
		t.Fatalf("want EOF, got %v", err)
	}
}

func TestLargeFrameSplits(t *testing.T) {
	var buf bytes.Buffer
	big := bytes.Repeat([]byte("a"), MaxFrame+10)
	if _, err := (FrameWriter{W: &buf, Type: FrameStdout}).Write(big); err != nil {
		t.Fatal(err)
	}
	var total int
	for i := 0; i < 2; i++ {
		_, p, err := ReadFrame(&buf)
		if err != nil {
			t.Fatal(err)
		}
		total += len(p)
	}
	if total != len(big) {
		t.Fatalf("total %d", total)
	}
}

func TestRejectsHugeLength(t *testing.T) {
	r := bytes.NewReader([]byte{1, 0xff, 0xff, 0xff, 0xff})
	if _, _, err := ReadFrame(r); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
	r = bytes.NewReader([]byte{1, 0, 0, 10, 'x'})
	if _, _, err := ReadFrame(r); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated: got %v", err)
	}
}

func TestIsTimeout(t *testing.T) {
	if !IsTimeout([]byte(TimeoutMessage+" after 300ms")) || IsTimeout([]byte("disk full")) {
		t.Fatal("IsTimeout")
	}
}

func TestValidateServers(t *testing.T) {
	for _, ok := range [][]string{
		{"gw.example.com:8443"},
		{"[::1]:8443", "10.0.0.5:8443"},
		{"srv:corp.example.com"},
		{"srv:corp.example.com.", "gw:8443"},
		{"srv:corp", "srv:_sub.corp.example.com"},
	} {
		if err := ValidateServers(ok); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][]string{
		nil,
		{"gw.example.com"},
		{"gw:0"},
		{"gw:8443", "gw:8443"},
		{"srv:corp.example.com", "srv:corp.example.com"},
		{"srv:"},
		{"srv:corp.example.com:8443"},
		{"srv:10.0.0.5"},
		{"srv:-bad.example.com"},
		{"srv:bad..example.com"},
		{"srv:bad example.com"},
		{"srv:" + strings.Repeat("a", 64) + ".com"},
		{"SRV:corp.example.com"},
	} {
		if err := ValidateServers(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if d, ok := SRVDomain("srv:corp.example.com"); !ok || d != "corp.example.com" {
		t.Errorf("SRVDomain = %q %v", d, ok)
	}
	if _, ok := SRVDomain("gw:8443"); ok {
		t.Error("plain address taken for srv")
	}
}
