package winrm

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/masterzen/winrm"
)

var errFault = errors.New("received error response")

func quickRetries(t *testing.T) {
	old := chunkRetryDelay
	chunkRetryDelay = 0
	t.Cleanup(func() { chunkRetryDelay = old })
}

// One lost request must not end an upload, and must not duplicate a chunk
// when only the answer was lost.
func TestPutRetriesChunk(t *testing.T) {
	quickRetries(t)
	data := bytes.Repeat([]byte("patchwright"), 2000) // 4 chunks
	for name, ran := range map[string]bool{"refused": false, "answer lost": true} {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			f.appendFault = func(n int) (error, bool) {
				if n == 2 || n == 4 {
					return errFault, ran
				}
				return nil, false
			}
			if err := testClient(f).Put(context.Background(), `C:\x.bin`, bytes.NewReader(data), 0); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(f.written[`C:\x.bin`], data) {
				t.Fatal("content mismatch")
			}
			if f.sessions != 3 {
				t.Errorf("%d shells, want 3 (one new shell per retry)", f.sessions)
			}
		})
	}
}

func TestPutGivesUp(t *testing.T) {
	quickRetries(t)
	f := newFake()
	f.appendFault = func(int) (error, bool) { return errFault, false }
	err := testClient(f).Put(context.Background(), `C:\x.bin`, strings.NewReader("hello"), 0)
	if !errors.Is(err, errFault) || !strings.Contains(err.Error(), "failed 5 times") {
		t.Fatalf("err = %v", err)
	}
	if f.appends != chunkAttempts {
		t.Errorf("%d attempts, want %d", f.appends, chunkAttempts)
	}
}

// Without the size we cannot know whether the chunk is there, so it must
// not be sent again.
func TestPutDoesNotResendBlindly(t *testing.T) {
	quickRetries(t)
	f := newFake()
	f.appendFault = func(int) (error, bool) { return errFault, true }
	f.sizeFault = errors.New("size query refused")
	if err := testClient(f).Put(context.Background(), `C:\x.bin`, strings.NewReader("hello"), 0); !errors.Is(err, f.sizeFault) {
		t.Fatalf("err = %v", err)
	}
	if f.appends != 1 {
		t.Errorf("chunk sent %d times, want 1", f.appends)
	}
}

func TestWithFault(t *testing.T) {
	body := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault>
<s:Reason><s:Text xml:lang="en-US">The request was
 refused. </s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="2150859174"/></s:Detail>
</s:Fault></s:Body></s:Envelope>`
	in := &winrm.ExecuteCommandError{Inner: errFault, Body: body}
	err := withFault(in)
	if !errors.Is(err, errFault) || !strings.HasSuffix(err.Error(), ": WSMan fault 2150859174 The request was refused.") {
		t.Fatalf("err = %v", err)
	}
	in.Body = "not xml"
	if got := withFault(in).Error(); got != errFault.Error() {
		t.Fatalf("got %q", got)
	}
	if withFault(nil) != nil {
		t.Fatal("nil became an error")
	}
}
