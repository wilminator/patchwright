package api

import (
	"context"
	"net/http"
	"testing"
)

// The hook that rotates a password right after an admin stores it runs on
// create and on secret replacement, never on a rename, and its result is
// returned as "rotation".
func TestAfterSecretSetHook(t *testing.T) {
	f := newFixture()
	var calls []int64
	mux := http.NewServeMux()
	New(Deps{Store: f.st, Sealer: plainSealer{}, Jobs: f.q, AfterSecretSet: func(_ context.Context, id int64, actor string) any {
		calls = append(calls, id)
		return map[string]string{"status": "ok", "actor": actor}
	}}).Routes(mux)
	f.mux = mux

	var rec struct {
		ID       int64             `json:"id"`
		Rotation map[string]string `json:"rotation"`
	}
	body := map[string]any{"name": "ad", "account_type": "directory", "windows_auth": "ntlm", "username": `CORP\svc`, "secret": map[string]string{"password": "p"}}
	if code := f.do(t, &admin, "POST", "/api/v1/credentials", body, &rec); code != 201 || rec.Rotation["status"] != "ok" || rec.Rotation["actor"] != "root" {
		t.Fatalf("create: %d %+v", code, rec)
	}
	if code := f.do(t, &admin, "PATCH", "/api/v1/credentials/"+itoa(rec.ID), map[string]any{"name": "ad2"}, nil); code != 200 {
		t.Fatalf("rename: %d", code)
	}
	if len(calls) != 1 {
		t.Fatalf("a rename must not rotate: calls=%v", calls)
	}
	rec.Rotation = nil
	if code := f.do(t, &admin, "PATCH", "/api/v1/credentials/"+itoa(rec.ID), map[string]any{"secret": map[string]string{"password": "q"}}, &rec); code != 200 || rec.Rotation["status"] != "ok" {
		t.Fatalf("replace: %d %+v", code, rec)
	}
	if len(calls) != 2 || calls[1] != rec.ID {
		t.Fatalf("calls = %v", calls)
	}
}
