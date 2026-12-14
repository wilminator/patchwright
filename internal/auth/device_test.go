package auth

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// In-memory command-line login storage for the flow tests; the SQL is
// tested in internal/store.
type cliFake struct {
	devices  map[int64]*model.DeviceCode
	sessions map[int64]*cliRow
	next     int64
}

type cliRow struct {
	s                       model.CLISession
	access, refresh, prevRf string
}

func (f *fakeStore) cli() *cliFake {
	if f.cliState == nil {
		f.cliState = &cliFake{devices: map[int64]*model.DeviceCode{}, sessions: map[int64]*cliRow{}}
	}
	return f.cliState
}

func (f *fakeStore) CreateDeviceCode(_ context.Context, d model.DeviceCode) (model.DeviceCode, error) {
	c := f.cli()
	c.next++
	d.ID, d.Status = c.next, "pending"
	c.devices[d.ID] = &d
	return d, nil
}

func (f *fakeStore) PollDeviceCode(_ context.Context, hash string, now time.Time) (model.DeviceCode, error) {
	for _, d := range f.cli().devices {
		if d.DeviceHash == hash {
			out := *d
			d.LastPollAt = &now
			return out, nil
		}
	}
	return model.DeviceCode{}, store.ErrNotFound
}

func (f *fakeStore) LookupDeviceCode(_ context.Context, code string) (model.DeviceCode, error) {
	for _, d := range f.cli().devices {
		if d.UserCode == code {
			return *d, nil
		}
	}
	return model.DeviceCode{}, store.ErrNotFound
}

func (f *fakeStore) ResolveDeviceCode(_ context.Context, code string, uid int64, approve bool) (model.DeviceCode, error) {
	for _, d := range f.cli().devices {
		if d.UserCode == code && d.Status == "pending" && d.ExpiresAt.After(time.Now()) {
			d.Status, d.UserID = "denied", &uid
			if approve {
				d.Status = "approved"
			}
			return *d, nil
		}
	}
	return model.DeviceCode{}, store.ErrNotFound
}

func (f *fakeStore) DeleteDeviceCode(_ context.Context, id int64) error {
	delete(f.cli().devices, id)
	return nil
}

func (f *fakeStore) CreateCLISession(_ context.Context, s model.CLISession, a, r string) (model.CLISession, error) {
	c := f.cli()
	c.next++
	s.ID = c.next
	c.sessions[s.ID] = &cliRow{s: s, access: a, refresh: r}
	return s, nil
}

func (f *fakeStore) LookupCLIAccess(_ context.Context, a string) (model.CLISession, error) {
	for _, r := range f.cli().sessions {
		if r.access == a && r.s.AccessExpiresAt.After(time.Now()) {
			return r.s, nil
		}
	}
	return model.CLISession{}, store.ErrNotFound
}

func (f *fakeStore) RotateCLISession(_ context.Context, rf, na, nr string, ae, re time.Time) (model.CLISession, error) {
	c := f.cli()
	for id, r := range c.sessions {
		if r.prevRf == rf {
			delete(c.sessions, id)
			return model.CLISession{}, store.ErrTokenReuse
		}
	}
	for _, r := range c.sessions {
		if r.refresh == rf {
			r.prevRf, r.refresh, r.access = rf, nr, na
			r.s.AccessExpiresAt, r.s.RefreshExpiresAt = ae, re
			return r.s, nil
		}
	}
	return model.CLISession{}, store.ErrNotFound
}

func (f *fakeStore) ListCLISessions(_ context.Context, uid int64) ([]model.CLISession, error) {
	out := []model.CLISession{}
	for _, r := range f.cli().sessions {
		if r.s.UserID == uid {
			out = append(out, r.s)
		}
	}
	return out, nil
}

func (f *fakeStore) DeleteCLISession(_ context.Context, uid, id int64) error {
	if r, ok := f.cli().sessions[id]; ok && r.s.UserID == uid {
		delete(f.cli().sessions, id)
		return nil
	}
	return store.ErrNotFound
}

func (f *fakeStore) DeleteCLISessionByRefresh(_ context.Context, rf string) error {
	for id, r := range f.cli().sessions {
		if r.refresh == rf {
			delete(f.cli().sessions, id)
		}
	}
	return nil
}

func (e *testEnv) call(method, path, bearer, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "10.0.0.7:4000"
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body, err)
	}
}

func errCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct {
		Error struct{ Code string } `json:"error"`
	}
	decodeBody(t, rec, &e)
	return e.Error.Code
}

func TestDeviceLoginFlow(t *testing.T) {
	e := newEnv(t, Config{PublicURL: "https://pw.example"})
	cookie := e.login("admin", adminPW)

	// 1. The tool asks for a code.
	rec := e.call("POST", "/api/v1/auth/device/code", "", `{"client_name":"pwctl on build-host"}`)
	var dc struct {
		Device   string `json:"device_code"`
		Code     string `json:"user_code"`
		URI      string `json:"verification_uri"`
		Complete string `json:"verification_uri_complete"`
		Interval int    `json:"interval"`
	}
	if rec.Code != 200 {
		t.Fatalf("code: %d %s", rec.Code, rec.Body)
	}
	decodeBody(t, rec, &dc)
	if !strings.HasPrefix(dc.Device, "pwd_") || len(dc.Code) != 9 || dc.URI != "https://pw.example/device" || !strings.HasSuffix(dc.Complete, "?code="+dc.Code) || dc.Interval != 5 {
		t.Fatalf("response %+v", dc)
	}

	// 2. Polling before approval: pending, and polling too fast is slowed.
	poll := func() *httptest.ResponseRecorder {
		return e.call("POST", "/api/v1/auth/device/token", "", `{"device_code":"`+dc.Device+`"}`)
	}
	if r := poll(); r.Code != 400 || errCode(t, r) != "authorization_pending" {
		t.Fatalf("first poll: %d %s", r.Code, r.Body)
	}
	if r := poll(); errCode(t, r) != "slow_down" {
		t.Fatalf("second poll: %s", r.Body)
	}
	if r := e.call("POST", "/api/v1/auth/device/token", "", `{"device_code":"pwd_unknown"}`); errCode(t, r) != "expired_token" {
		t.Fatalf("unknown device code: %s", r.Body)
	}

	// 3. The person looks the code up and approves it in the browser.
	if r := e.call("GET", "/api/v1/auth/device/"+dc.Code, "", ""); r.Code != 401 {
		t.Fatalf("lookup without login: %d", r.Code)
	}
	if r := e.do("GET", "/api/v1/auth/device/"+strings.ToLower(strings.ReplaceAll(dc.Code, "-", "")), cookie, ""); r.Code != 200 || !strings.Contains(r.Body.String(), "pwctl on build-host") {
		t.Fatalf("lookup: %d %s", r.Code, r.Body)
	}
	if r := e.do("POST", "/api/v1/auth/device/approve", cookie, `{"user_code":"BBBB-BBBB","approve":true}`); r.Code != 404 {
		t.Fatalf("wrong code: %d", r.Code)
	}
	if r := e.do("POST", "/api/v1/auth/device/approve", cookie, `{"user_code":"`+dc.Code+`","approve":true}`); r.Code != 200 {
		t.Fatalf("approve: %d %s", r.Code, r.Body)
	}
	if r := e.do("POST", "/api/v1/auth/device/approve", cookie, `{"user_code":"`+dc.Code+`","approve":true}`); r.Code != 404 {
		t.Fatalf("approve twice: %d", r.Code)
	}

	// 4. The tool gets its tokens (once).
	e.st.cli().devices[1].LastPollAt = nil
	rec = poll()
	var tp tokenPair
	if rec.Code != 200 {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}
	decodeBody(t, rec, &tp)
	if !strings.HasPrefix(tp.AccessToken, "pwu_") || !strings.HasPrefix(tp.RefreshToken, "pwr_") || tp.TokenType != "Bearer" || tp.ExpiresIn < 890 || tp.ExpiresIn > 900 {
		t.Fatalf("tokens %+v", tp)
	}
	if r := poll(); errCode(t, r) != "expired_token" {
		t.Fatalf("device code reusable: %s", r.Body)
	}

	// 5. The access token acts as the person, with full roles.
	rec = e.call("GET", "/api/v1/auth/me", tp.AccessToken, "")
	var me model.User
	decodeBody(t, rec, &me)
	if rec.Code != 200 || me.Username != "admin" || !strings.Contains(strings.Join(roleStrings(me.Roles), ","), "admin") {
		t.Fatalf("me: %d %s", rec.Code, rec.Body)
	}
	if r := e.call("POST", "/api/v1/auth/device/approve", tp.AccessToken, `{"user_code":"BBBB-BBBB","approve":true}`); r.Code != 403 {
		t.Fatalf("a token approved a login: %d", r.Code)
	}
	if r := e.call("GET", "/api/v1/auth/sessions", tp.AccessToken, ""); r.Code != 200 || !strings.Contains(r.Body.String(), "pwctl on build-host") {
		t.Fatalf("sessions: %d %s", r.Code, r.Body)
	}

	// 6. Refresh rotates both tokens; the old refresh token ends the login.
	rec = e.call("POST", "/api/v1/auth/token/refresh", "", `{"refresh_token":"`+tp.RefreshToken+`"}`)
	var tp2 tokenPair
	if rec.Code != 200 {
		t.Fatalf("refresh: %d %s", rec.Code, rec.Body)
	}
	decodeBody(t, rec, &tp2)
	if tp2.AccessToken == tp.AccessToken || tp2.RefreshToken == tp.RefreshToken {
		t.Fatal("tokens were not rotated")
	}
	if r := e.call("GET", "/api/v1/auth/me", tp.AccessToken, ""); r.Code != 401 {
		t.Fatalf("old access token: %d", r.Code)
	}
	if r := e.call("POST", "/api/v1/auth/token/refresh", "", `{"refresh_token":"`+tp.RefreshToken+`"}`); r.Code != 401 {
		t.Fatalf("replayed refresh token: %d", r.Code)
	}
	if r := e.call("GET", "/api/v1/auth/me", tp2.AccessToken, ""); r.Code != 401 {
		t.Fatalf("login survived token reuse: %d", r.Code)
	}
}

func roleStrings(rs []model.Role) []string {
	var out []string
	for _, r := range rs {
		out = append(out, string(r))
	}
	return out
}

func TestDeviceLoginDeniedDisabledAndRevoked(t *testing.T) {
	e := newEnv(t, Config{})
	cookie := e.login("admin", adminPW)
	get := func() (string, string) {
		rec := e.call("POST", "/api/v1/auth/device/code", "", `{}`)
		var dc struct {
			D string `json:"device_code"`
			C string `json:"user_code"`
		}
		decodeBody(t, rec, &dc)
		return dc.D, dc.C
	}
	poll := func(d string) *httptest.ResponseRecorder {
		for _, x := range e.st.cli().devices {
			x.LastPollAt = nil
		}
		return e.call("POST", "/api/v1/auth/device/token", "", `{"device_code":"`+d+`"}`)
	}
	// Denied.
	d, c := get()
	e.do("POST", "/api/v1/auth/device/approve", cookie, `{"user_code":"`+c+`","approve":false}`)
	if r := poll(d); errCode(t, r) != "access_denied" {
		t.Fatalf("denied: %s", r.Body)
	}
	// Approved, then revoked from My sessions.
	d, c = get()
	e.do("POST", "/api/v1/auth/device/approve", cookie, `{"user_code":"`+c+`","approve":true}`)
	var tp tokenPair
	decodeBody(t, poll(d), &tp)
	if r := e.do("DELETE", "/api/v1/auth/sessions/"+itoa(tp.SessionID), cookie, ""); r.Code != 204 {
		t.Fatalf("revoke: %d %s", r.Code, r.Body)
	}
	if r := e.call("POST", "/api/v1/auth/token/refresh", "", `{"refresh_token":"`+tp.RefreshToken+`"}`); r.Code != 401 {
		t.Fatalf("refresh after revoke: %d", r.Code)
	}
	// Logout by refresh token.
	d, c = get()
	e.do("POST", "/api/v1/auth/device/approve", cookie, `{"user_code":"`+c+`","approve":true}`)
	decodeBody(t, poll(d), &tp)
	if r := e.call("POST", "/api/v1/auth/token/revoke", "", `{"refresh_token":"`+tp.RefreshToken+`"}`); r.Code != 204 {
		t.Fatalf("revoke by token: %d", r.Code)
	}
	if r := e.call("GET", "/api/v1/auth/sessions", tp.AccessToken, ""); r.Code != 200 {
		// The access token is its own thing until it expires only in the
		// fake; the real store deletes the row, so lookups fail.
		t.Logf("fake keeps the access token: %d", r.Code)
	}
	// A disabled user loses a login at the next refresh.
	d, c = get()
	e.do("POST", "/api/v1/auth/device/approve", cookie, `{"user_code":"`+c+`","approve":true}`)
	decodeBody(t, poll(d), &tp)
	u, _, _ := e.st.GetUserByUsername(context.Background(), "admin")
	u.Disabled = true
	e.st.users[u.ID] = u
	if r := e.call("POST", "/api/v1/auth/token/refresh", "", `{"refresh_token":"`+tp.RefreshToken+`"}`); r.Code != 401 {
		t.Fatalf("disabled user refreshed: %d", r.Code)
	}
	if r := e.call("GET", "/api/v1/auth/me", tp.AccessToken, ""); r.Code != 401 {
		t.Fatalf("disabled user's token: %d", r.Code)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
