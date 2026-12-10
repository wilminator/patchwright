package catalog

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

func TestFetcher(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/notepad-plus-plus/notepad-plus-plus/releases/latest":
			gotAuth = r.Header.Get("Authorization")
			w.Write([]byte(`{"tag_name":"v8.7.1","name":"Notepad++ 8.7.1"}`))
		case "/repos/git-for-windows/git/releases/latest":
			w.Write([]byte(`{"tag_name":"v2.47.1.windows.1"}`))
		case "/listing/":
			w.Write([]byte(`<a href="VMware-tools-12.4.5-23787635-x64.exe">x</a> <a href="VMware-tools-12.5.0-24276846-x64.exe">y</a>`))
		case "/chrome.json":
			w.Write([]byte(`{"versions":[{"name":"x","version":"131.0.6778.86"}]}`))
		case "/num.json":
			w.Write([]byte(`{"v": 1.10}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := &Fetcher{Client: srv.Client(), GitHubAPI: srv.URL, GitHubToken: "tok"}
	ctx := context.Background()
	cases := []struct {
		app  model.AppDefinition
		want string
	}{
		{model.AppDefinition{LatestKind: LatestGitHub, LatestSource: "notepad-plus-plus/notepad-plus-plus"}, "8.7.1"},
		{model.AppDefinition{LatestKind: LatestGitHub, LatestSource: "git-for-windows/git", LatestExpr: `^v?(\d+\.\d+\.\d+)`}, "2.47.1"},
		{model.AppDefinition{LatestKind: LatestURLRegex, LatestSource: srv.URL + "/listing/", LatestExpr: `VMware-tools-(\d+\.\d+\.\d+-\d+)-x64\.exe`}, "12.5.0-24276846"},
		{model.AppDefinition{LatestKind: LatestJSONPath, LatestSource: srv.URL + "/chrome.json", LatestExpr: "versions.0.version"}, "131.0.6778.86"},
		{model.AppDefinition{LatestKind: LatestJSONPath, LatestSource: srv.URL + "/num.json", LatestExpr: "v"}, "1.10"},
		{model.AppDefinition{LatestKind: LatestManual, LatestManual: " 3.1 "}, "3.1"},
	}
	for _, c := range cases {
		got, err := f.Fetch(ctx, c.app)
		if err != nil || got != c.want {
			t.Errorf("%s %s: got %q, %v; want %q", c.app.LatestKind, c.app.LatestSource, got, err, c.want)
		}
	}
	if gotAuth != "Bearer tok" {
		t.Errorf("GitHub token not sent: %q", gotAuth)
	}
	if _, err := f.Fetch(ctx, model.AppDefinition{LatestKind: LatestJSONPath, LatestSource: srv.URL + "/missing", LatestExpr: "a"}); err == nil {
		t.Error("404 should be an error")
	}
	if _, err := f.Fetch(ctx, model.AppDefinition{LatestKind: LatestJSONPath, LatestSource: srv.URL + "/chrome.json", LatestExpr: "versions.5.version"}); err == nil {
		t.Error("bad index should be an error")
	}
}

func TestValidateApp(t *testing.T) {
	ok := model.AppDefinition{Key: "acme", Name: "Acme", OSFamily: "windows", DetectKind: DetectRegistry,
		DetectTarget: "^Acme", LatestKind: LatestManual}
	if err := ValidateApp(ok); err != nil {
		t.Fatal(err)
	}
	bad := ok
	bad.DetectTarget = "(("
	bad.LatestKind = LatestURLRegex
	if err := ValidateApp(bad); err == nil {
		t.Fatal("expected errors")
	}
	bad = ok
	bad.OSFamily = "linux" // registry on linux
	if err := ValidateApp(bad); err == nil {
		t.Fatal("registry on linux should fail")
	}
}
