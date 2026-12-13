package mucatalog

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseSearch(t *testing.T) {
	ups, err := ParseSearch(fixture(t, "search-kb890830.html"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 4 {
		t.Fatalf("got %d rows", len(ups))
	}
	u := ups[2]
	want := Update{
		ID:             "75db73be-799c-4157-98f0-0590399fd20f",
		Title:          "Windows Malicious Software Removal Tool - v5.148 (KB890830)",
		Products:       "Windows 10, Windows 10 LTSB, Windows 10, version 1903 and later, EU Browser Choice Update-For Europe Only",
		Classification: "Update Rollups",
		LastUpdated:    "12/8/2026",
		Version:        "n/a",
		Size:           89134208,
		KB:             "KB890830",
	}
	if u != want {
		t.Errorf("row 2:\n got %+v\nwant %+v", u, want)
	}
	if ups[3].Title != "2026-12 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5099999) & more" ||
		ups[3].KB != "KB5099999" || ups[3].Classification != "Security Updates" {
		t.Errorf("row 3: %+v", ups[3])
	}
}

func TestParseSearchEmptyAndBroken(t *testing.T) {
	ups, err := ParseSearch(fixture(t, "search-none.html"))
	if err != nil || len(ups) != 0 {
		t.Errorf("no results: %v %v", ups, err)
	}
	if _, err := ParseSearch("<html>Service unavailable</html>"); err == nil {
		t.Error("an unknown page must be an error, not an empty result")
	}
}

func TestParseDownloadDialog(t *testing.T) {
	d, err := ParseDownloadDialog(fixture(t, "download-kb890830.html"))
	if err != nil {
		t.Fatal(err)
	}
	if d.ID != "75db73be-799c-4157-98f0-0590399fd20f" || d.Title != "Windows Malicious Software Removal Tool - v5.148 (KB890830)" || len(d.Files) != 1 {
		t.Fatalf("%+v", d)
	}
	f := d.Files[0]
	if f.FileName != "windows-kb890830-v5.148_2e7db7a16e33d1e5a7aa51936e0b0a9c17613eab.exe" ||
		!strings.HasPrefix(f.URL, "https://catalog.s.download.windowsupdate.com/c/msdownload/") {
		t.Errorf("file: %+v", f)
	}
	// The catalog's base64 hashes become hex. Note the SHA-1 is also the
	// hex suffix of the file name, which is how the catalog names files.
	if f.SHA1 != "2e7db7a16e33d1e5a7aa51936e0b0a9c17613eab" {
		t.Errorf("sha1 = %s", f.SHA1)
	}
	if f.SHA256 != "791d09634433ef71d7ee6a57a4cbf223a82ed839bad336b2d8b9d4064469d691" {
		t.Errorf("sha256 = %s", f.SHA256)
	}
	if _, err := ParseDownloadDialog("<html></html>"); err == nil {
		t.Error("empty dialog must fail")
	}
}

func TestParseDownloadDialogMultipleFilesAndEscapes(t *testing.T) {
	page := `downloadInformation[0].updateID ='0d2a7e4c-1111-4c3e-9e55-2b7d8a6f0c01';
downloadInformation[0].enTitle ='It\'s an update';
downloadInformation[0].files[1].url = 'https://catalog.s.download.windowsupdate.com/d/b.cab';
downloadInformation[0].files[0].url = 'https://catalog.s.download.windowsupdate.com/d/a.msu';
downloadInformation[0].files[0].fileName = 'a.msu';`
	d, err := ParseDownloadDialog(page)
	if err != nil {
		t.Fatal(err)
	}
	if d.Title != "It's an update" || len(d.Files) != 2 || d.Files[0].FileName != "a.msu" || d.Files[1].FileName != "b.cab" {
		t.Errorf("%+v", d)
	}
}

func TestMicrosoftDownloadHost(t *testing.T) {
	for host, want := range map[string]bool{
		"catalog.s.download.windowsupdate.com":    true,
		"download.windowsupdate.com":              true,
		"windowsupdate.com":                       true,
		"www.catalog.update.microsoft.com":        true,
		"download.microsoft.com":                  true,
		"catalog.sf.dl.delivery.mp.microsoft.com": true,
		"delivery.mp.microsoft.com.evil.example":  false,
		"evil.mp.microsoft.com":                   false,
		"evilwindowsupdate.com":                   false,
		"windowsupdate.com.evil.example":          false,
		"127.0.0.1":                               false,
		"microsoft.com":                           false,
	} {
		if got := MicrosoftDownloadHost(host); got != want {
			t.Errorf("%s: %v", host, got)
		}
	}
}

// fakeCatalog serves the two catalog pages and one file.
func fakeCatalog(t *testing.T, content []byte, publishedSHA256 []byte) (*httptest.Server, *Client) {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /Search.aspx", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != "KB890830" {
			io.WriteString(w, fixture(t, "search-none.html"))
			return
		}
		io.WriteString(w, fixture(t, "search-kb890830.html"))
	})
	mux.HandleFunc("POST /DownloadDialog.aspx", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if !strings.Contains(r.PostForm.Get("updateIDs"), `"updateID":"75db73be-799c-4157-98f0-0590399fd20f"`) {
			http.Error(w, "bad", 400)
			return
		}
		s1 := sha1.Sum(content)
		fmt.Fprintf(w, "downloadInformation[0].updateID ='75db73be-799c-4157-98f0-0590399fd20f';\n"+
			"downloadInformation[0].files[0].url = '%s/files/mrt.exe';\n"+
			"downloadInformation[0].files[0].digest = '%s';\n"+
			"downloadInformation[0].files[0].sha256 = '%s';\n",
			srv.URL, base64.StdEncoding.EncodeToString(s1[:]), base64.StdEncoding.EncodeToString(publishedSHA256))
	})
	mux.HandleFunc("GET /files/mrt.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(content) })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &Client{BaseURL: srv.URL, AllowHost: func(h string) bool { return h == "127.0.0.1" }}
}

func TestClientSearchFilesDownload(t *testing.T) {
	content := bytes.Repeat([]byte("MZ patch "), 1000)
	sum := sha256.Sum256(content)
	_, c := fakeCatalog(t, content, sum[:])
	ctx := context.Background()

	ups, err := c.Search(ctx, "KB890830")
	if err != nil || len(ups) != 4 {
		t.Fatalf("search: %v %d", err, len(ups))
	}
	none, err := c.Search(ctx, "KB0000000")
	if err != nil || len(none) != 0 {
		t.Fatalf("search none: %v %v", err, none)
	}
	d, err := c.Files(ctx, ups[2].ID)
	if err != nil || len(d.Files) != 1 || d.Files[0].FileName != "mrt.exe" {
		t.Fatalf("files: %v %+v", err, d)
	}
	var buf bytes.Buffer
	var calls int
	n, got, err := c.Download(ctx, d.Files[0], &buf, func(done, total int64) { calls++ })
	if err != nil || n != int64(len(content)) || got != fmt.Sprintf("%x", sum) || !bytes.Equal(buf.Bytes(), content) {
		t.Fatalf("download: %v n=%d", err, n)
	}
	if calls == 0 {
		t.Error("progress never reported")
	}
	if _, err := c.Files(ctx, "not-a-guid"); err == nil {
		t.Error("invalid id must be refused before any request")
	}
}

func TestDownloadRejectsTamperedFile(t *testing.T) {
	content := []byte("real file")
	wrong := sha256.Sum256([]byte("something else"))
	_, c := fakeCatalog(t, content, wrong[:])
	d, err := c.Files(context.Background(), "75db73be-799c-4157-98f0-0590399fd20f")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.Download(context.Background(), d.Files[0], io.Discard, nil)
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("err = %v", err)
	}
}

func TestDownloadRefusesOtherHosts(t *testing.T) {
	c := &Client{}
	for _, u := range []string{"https://evil.example/x.msu", "file:///etc/passwd", "ftp://download.windowsupdate.com/x"} {
		_, _, err := c.Download(context.Background(), File{URL: u, SHA256: strings.Repeat("0", 64)}, io.Discard, nil)
		if err == nil || !strings.Contains(err.Error(), "refus") {
			t.Errorf("%s: err = %v", u, err)
		}
	}
	_, _, err := c.Download(context.Background(), File{URL: "https://download.windowsupdate.com/x.msu"}, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "no hash") {
		t.Errorf("unhashed: %v", err)
	}
}

func TestNewClientMirrorHost(t *testing.T) {
	if c := NewClient(""); c.AllowHost != nil {
		t.Error("public catalog: default allow list only")
	}
	c := NewClient("http://mirror.corp.example:8080")
	if !c.AllowHost("mirror.corp.example") || !c.AllowHost("download.windowsupdate.com") || c.AllowHost("evil.example") {
		t.Error("mirror host should be allowed in addition to Microsoft's")
	}
}

func TestAppliesTo(t *testing.T) {
	cases := []struct {
		products, name, version string
		applies, known          bool
	}{
		{"Windows Server 2025, Windows 11", "Windows Server 2025 Standard (Server)", "10.0.26100", true, true},
		{"Microsoft Server operating system-24H2", "Windows Server 2025 Standard (Server)", "10.0.26100", true, true},
		{"Windows 10, version 1903 and later", "Windows Server 2025 Standard (Server)", "10.0.26100", false, true},
		{"Windows 10, Windows 10 LTSB", "Windows Server 2022 Datacenter (Server)", "10.0.20348", false, true},
		{"Microsoft Server operating system-21H2", "Windows Server 2022 Standard (Server)", "10.0.20348", true, true},
		{"Windows Server 2012 R2", "Windows Server 2012 Standard (Server)", "6.2.9200", false, true},
		{"Windows Server 2012, Windows Server 2012 R2", "Windows Server 2012 R2 Standard (Server)", "6.3.9600", true, true},
		{"Windows 11, version 24H2 and later", "Windows 11 Pro 24H2", "10.0.26100", true, true},
		{"Windows Server 2025", "Windows 11 Pro 24H2", "10.0.26100", false, true},
		{"Windows 10", "Windows 10 Pro 22H2", "10.0.19045", true, true},
		{"Windows 11", "Windows 10 Pro 22H2", "10.0.19045", false, true},
		{"Windows Server 2022", "Windows Server 2022", "weird", false, false},
		{"Windows Server 2022", "Windows Server vNext", "10.0.99999", false, false},
	}
	for _, c := range cases {
		a, k := AppliesTo(c.products, c.name, c.version)
		if a != c.applies || k != c.known {
			t.Errorf("%q on %s %s: applies=%v known=%v, want %v %v", c.products, c.name, c.version, a, k, c.applies, c.known)
		}
	}
}
