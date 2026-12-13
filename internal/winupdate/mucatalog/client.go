// Package mucatalog is a small client for the Microsoft Update Catalog
// (https://www.catalog.update.microsoft.com), the public site that offers
// every update Windows Update and WSUS distribute as a downloadable file.
//
// The catalog has no API. It is an ASP.NET site, and this client does what
// its pages do:
//
//  1. Search.aspx?q=<text> returns an HTML table. Each result row has the
//     update's GUID in its element ids ("<guid>_R0", "<guid>_C1_R0", ...),
//     and the columns are title, products, classification, last updated,
//     version and size.
//  2. A POST to DownloadDialog.aspx with updateIDs=[{"updateID":"<guid>",...}]
//     returns a page whose script fills a JavaScript array:
//     downloadInformation[0].files[0].url = '...'; along with the file
//     name and its SHA-1 ("digest") and SHA-256 hashes, base64 encoded.
//
// Both formats are parsed with regular expressions over the element ids and
// script lines, which have been stable for over a decade; the tests use
// pages saved from the live site. If Microsoft changes them, Search and
// Files return an error rather than wrong data.
//
// Downloads are only allowed from Microsoft's download hosts and are always
// checked against the hash the catalog published.
package mucatalog

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultBaseURL is the public catalog.
const DefaultBaseURL = "https://www.catalog.update.microsoft.com"

// Client talks to the catalog. The zero value is usable.
type Client struct {
	// BaseURL defaults to DefaultBaseURL. Tests point it at httptest.
	BaseURL string
	// HTTP defaults to a client with a 60 second timeout for pages.
	// Downloads use DownloadHTTP.
	HTTP *http.Client
	// DownloadHTTP is used for file downloads; it defaults to a client
	// with no overall timeout (cumulative updates are several GB), relying
	// on the caller's context instead.
	DownloadHTTP *http.Client
	// AllowHost decides which hosts files may be downloaded from. It
	// defaults to MicrosoftDownloadHost. Tests replace it.
	AllowHost func(host string) bool
}

// Update is one search result row.
type Update struct {
	ID             string `json:"id"` // the catalog's update GUID
	Title          string `json:"title"`
	Products       string `json:"products"`
	Classification string `json:"classification"`
	LastUpdated    string `json:"last_updated"` // as shown, e.g. "12/8/2026" (US format)
	Version        string `json:"version"`      // often "n/a"
	Size           int64  `json:"size"`         // bytes
	KB             string `json:"kb"`           // e.g. "KB890830", from the title
	// Applies is set only when the caller named a server (see AppliesTo):
	// true/false = the row's Products do / do not include that server's
	// Windows; nil = unknown (unrecognised build, or no server given).
	Applies *bool `json:"applies,omitempty"`
}

// File is one downloadable file of an update. Most updates have one;
// some have one per architecture or language.
type File struct {
	URL      string `json:"url"`
	FileName string `json:"file_name"`
	// SHA256 is hex encoded (the catalog publishes base64; we convert).
	// Empty for old updates that only publish SHA-1.
	SHA256 string `json:"sha256"`
	SHA1   string `json:"sha1"` // hex encoded
}

// Details is what DownloadDialog.aspx says about one update.
type Details struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Files []File `json:"files"`
}

// MicrosoftDownloadHost reports whether host is one of the hosts the
// catalog serves files from (catalog.s.download.windowsupdate.com,
// download.windowsupdate.com, ...). Anything else is refused, so a
// tampered page cannot make the server fetch an arbitrary URL.
func MicrosoftDownloadHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, suffix := range []string{".windowsupdate.com", ".delivery.mp.microsoft.com", ".download.microsoft.com", ".update.microsoft.com"} {
		if host == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// NewClient returns a client for the catalog at baseURL ("" = the public
// catalog). A non-default baseURL is an internal mirror or proxy set by
// the administrator (PATCHWRIGHT_MICROSOFT_CATALOG_URL), so files may also
// be downloaded from that mirror's host.
func NewClient(baseURL string) *Client {
	c := &Client{BaseURL: baseURL}
	if u, err := url.Parse(baseURL); err == nil && baseURL != "" && u.Hostname() != "" {
		mirror := strings.ToLower(u.Hostname())
		c.AllowHost = func(host string) bool {
			return MicrosoftDownloadHost(host) || strings.EqualFold(host, mirror)
		}
	}
	return c
}

func (c *Client) base() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return DefaultBaseURL
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 60 * time.Second}
}

// guidRe matches the catalog's update ids.
var guidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// ValidID reports whether id looks like a catalog update GUID.
func ValidID(id string) bool { return guidRe.MatchString(id) }

// Search runs a catalog search, e.g. "KB5048661" or "2024-12 Cumulative
// Server 2022". The catalog shows at most 25 rows per page; we return the
// first page, which is plenty when searching by KB number.
func (c *Client) Search(ctx context.Context, query string) ([]Update, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, errors.New("search text is required")
	}
	u := c.base() + "/Search.aspx?q=" + url.QueryEscape(query)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	body, err := c.page(req)
	if err != nil {
		return nil, fmt.Errorf("catalog search: %w", err)
	}
	return ParseSearch(body)
}

// Files asks DownloadDialog.aspx for an update's files.
func (c *Client) Files(ctx context.Context, id string) (Details, error) {
	if !ValidID(id) {
		return Details{}, fmt.Errorf("invalid update id %q", id)
	}
	ids, _ := json.Marshal([]map[string]any{{"size": 0, "languages": "", "uidInfo": id, "updateID": id}})
	form := url.Values{"updateIDs": {string(ids)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base()+"/DownloadDialog.aspx", strings.NewReader(form.Encode()))
	if err != nil {
		return Details{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	body, err := c.page(req)
	if err != nil {
		return Details{}, fmt.Errorf("catalog download dialog: %w", err)
	}
	d, err := ParseDownloadDialog(body)
	if err != nil {
		return Details{}, err
	}
	if d.ID != "" && !strings.EqualFold(d.ID, id) {
		return Details{}, fmt.Errorf("catalog answered for update %s, asked for %s", d.ID, id)
	}
	d.ID = strings.ToLower(id)
	return d, nil
}

// page fetches an HTML page, capped at 8 MB.
func (c *Client) page(req *http.Request) (string, error) {
	req.Header.Set("User-Agent", "Patchwright (+https://github.com/wilminator/patchwright)")
	resp, err := c.http().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return string(b), err
}

// --- Parsing ---

var (
	rowRe     = regexp.MustCompile(`<tr id="([0-9a-fA-F-]{36})_R\d+"`)
	tagRe     = regexp.MustCompile(`<[^>]*>`)
	spaceRe   = regexp.MustCompile(`\s+`)
	kbRe      = regexp.MustCompile(`(?i)\bKB(\d{6,7})\b`)
	noResults = "did not find any results"
)

// cell returns the text of the element with the given id.
func cell(page, id string) string {
	i := strings.Index(page, `id="`+id+`"`)
	if i < 0 {
		return ""
	}
	rest := page[i:]
	start := strings.IndexByte(rest, '>')
	if start < 0 {
		return ""
	}
	rest = rest[start+1:]
	// Cells end at </td>; spans at </span>. Whichever comes first.
	end := len(rest)
	for _, closer := range []string{"</td>", "</span>"} {
		if j := strings.Index(rest, closer); j >= 0 && j < end {
			end = j
		}
	}
	text := tagRe.ReplaceAllString(rest[:end], " ")
	return strings.TrimSpace(spaceRe.ReplaceAllString(html.UnescapeString(text), " "))
}

// ParseSearch parses a Search.aspx page. A page with no rows is an empty
// result when it says so, and an error otherwise (the format changed, or
// the catalog returned an error page).
func ParseSearch(page string) ([]Update, error) {
	matches := rowRe.FindAllStringSubmatchIndex(page, -1)
	if len(matches) == 0 {
		if strings.Contains(page, noResults) {
			return []Update{}, nil
		}
		return nil, errors.New("catalog search: no result table in the page (the catalog may be down, or its format changed)")
	}
	out := make([]Update, 0, len(matches))
	for _, m := range matches {
		id := page[m[2]:m[3]]
		// The row number is the suffix after "_R" in the tr id.
		rowTag := page[m[0]:m[1]]
		r := rowTag[strings.LastIndex(rowTag, "_R")+1 : len(rowTag)-1] // "R0"
		col := func(n int) string { return cell(page, fmt.Sprintf("%s_C%d_%s", id, n, r)) }
		u := Update{
			ID:             strings.ToLower(id),
			Title:          col(1),
			Products:       col(2),
			Classification: col(3),
			LastUpdated:    col(4),
			Version:        col(5),
		}
		u.Size, _ = strconv.ParseInt(cell(page, id+"_originalSize"), 10, 64)
		if k := kbRe.FindStringSubmatch(u.Title); k != nil {
			u.KB = "KB" + k[1]
		}
		if u.Title == "" {
			return nil, fmt.Errorf("catalog search: row %s has no title (format changed?)", id)
		}
		out = append(out, u)
	}
	return out, nil
}

var (
	// downloadInformation[0].files[0].url = 'https://...';
	fileFieldRe = regexp.MustCompile(`downloadInformation\[0\]\.files\[(\d+)\]\.(\w+)\s*=\s*'((?:[^'\\]|\\.)*)'`)
	infoFieldRe = regexp.MustCompile(`downloadInformation\[0\]\.(updateID|enTitle)\s*=\s*'((?:[^'\\]|\\.)*)'`)
)

// jsUnquote undoes the backslash escapes in a single-quoted JS string.
func jsUnquote(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// b64ToHex converts the catalog's base64 hashes to hex; "" stays "".
func b64ToHex(s string, size int) string {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != size {
		return ""
	}
	return fmt.Sprintf("%x", raw)
}

// ParseDownloadDialog parses a DownloadDialog.aspx page.
func ParseDownloadDialog(page string) (Details, error) {
	var d Details
	for _, m := range infoFieldRe.FindAllStringSubmatch(page, -1) {
		switch m[1] {
		case "updateID":
			d.ID = strings.ToLower(jsUnquote(m[2]))
		case "enTitle":
			d.Title = jsUnquote(m[2])
		}
	}
	files := map[int]*File{}
	maxIdx := -1
	for _, m := range fileFieldRe.FindAllStringSubmatch(page, -1) {
		i, _ := strconv.Atoi(m[1])
		if i > 1000 {
			continue
		}
		f := files[i]
		if f == nil {
			f = &File{}
			files[i] = f
		}
		if i > maxIdx {
			maxIdx = i
		}
		v := jsUnquote(m[3])
		switch m[2] {
		case "url":
			f.URL = v
		case "fileName":
			f.FileName = v
		case "sha256":
			f.SHA256 = b64ToHex(v, sha256.Size)
		case "digest":
			f.SHA1 = b64ToHex(v, sha1.Size)
		}
	}
	for i := 0; i <= maxIdx; i++ {
		f := files[i]
		if f == nil || f.URL == "" {
			continue
		}
		if f.FileName == "" {
			if u, err := url.Parse(f.URL); err == nil {
				f.FileName = u.Path[strings.LastIndex(u.Path, "/")+1:]
			}
		}
		d.Files = append(d.Files, *f)
	}
	if len(d.Files) == 0 {
		return d, errors.New("catalog download dialog: no files in the page (unknown update id, or the format changed)")
	}
	return d, nil
}

// --- Download ---

// ErrHashMismatch means the downloaded bytes are not what the catalog
// published. The caller must discard them.
var ErrHashMismatch = errors.New("downloaded file does not match the catalog's hash")

// Download streams f to w and verifies it against the catalog's SHA-256
// (or SHA-1 for old updates that only publish that). It returns the byte
// count and the hex SHA-256 of what was written; on ErrHashMismatch w has
// received bad data and must be discarded. progress, if not nil, is
// called with the running byte count about once a second.
func (c *Client) Download(ctx context.Context, f File, w io.Writer, progress func(done, total int64)) (int64, string, error) {
	u, err := url.Parse(f.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return 0, "", fmt.Errorf("refusing download URL %q", f.URL)
	}
	allow := c.AllowHost
	if allow == nil {
		allow = MicrosoftDownloadHost
	}
	if !allow(u.Hostname()) {
		return 0, "", fmt.Errorf("refusing to download from %s: not a Microsoft download host", u.Hostname())
	}
	if f.SHA256 == "" && f.SHA1 == "" {
		return 0, "", errors.New("the catalog published no hash for this file, so it cannot be verified")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "Patchwright (+https://github.com/wilminator/patchwright)")
	hc := c.DownloadHTTP
	if hc == nil {
		hc = &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if !allow(r.URL.Hostname()) {
				return fmt.Errorf("redirect to %s refused: not a Microsoft download host", r.URL.Hostname())
			}
			return nil
		}}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, "", fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	h256 := sha256.New()
	var h1 hash.Hash = sha1.New()
	pw := &progressWriter{total: resp.ContentLength, fn: progress}
	n, err := io.Copy(io.MultiWriter(w, h256, h1, pw), resp.Body)
	if err != nil {
		return n, "", fmt.Errorf("download: %w", err)
	}
	pw.flush()
	got := fmt.Sprintf("%x", h256.Sum(nil))
	switch {
	case f.SHA256 != "" && !strings.EqualFold(got, f.SHA256):
		return n, got, fmt.Errorf("%w: sha256 %s, catalog says %s", ErrHashMismatch, got, f.SHA256)
	case f.SHA256 == "" && !strings.EqualFold(fmt.Sprintf("%x", h1.Sum(nil)), f.SHA1):
		return n, got, fmt.Errorf("%w (sha1)", ErrHashMismatch)
	}
	return n, got, nil
}

type progressWriter struct {
	done, total int64
	last        time.Time
	fn          func(done, total int64)
}

func (p *progressWriter) Write(b []byte) (int, error) {
	p.done += int64(len(b))
	if p.fn != nil && time.Since(p.last) > time.Second {
		p.last = time.Now()
		p.fn(p.done, p.total)
	}
	return len(b), nil
}

func (p *progressWriter) flush() {
	if p.fn != nil {
		p.fn(p.done, p.total)
	}
}

// serverProducts maps a Windows build number to the product names the
// catalog uses in its Products column. Server 2022 and 2025 are also
// listed as "Microsoft Server operating system-21H2" / "-24H2", so both
// spellings are accepted. Windows 10/11 clients are matched by prefix.
var serverProducts = map[int][]string{
	9200:  {"Windows Server 2012"},
	9600:  {"Windows Server 2012 R2"},
	14393: {"Windows Server 2016"},
	17763: {"Windows Server 2019"},
	20348: {"Windows Server 2022", "Microsoft Server operating system-21H2"},
	25398: {"Microsoft Server operating system-23H2"},
	26100: {"Windows Server 2025", "Microsoft Server operating system-24H2"},
}

// AppliesTo reports whether a catalog row's Products column covers the
// Windows described by a server's scanned osName and osVersion
// ("10.0.20348"). known is false when the build is not one we recognise,
// in which case nothing should be hidden.
//
// Why this exists: the catalog's search is a plain text match across every
// Windows product, so "KB5072653" or "cumulative update" happily returns
// Windows 10 rows when you want Server 2025. Choosing a row for the wrong
// product installs nothing (DISM refuses it), so we help the admin avoid it.
func AppliesTo(products, osName, osVersion string) (applies, known bool) {
	parts := strings.Split(osVersion, ".")
	if len(parts) < 3 {
		return false, false
	}
	build, err := strconv.Atoi(parts[2])
	if err != nil {
		return false, false
	}
	elems := strings.Split(products, ",")
	for i := range elems {
		elems[i] = strings.TrimSpace(elems[i])
	}
	server := strings.Contains(strings.ToLower(osName), "server")
	if server {
		want, ok := serverProducts[build]
		if !ok {
			return false, false
		}
		for _, e := range elems {
			for _, w := range want {
				// Whole-element equality, so "Windows Server 2012" does not
				// match a row that only lists "Windows Server 2012 R2".
				if strings.EqualFold(e, w) {
					return true, true
				}
			}
		}
		return false, true
	}
	var prefix string
	switch {
	case build >= 22000:
		prefix = "Windows 11"
	case build >= 10240:
		prefix = "Windows 10"
	default:
		return false, false // Windows 7/8.1 clients: not worth guessing
	}
	for _, e := range elems {
		if strings.HasPrefix(e, prefix) {
			return true, true
		}
	}
	return false, true
}
