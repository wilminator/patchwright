package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

// Latest-version source kinds (model.AppDefinition.LatestKind).
const (
	LatestGitHub   = "github_release" // LatestSource "owner/repo"; LatestExpr optional regex over the tag
	LatestURLRegex = "url_regex"      // LatestSource URL; LatestExpr regex (group 1 = version)
	LatestJSONPath = "json_path"      // LatestSource URL; LatestExpr dotted path, e.g. "versions.0.version"
	LatestManual   = "manual"         // LatestManual typed in by an admin
)

// Fetcher looks up the newest published version of an app on the
// internet. It never caches; see LatestService for that.
//
// The http.Client is injectable so tests point it at httptest servers (we
// never hit the real internet in tests) and so deployments can set a proxy
// or a custom CA bundle.
type Fetcher struct {
	Client *http.Client
	// GitHubAPI is the API base URL. Default https://api.github.com; tests
	// and GitHub Enterprise users override it.
	GitHubAPI string
	// GitHubToken is optional. Anonymous GitHub API calls are limited to
	// 60/hour per IP, which a big catalog can exceed; a token raises that
	// to 5000/hour. Read from GITHUB_TOKEN by the integrator.
	GitHubToken string
	// MaxBody caps how much of a response we read (default 4 MiB), so a
	// misconfigured URL pointing at a large download cannot eat memory.
	MaxBody int64
}

func (f *Fetcher) client() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// Fetch returns the latest version for app.
func (f *Fetcher) Fetch(ctx context.Context, app model.AppDefinition) (string, error) {
	switch app.LatestKind {
	case LatestManual, "":
		return strings.TrimSpace(app.LatestManual), nil
	case LatestGitHub:
		return f.github(ctx, app)
	case LatestURLRegex:
		body, err := f.get(ctx, app.LatestSource, nil)
		if err != nil {
			return "", err
		}
		return highestMatch(string(body), app.LatestExpr)
	case LatestJSONPath:
		body, err := f.get(ctx, app.LatestSource, map[string]string{"Accept": "application/json"})
		if err != nil {
			return "", err
		}
		return JSONPath(body, app.LatestExpr)
	}
	return "", fmt.Errorf("unknown latest_kind %q", app.LatestKind)
}

// github reads /repos/{owner}/{repo}/releases/latest. GitHub's "latest"
// already skips drafts and pre-releases, which is what we want.
func (f *Fetcher) github(ctx context.Context, app model.AppDefinition) (string, error) {
	base := f.GitHubAPI
	if base == "" {
		base = "https://api.github.com"
	}
	owner, repo, ok := strings.Cut(strings.Trim(app.LatestSource, "/"), "/")
	if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") {
		return "", fmt.Errorf("latest_source must be owner/repo, got %q", app.LatestSource)
	}
	u := strings.TrimRight(base, "/") + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/releases/latest"
	h := map[string]string{"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
	if f.GitHubToken != "" {
		h["Authorization"] = "Bearer " + f.GitHubToken
	}
	body, err := f.get(ctx, u, h)
	if err != nil {
		return "", err
	}
	var rel struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return "", fmt.Errorf("github release: %w", err)
	}
	if rel.TagName == "" {
		return "", errors.New("github release: empty tag_name")
	}
	if app.LatestExpr != "" {
		v, err := extractVersion(rel.TagName, app.LatestExpr)
		if err != nil {
			return "", err
		}
		if v == "" {
			return "", fmt.Errorf("tag %q does not match latest_expr", rel.TagName)
		}
		return v, nil
	}
	return strings.TrimPrefix(strings.TrimPrefix(rel.TagName, "v"), "V"), nil
}

func (f *Fetcher) get(ctx context.Context, u string, headers map[string]string) ([]byte, error) {
	pu, err := url.Parse(u)
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") {
		return nil, fmt.Errorf("invalid URL %q", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "patchwright-app-catalog")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	limit := f.MaxBody
	if limit <= 0 {
		limit = 4 << 20
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", pu.Redacted(), resp.StatusCode)
	}
	return body, nil
}

// highestMatch returns the highest version among all matches of expr in
// text. Taking the highest (not the first) makes directory listings and
// download pages work regardless of the order they list files in.
func highestMatch(text, expr string) (string, error) {
	if expr == "" {
		return "", errors.New("latest_expr (regex) is required for url_regex")
	}
	rx, err := regexp.Compile(expr)
	if err != nil {
		return "", fmt.Errorf("latest_expr: %w", err)
	}
	var vs []string
	for _, m := range rx.FindAllStringSubmatch(text, -1) {
		v := m[0]
		if len(m) > 1 {
			v = m[1]
		}
		if v = strings.TrimSpace(v); v != "" {
			vs = append(vs, v)
		}
	}
	if len(vs) == 0 {
		return "", errors.New("latest_expr matched nothing")
	}
	sort.Slice(vs, func(i, j int) bool { return CompareVersions(vs[i], vs[j]) > 0 })
	return vs[0], nil
}

// JSONPath walks a dotted path through a JSON document: object keys by
// name, array elements by number. "versions.0.version" reads
// doc["versions"][0]["version"]. Strings and numbers are returned as text.
// It is intentionally tiny; real JSONPath filters are not supported.
func JSONPath(doc []byte, path string) (string, error) {
	var v any
	dec := json.NewDecoder(strings.NewReader(string(doc)))
	dec.UseNumber() // keep "1.10" style numbers exactly as written
	if err := dec.Decode(&v); err != nil {
		return "", fmt.Errorf("json: %w", err)
	}
	if path != "" {
		for _, part := range strings.Split(path, ".") {
			switch node := v.(type) {
			case map[string]any:
				next, ok := node[part]
				if !ok {
					return "", fmt.Errorf("json path %q: key %q not found", path, part)
				}
				v = next
			case []any:
				i, err := strconv.Atoi(part)
				if err != nil || i < 0 || i >= len(node) {
					return "", fmt.Errorf("json path %q: bad index %q", path, part)
				}
				v = node[i]
			default:
				return "", fmt.Errorf("json path %q: cannot descend into %q", path, part)
			}
		}
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x), nil
	case json.Number:
		return x.String(), nil
	}
	return "", fmt.Errorf("json path %q: value is not a string or number", path)
}

// LatestInfo is the answer to "what is the newest version of this app?",
// as served by GET /apps/{id}/latest.
type LatestInfo struct {
	AppID     int64     `json:"app_id"`
	Version   string    `json:"version"`
	Error     string    `json:"error,omitempty"`
	FetchedAt time.Time `json:"fetched_at"`
	Cached    bool      `json:"cached"`
}

// LatestService adds a database-backed TTL cache in front of a Fetcher.
// Why cache in the DB and not memory? Several workers check hundreds of
// servers; a shared cache means each vendor is asked once per TTL for the
// whole installation, which keeps us well inside GitHub rate limits.
type LatestService struct {
	Store   *Store
	Fetcher *Fetcher
	TTL     time.Duration // default 6h
	// ErrorTTL is how long a failure is remembered before retrying
	// (default 15m): short enough to recover quickly, long enough not to
	// hammer a broken URL once per server.
	ErrorTTL time.Duration
	Now      func() time.Time
}

func (s *LatestService) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Latest returns the newest version, from cache when fresh. refresh forces
// a new lookup. A failed lookup keeps the last good version and reports
// the error alongside it.
func (s *LatestService) Latest(ctx context.Context, app model.AppDefinition, refresh bool) (LatestInfo, error) {
	if app.LatestKind == LatestManual || app.LatestKind == "" {
		return LatestInfo{AppID: app.ID, Version: strings.TrimSpace(app.LatestManual), FetchedAt: s.now()}, nil
	}
	ttl, errTTL := s.TTL, s.ErrorTTL
	if ttl <= 0 {
		ttl = 6 * time.Hour
	}
	if errTTL <= 0 {
		errTTL = 15 * time.Minute
	}
	cached, err := s.Store.GetLatestCache(ctx, app.ID)
	hit := err == nil
	if err != nil && !isNotFound(err) {
		return LatestInfo{}, err
	}
	if hit && !refresh {
		age := s.now().Sub(cached.FetchedAt)
		if (cached.Error == "" && age < ttl) || (cached.Error != "" && age < errTTL) {
			cached.Cached = true
			return cached, nil
		}
	}
	info := LatestInfo{AppID: app.ID, FetchedAt: s.now()}
	v, ferr := s.Fetcher.Fetch(ctx, app)
	if ferr != nil {
		info.Error = ferr.Error()
		if hit {
			info.Version = cached.Version // keep last known good
		}
	} else {
		info.Version = v
	}
	if err := s.Store.PutLatestCache(ctx, info); err != nil {
		return info, err
	}
	return info, nil
}
