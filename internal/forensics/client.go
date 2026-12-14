// Package forensics is the client side of error bundles: it lists and
// downloads them through the Patchwright API and analyses them offline.
package forensics

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Client talks to /api/v1 with an API token.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewClient builds a client. caFile adds a trusted CA (PEM); insecure skips
// certificate checks (lab use only).
func NewClient(baseURL, token, caFile string, insecure bool) (*Client, error) {
	tc := &tls.Config{InsecureSkipVerify: insecure} //nolint:gosec // opt-in flag for labs
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates found in %s", caFile)
		}
		tc.RootCAs = pool
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"), Token: token,
		HTTP: &http.Client{Timeout: 3 * time.Minute, Transport: &http.Transport{TLSClientConfig: tc}},
	}, nil
}

// Item is one entry of the bundle list.
type Item struct {
	JobID      int64      `json:"job_id"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	ServerID   int64      `json:"server_id"`
	ServerName string     `json:"server_name"`
	Error      string     `json:"error"`
	FinishedAt *time.Time `json:"finished_at"`
}

func (c *Client) get(ctx context.Context, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("GET %s: %s: %s", path, resp.Status, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

// List returns bundles, following pages, newest first. since and serverID
// are optional filters (zero values mean none).
func (c *Client) List(ctx context.Context, since time.Time, serverID int64) ([]Item, error) {
	var out []Item
	cursor := ""
	for {
		q := url.Values{"limit": {"200"}}
		if !since.IsZero() {
			q.Set("since", since.UTC().Format(time.RFC3339))
		}
		if serverID > 0 {
			q.Set("server_id", fmt.Sprint(serverID))
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		resp, err := c.get(ctx, "/api/v1/error-bundles?"+q.Encode())
		if err != nil {
			return nil, err
		}
		var page struct {
			Items      []Item `json:"items"`
			NextCursor string `json:"next_cursor"`
		}
		err = json.NewDecoder(resp.Body).Decode(&page)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, page.Items...)
		if page.NextCursor == "" {
			return out, nil
		}
		cursor = page.NextCursor
	}
}

// Download fetches the bundle zip of one job. refresh asks the server to
// read the target's logs again first.
func (c *Client) Download(ctx context.Context, jobID int64, refresh bool, dst io.Writer) error {
	p := fmt.Sprintf("/api/v1/error-bundles/%d", jobID)
	if refresh {
		p += "?refresh=true"
	}
	resp, err := c.get(ctx, p)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(dst, resp.Body)
	return err
}
