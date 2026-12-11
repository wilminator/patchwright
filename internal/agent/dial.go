package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"
)

// ProxyFromEnv is the Config.Proxy value that means "use HTTPS_PROXY and
// NO_PROXY from the environment".
const ProxyFromEnv = "env"

// dialTimeout bounds the TCP connect plus (for a proxy) the CONNECT
// exchange, and separately the TLS handshake.
const dialTimeout = 15 * time.Second

// ParseProxy checks a Config.Proxy value. It returns the proxy URL for an
// explicit proxy and nil for "" (direct) and "env" (decided per address
// by proxyFor).
//
// Only plain http:// proxies are supported. That is not a security
// weakness here: the proxy only ever sees an opaque TLS stream (CONNECT
// tunnels the bytes), so encrypting the hop to the proxy adds little, and
// it keeps the agent free of a second TLS configuration to get wrong.
func ParseProxy(s string) (*url.URL, error) {
	if s == "" || s == ProxyFromEnv {
		return nil, nil
	}
	u, err := url.Parse(s)
	if err != nil {
		// url.Parse errors quote the input, which may hold a password.
		return nil, errors.New("proxy: not a valid URL (want http://host:port, http://user:pass@host:port or \"env\")")
	}
	if u.Scheme != "http" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, fmt.Errorf("proxy: want http://[user:pass@]host:port or %q, got scheme %q host %q", ProxyFromEnv, u.Scheme, u.Host)
	}
	return u, nil
}

// proxyFor returns the proxy to use for a connection to addr (host:port),
// or nil to connect directly.
func proxyFor(setting, addr string) (*url.URL, error) {
	if setting == ProxyFromEnv {
		// httpproxy (rather than http.ProxyFromEnvironment) reads the
		// environment on every call instead of caching it once per
		// process, and gives us NO_PROXY matching for free. The scheme is
		// "https" because both enrollment and the tunnel are TLS, so
		// HTTPS_PROXY is the variable that applies.
		u, err := httpproxy.FromEnvironment().ProxyFunc()(&url.URL{Scheme: "https", Host: addr})
		if err != nil || u == nil {
			return nil, err
		}
		return ParseProxy(u.String())
	}
	return ParseProxy(setting)
}

// dialTCP opens a raw TCP connection to addr, through the configured proxy
// if there is one. Whatever runs on top (TLS for both enrollment and the
// tunnel) does not know or care whether a proxy is in the path.
func dialTCP(ctx context.Context, proxySetting, addr string) (net.Conn, error) {
	pu, err := proxyFor(proxySetting, addr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	if pu == nil {
		return d.DialContext(ctx, "tcp", addr)
	}
	return dialViaProxy(ctx, d, pu, addr)
}

// dialViaProxy asks an HTTP proxy to open a tunnel to addr with the
// CONNECT method:
//
//	CONNECT gw.example.com:8443 HTTP/1.1
//	Host: gw.example.com:8443
//	Proxy-Authorization: Basic dXNlcjpwYXNz   (only with user:pass in the URL)
//
// A "200" answer means every byte from now on is passed through untouched,
// so the agent can run its own TLS handshake (with the client certificate
// and the tunnel ALPN) end to end with the gateway. The proxy sees the
// gateway's host name and the encrypted bytes, nothing else.
//
// The proxy password goes only into that header. It is never logged: the
// errors below name the proxy by host:port, never by its full URL.
func dialViaProxy(ctx context.Context, d *net.Dialer, proxy *url.URL, addr string) (net.Conn, error) {
	phost := proxy.Host
	if proxy.Port() == "" {
		phost = net.JoinHostPort(proxy.Hostname(), "80")
	}
	conn, err := d.DialContext(ctx, "tcp", phost)
	if err != nil {
		return nil, fmt.Errorf("connect to proxy %s: %w", phost, err)
	}
	// Bound the CONNECT exchange: a proxy that accepts the TCP connection
	// and then says nothing must not hang the agent.
	deadline := time.Now().Add(dialTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: addr},
		Host:   addr,
		Header: http.Header{},
	}
	if u := proxy.User; u != nil {
		pw, _ := u.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pw)))
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("proxy %s: send CONNECT: %w", phost, err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("proxy %s: read CONNECT reply: %w", phost, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		hint := ""
		if resp.StatusCode == http.StatusProxyAuthRequired {
			hint = " (the proxy wants credentials: use http://user:pass@host:port)"
		}
		return nil, fmt.Errorf("proxy %s refused CONNECT to %s: %s%s", phost, addr, resp.Status, hint)
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		// The proxy already sent bytes of the tunnelled stream along with
		// its reply; they sit in br and must not be lost.
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// bufferedConn reads first from r (which wraps Conn), then from Conn.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// dialTLS connects to addr (directly or through the proxy) and runs the
// TLS handshake with cfg. It is the one dial path for enrollment, renewal
// and the tunnel, so "works through a proxy" is tested once for all three.
func dialTLS(ctx context.Context, proxySetting, addr string, cfg *tls.Config) (*tls.Conn, error) {
	raw, err := dialTCP(ctx, proxySetting, addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, cfg)
	hctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	if err := conn.HandshakeContext(hctx); err != nil {
		raw.Close()
		if strings.Contains(err.Error(), "certificate") && proxySetting != "" {
			err = fmt.Errorf("%w (if the proxy inspects TLS, exempt the gateway host from inspection: mTLS cannot pass an inspecting proxy)", err)
		}
		return nil, err
	}
	return conn, nil
}
