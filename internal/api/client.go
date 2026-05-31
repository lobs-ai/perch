package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// Client speaks the perchd JSON API over a unix-domain socket. The HTTP host
// is a placeholder ("perch") since the socket path fixes the endpoint.
type Client struct {
	http *http.Client
	sock string
}

// NewClient returns a client bound to the daemon socket at sockPath.
func NewClient(sockPath string) *Client {
	return &Client{
		sock: sockPath,
		http: &http.Client{
			Timeout: 0, // some endpoints stream (logs -f); per-call ctx bounds the rest
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sockPath)
				},
				DisableCompression: true,
			},
		},
	}
}

func (c *Client) url(path string) string { return "http://perch" + path }

// do issues a request and decodes a JSON response into out (may be nil).
// Non-2xx responses are turned into an error carrying the server's message.
func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url(path), rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("perchd unreachable (is it running? `bin/perch start`): %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var e Error
		dec, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = json.Unmarshal(dec, &e)
		if e.Error == "" {
			e.Error = fmt.Sprintf("%s %s: %s", method, path, resp.Status)
		}
		return &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// stream returns the raw response body for streaming endpoints (logs -f).
// The caller must Close it.
func (c *Client) stream(ctx context.Context, path string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(path), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("perchd unreachable: %w", err)
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		var e Error
		dec, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = json.Unmarshal(dec, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return nil, &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	return resp.Body, nil
}

// APIError carries the daemon's HTTP status and message.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return e.Message }

// --- typed endpoints -------------------------------------------------------

func ctxTimeout() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 60*time.Second)
}

func (c *Client) Health() (*Health, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var h Health
	if err := c.do(ctx, http.MethodGet, "/v1/health", nil, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func (c *Client) Apps() ([]App, error) {
	ctx, cancel := ctxTimeout()
	defer cancel()
	var apps []App
	if err := c.do(ctx, http.MethodGet, "/v1/apps", nil, &apps); err != nil {
		return nil, err
	}
	return apps, nil
}

func (c *Client) App(name string) (*App, error) {
	ctx, cancel := ctxTimeout()
	defer cancel()
	var a App
	if err := c.do(ctx, http.MethodGet, "/v1/apps/"+url.PathEscape(name), nil, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

func (c *Client) Up(req UpRequest) (*App, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var a App
	if err := c.do(ctx, http.MethodPost, "/v1/apps", req, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// AppAction runs up|down|restart on an existing app.
func (c *Client) AppAction(name, action string) (*App, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var a App
	p := "/v1/apps/" + url.PathEscape(name) + "/" + action
	if err := c.do(ctx, http.MethodPost, p, nil, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

func (c *Client) DeleteApp(name string) error {
	ctx, cancel := ctxTimeout()
	defer cancel()
	return c.do(ctx, http.MethodDelete, "/v1/apps/"+url.PathEscape(name), nil, nil)
}

func (c *Client) PatchPolicy(name string, p PolicyPatch) (*App, error) {
	ctx, cancel := ctxTimeout()
	defer cancel()
	var a App
	if err := c.do(ctx, http.MethodPatch, "/v1/apps/"+url.PathEscape(name)+"/policy", p, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// Logs streams an app's captured output. follow keeps the stream open.
func (c *Client) Logs(name string, follow bool) (io.ReadCloser, error) {
	p := "/v1/apps/" + url.PathEscape(name) + "/logs"
	if follow {
		p += "?follow=1"
	}
	return c.stream(context.Background(), p)
}

func (c *Client) Doctor() (*DoctorReport, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var r DoctorReport
	if err := c.do(ctx, http.MethodPost, "/v1/doctor", nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (c *Client) Secrets() ([]SecretRef, error) {
	ctx, cancel := ctxTimeout()
	defer cancel()
	var s []SecretRef
	if err := c.do(ctx, http.MethodGet, "/v1/secrets", nil, &s); err != nil {
		return nil, err
	}
	return s, nil
}

func (c *Client) SetSecret(scope, key, value string) error {
	ctx, cancel := ctxTimeout()
	defer cancel()
	p := "/v1/secrets/" + url.PathEscape(scope) + "/" + url.PathEscape(key)
	return c.do(ctx, http.MethodPut, p, SecretSet{Value: value}, nil)
}

func (c *Client) DelSecret(scope, key string) error {
	ctx, cancel := ctxTimeout()
	defer cancel()
	p := "/v1/secrets/" + url.PathEscape(scope) + "/" + url.PathEscape(key)
	return c.do(ctx, http.MethodDelete, p, nil, nil)
}

func (c *Client) IssueToken(app, label string) (*Token, error) {
	ctx, cancel := ctxTimeout()
	defer cancel()
	var t Token
	body := map[string]string{"label": label}
	if err := c.do(ctx, http.MethodPost, "/v1/apps/"+url.PathEscape(app)+"/tokens", body, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (c *Client) ListTokens(app string) ([]Token, error) {
	ctx, cancel := ctxTimeout()
	defer cancel()
	var t []Token
	if err := c.do(ctx, http.MethodGet, "/v1/apps/"+url.PathEscape(app)+"/tokens", nil, &t); err != nil {
		return nil, err
	}
	return t, nil
}

func (c *Client) RevokeToken(app, id string) error {
	ctx, cancel := ctxTimeout()
	defer cancel()
	return c.do(ctx, http.MethodDelete, "/v1/apps/"+url.PathEscape(app)+"/tokens/"+url.PathEscape(id), nil, nil)
}
