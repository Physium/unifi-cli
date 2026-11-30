// Package unifi is a client for the UniFi Network app on a UniFi OS console.
//
// It talks to two APIs with the same key: the official Network API
// (documented at developer.ui.com) and the console's own API, which the web
// app uses. The second isn't documented, so a UniFi update can change it.
// Methods say which one they use.
package unifi

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Config says how to reach a console.
type Config struct {
	APIKey string
	// One of these: the console's LAN address, or its ID at unifi.ui.com.
	// ConsoleID wins when both are set.
	Host      string
	ConsoleID string
	// Insecure accepts a self-signed certificate, which consoles ship with.
	Insecure bool
	// SiteID is the site to use. Empty means the first site on the console.
	SiteID string
}

// Client is a connection to one site on one console.
type Client struct {
	root    string // the console's /proxy/network; the official API is under root + /integration
	key     string
	site    string // site UUID, for the official API
	siteRef string // site short name, e.g. "default", for the console's own API
	http    *http.Client
}

func New(cfg Config) (*Client, error) {
	if cfg.APIKey == "" {
		return nil, errors.New("no API key")
	}
	var root string
	transport := http.DefaultTransport.(*http.Transport).Clone()
	switch {
	case cfg.ConsoleID != "":
		root = "https://api.ui.com/v1/connector/consoles/" + cfg.ConsoleID + "/proxy/network"
	case cfg.Host != "":
		root = "https://" + cfg.Host + "/proxy/network"
		if cfg.Insecure {
			transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		}
	default:
		return nil, errors.New("no host or console ID")
	}
	return &Client{
		root: root,
		key:  cfg.APIKey,
		site: cfg.SiteID,
		http: &http.Client{Timeout: 15 * time.Second, Transport: transport},
	}, nil
}

// Get GETs any path of the official API, e.g. /v1/sites, and returns the
// reply as it came.
func (c *Client) Get(path string) (json.RawMessage, error) {
	var raw json.RawMessage
	err := c.get(path, &raw)
	return raw, err
}

// Raw GETs any path of the console's own API, e.g.
// /v2/api/site/default/trafficroutes, with secrets redacted. The envelope of
// /api/s/ paths is unwrapped.
func (c *Client) Raw(path string) (any, error) {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	var v any
	if err := c.console(http.MethodGet, path, nil, &v); err != nil {
		return nil, err
	}
	if m, ok := v.(map[string]any); ok {
		if meta, ok := m["meta"].(map[string]any); ok {
			if meta["rc"] != "ok" {
				return nil, fmt.Errorf("GET %s: %v %v", path, meta["rc"], meta["msg"])
			}
			v = m["data"]
		}
	}
	return redact(v), nil
}

// get calls the official API.
func (c *Client) get(path string, out any) error {
	return c.official(http.MethodGet, path, nil, out)
}

// official calls the official API with any method. body is sent as JSON when
// it isn't nil.
func (c *Client) official(method, path string, body, out any) error {
	return c.do(method, c.root+"/integration", path, body, out)
}

// list GETs one of the official API's lists for the site, e.g. "dns/policies".
func list[T any](c *Client, what string) ([]T, error) {
	site, err := c.siteID()
	if err != nil {
		return nil, err
	}
	var page struct {
		Data []T `json:"data"`
	}
	err = c.get("/v1/sites/"+site+"/"+what+"?limit=200", &page)
	return page.Data, err
}

// console calls the console's own API. body is sent as JSON when it isn't nil.
func (c *Client) console(method, path string, body, out any) error {
	return c.do(method, c.root, path, body, out)
}

// classic GETs a /api/s/<site>/... path and unwraps its {"meta", "data"}
// envelope.
func (c *Client) classic(path string, out any) error {
	return c.classicDo(http.MethodGet, path, nil, out)
}

// classicDo calls a /api/s/<site>/... path with any method, sending body as
// JSON when it isn't nil, and unwraps the reply's envelope.
func (c *Client) classicDo(method, path string, body, out any) error {
	var env struct {
		Meta struct {
			RC  string `json:"rc"`
			Msg string `json:"msg"`
		} `json:"meta"`
		Data json.RawMessage `json:"data"`
	}
	if err := c.console(method, path, body, &env); err != nil {
		return err
	}
	if env.Meta.RC != "ok" {
		return fmt.Errorf("%s %s: %s %s", method, path, env.Meta.RC, env.Meta.Msg)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.Data, out)
}

func (c *Client) do(method, base, path string, body, out any) error {
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reqBody = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+path, reqBody)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-KEY", c.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(respBody)))
	}
	if out == nil || len(bytes.TrimSpace(respBody)) == 0 {
		return nil
	}
	return json.Unmarshal(respBody, out)
}

// siteID returns the configured site, or the first site on the console.
func (c *Client) siteID() (string, error) {
	if err := c.loadSite(); err != nil {
		return "", err
	}
	return c.site, nil
}

// siteName returns the site's short name ("default" on most consoles), which
// the console's own API uses in its paths instead of the UUID.
func (c *Client) siteName() (string, error) {
	if err := c.loadSite(); err != nil {
		return "", err
	}
	return c.siteRef, nil
}

func (c *Client) loadSite() error {
	if c.site != "" && c.siteRef != "" {
		return nil
	}
	sites, err := c.Sites()
	if err != nil {
		return err
	}
	for _, s := range sites {
		if c.site == "" || s.ID == c.site {
			c.site, c.siteRef = s.ID, s.Ref
			if c.siteRef == "" {
				c.siteRef = "default"
			}
			return nil
		}
	}
	if c.site == "" {
		return errors.New("the console has no sites")
	}
	return fmt.Errorf("site %s is not on the console", c.site)
}
