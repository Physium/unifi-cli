// Command unifi is a small client for the UniFi Network API. It reads most
// settings, and changes only DNS records, firewall policies, VPN clients and
// policy-based routes, and only with -apply. It reads its settings from a .env file next to where it runs, so the
// API key never has to be pasted anywhere.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

const usage = `usage: unifi <command>

commands:
  info              application version
  sites             list sites
  devices           list adopted devices
  clients           list connected clients
  dns               local DNS records
  zones             firewall zones and the networks in each
  policies          firewall policies in the order they're checked, with hit counts
                      -from <zone>  -to <zone>  -mine (only the ones you made)
  vpn               VPN clients (e.g. a WireGuard tunnel to another site)
  routes            policy-based routes
  wan               WAN ports: addresses, CGNAT, IPv6
  changes           configuration changes from the admin log
                      -since 24h|3d|2006-01-02  -v (show each field)  -logins
changes (they print what they'd do; add -apply to make the change):
  dns add <name> <ipv4>   add an A record, or point an existing one elsewhere
                            e.g. dns add nas.home.arpa 192.168.1.10  -ttl <seconds>
  dns rm <name>           remove a DNS record
  policies sync           make the firewall policies in policies.json match on the
                          console, first in line for their zones; -f <file>
  policies rm <name|id>   remove a policy you made
  vpn add <name> -f <file|->
                          add a WireGuard VPN client from its config file, or
                            replace the file of an existing one (e.g. a new key)
                            -filename <name.conf> (default: the file's own name)
  vpn rm <name>           remove a VPN client, and the routes through it
  routes add <name> <ip or subnet>... -via <vpn client>
                          send traffic for those addresses through the VPN client
                            -from <network> (default Default)  -kill-switch
  routes rm <name>        remove a policy-based route

  get <path>        GET any official API path and print the JSON, e.g. get /v1/sites
  raw <path>        GET any console path and print the JSON with secrets
                    redacted, e.g. raw /v2/api/site/default/trafficroutes

vpn, routes (and their add and rm), wan, changes, raw and the hit counts use
the console's own, undocumented API, so a UniFi update can change them.

settings come from .env (see .env.example) or the environment.`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "unifi:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Println(usage)
		return nil
	}
	if err := loadDotEnv(".env"); err != nil {
		return err
	}
	c, err := newClient()
	if err != nil {
		return err
	}

	switch args[0] {
	case "info":
		var info struct {
			ApplicationVersion string `json:"applicationVersion"`
		}
		if err := c.get("/v1/info", &info); err != nil {
			return err
		}
		fmt.Println("Network application", info.ApplicationVersion)
	case "sites":
		var page struct {
			Data []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"data"`
		}
		if err := c.get("/v1/sites?limit=200", &page); err != nil {
			return err
		}
		w := table("ID", "NAME")
		for _, s := range page.Data {
			fmt.Fprintf(w, "%s\t%s\n", s.ID, s.Name)
		}
		return w.Flush()
	case "devices":
		site, err := c.siteID()
		if err != nil {
			return err
		}
		var page struct {
			Data []struct {
				Name      string `json:"name"`
				Model     string `json:"model"`
				IPAddress string `json:"ipAddress"`
				State     string `json:"state"`
				Firmware  string `json:"firmwareVersion"`
			} `json:"data"`
		}
		if err := c.get("/v1/sites/"+site+"/devices?limit=200", &page); err != nil {
			return err
		}
		w := table("NAME", "MODEL", "IP", "STATE", "FIRMWARE")
		for _, d := range page.Data {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", d.Name, d.Model, d.IPAddress, d.State, d.Firmware)
		}
		return w.Flush()
	case "clients":
		site, err := c.siteID()
		if err != nil {
			return err
		}
		var page struct {
			Data []struct {
				Name       string `json:"name"`
				Type       string `json:"type"`
				IPAddress  string `json:"ipAddress"`
				MACAddress string `json:"macAddress"`
			} `json:"data"`
		}
		if err := c.get("/v1/sites/"+site+"/clients?limit=200", &page); err != nil {
			return err
		}
		w := table("NAME", "TYPE", "IP", "MAC")
		for _, cl := range page.Data {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", cl.Name, cl.Type, cl.IPAddress, cl.MACAddress)
		}
		return w.Flush()
	case "get":
		if len(args) != 2 {
			return errors.New("usage: unifi get <path>")
		}
		var raw json.RawMessage
		if err := c.get(args[1], &raw); err != nil {
			return err
		}
		out, err := json.MarshalIndent(raw, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(out))
	case "dns":
		if len(args) > 1 {
			switch args[1] {
			case "add":
				return dnsAddCmd(c, args[2:])
			case "rm":
				return dnsRmCmd(c, args[2:])
			}
			return fmt.Errorf("unknown dns command %q; use add or rm", args[1])
		}
		return dnsCmd(c)
	case "zones":
		return zonesCmd(c)
	case "policies":
		if len(args) > 1 {
			switch args[1] {
			case "rm":
				return policyRmCmd(c, args[2:])
			case "sync":
				return policySyncCmd(c, args[2:])
			}
		}
		return policiesCmd(c, args[1:])
	case "vpn":
		if len(args) > 1 {
			switch args[1] {
			case "add":
				return vpnAddCmd(c, args[2:])
			case "rm":
				return vpnRmCmd(c, args[2:])
			}
			return fmt.Errorf("unknown vpn command %q; use add or rm", args[1])
		}
		return vpnCmd(c)
	case "routes":
		if len(args) > 1 {
			switch args[1] {
			case "add":
				return routeAddCmd(c, args[2:])
			case "rm":
				return routeRmCmd(c, args[2:])
			}
			return fmt.Errorf("unknown routes command %q; use add or rm", args[1])
		}
		return routesCmd(c)
	case "wan":
		return wanCmd(c)
	case "changes":
		return changesCmd(c, args[1:])
	case "raw":
		if len(args) != 2 {
			return errors.New("usage: unifi raw <path>")
		}
		return rawCmd(c, args[1])
	default:
		return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
	}
	return nil
}

func table(headers ...string) *tabwriter.Writer {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, strings.Join(headers, "\t"))
	return w
}

type client struct {
	root    string // the console's /proxy/network
	base    string // the official API, root + /integration
	key     string
	site    string // site UUID, for the official API
	siteRef string // site short name, e.g. "default", for the console's own API
	http    *http.Client
}

func newClient() (*client, error) {
	key := os.Getenv("UNIFI_API_KEY")
	if key == "" {
		return nil, errors.New("UNIFI_API_KEY is not set; copy .env.example to .env and fill it in")
	}

	var root string
	transport := http.DefaultTransport.(*http.Transport).Clone()
	switch {
	case os.Getenv("UNIFI_CONSOLE_ID") != "":
		root = "https://api.ui.com/v1/connector/consoles/" + os.Getenv("UNIFI_CONSOLE_ID") + "/proxy/network"
	case os.Getenv("UNIFI_HOST") != "":
		root = "https://" + os.Getenv("UNIFI_HOST") + "/proxy/network"
		if os.Getenv("UNIFI_INSECURE") == "true" {
			// The console ships with a self-signed certificate.
			transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		}
	default:
		return nil, errors.New("set UNIFI_HOST (local console) or UNIFI_CONSOLE_ID (cloud) in .env")
	}

	return &client{
		root: root,
		base: root + "/integration",
		key:  key,
		site: os.Getenv("UNIFI_SITE_ID"),
		http: &http.Client{Timeout: 15 * time.Second, Transport: transport},
	}, nil
}

// get calls the official API.
func (c *client) get(path string, out any) error {
	return c.do(http.MethodGet, c.base, path, nil, out)
}

// console calls the console's own API, which the web UI uses. The same API
// key works there. body is sent as JSON when it isn't nil.
func (c *client) console(method, path string, body, out any) error {
	return c.do(method, c.root, path, body, out)
}

// classic GETs a /api/s/<site>/... path and unwraps its {"meta", "data"}
// envelope.
func (c *client) classic(path string, out any) error {
	return c.classicDo(http.MethodGet, path, nil, out)
}

// classicDo calls a /api/s/<site>/... path with any method, sending body as
// JSON when it isn't nil, and unwraps the reply's envelope.
func (c *client) classicDo(method, path string, body, out any) error {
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

func (c *client) do(method, base, path string, body, out any) error {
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

// siteID returns UNIFI_SITE_ID, or the first site on the console.
func (c *client) siteID() (string, error) {
	if err := c.loadSite(); err != nil {
		return "", err
	}
	return c.site, nil
}

// siteName returns the site's short name ("default" on most consoles), which
// the console's own API uses in its paths instead of the UUID.
func (c *client) siteName() (string, error) {
	if err := c.loadSite(); err != nil {
		return "", err
	}
	return c.siteRef, nil
}

func (c *client) loadSite() error {
	if c.site != "" && c.siteRef != "" {
		return nil
	}
	var page struct {
		Data []struct {
			ID  string `json:"id"`
			Ref string `json:"internalReference"`
		} `json:"data"`
	}
	if err := c.get("/v1/sites?limit=200", &page); err != nil {
		return err
	}
	for _, s := range page.Data {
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
	return fmt.Errorf("UNIFI_SITE_ID %s is not on the console", c.site)
}

// loadDotEnv sets KEY=VALUE lines from path into the environment. A missing
// file is fine, and variables already set in the environment win.
func loadDotEnv(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
	return sc.Err()
}
