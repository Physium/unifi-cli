package main

// Commands that change VPN clients and policy-based routes. The official API
// has neither, so unlike write.go these use the console's own API, which a
// UniFi update can change. Like the others, they print what they'd do, make
// the change only with -apply, and change nothing on a second run.

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// stdin is where `vpn add -f -` reads the config file from.
var stdin io.Reader = os.Stdin

// network is an entry in the console's network list: a LAN, a WAN or a VPN
// client.
type network struct {
	ID      string `json:"_id"`
	Name    string `json:"name"`
	Purpose string `json:"purpose"` // e.g. corporate, wan, vpn-client
	Enabled bool   `json:"enabled"`
	// A WireGuard VPN client's uploaded config file, private key included.
	File     string `json:"wireguard_client_configuration_file"`
	Filename string `json:"wireguard_client_configuration_filename"`
}

func (c *client) networks() ([]network, error) {
	site, err := c.siteName()
	if err != nil {
		return nil, err
	}
	var nets []network
	err = c.classic("/api/s/"+site+"/rest/networkconf", &nets)
	return nets, err
}

// wgFile is what a plan may show of a WireGuard config file. The private key
// is only compared, never printed.
type wgFile struct {
	privateKey, address, endpoint string
}

// parseWGFile checks a WireGuard config file has what UniFi needs.
func parseWGFile(text string) (wgFile, error) {
	var f wgFile
	var section, dns, publicKey string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch section + k {
		case "[interface]privatekey":
			f.privateKey = v
		case "[interface]address":
			f.address = v
		case "[interface]dns":
			dns = v
		case "[peer]publickey":
			publicKey = v
		case "[peer]endpoint":
			f.endpoint = v
		}
	}
	switch {
	case f.privateKey == "" || f.address == "":
		return f, errors.New("the config file needs an [Interface] with a PrivateKey and an Address")
	case dns == "":
		// UniFi refuses a file without one.
		return f, errors.New("the config file needs a DNS line in its [Interface]")
	case publicKey == "" || f.endpoint == "":
		return f, errors.New("the config file needs a [Peer] with a PublicKey and an Endpoint")
	}
	return f, nil
}

func readConfigFile(path string) (string, error) {
	if path == "-" {
		b, err := io.ReadAll(stdin)
		return string(b), err
	}
	b, err := os.ReadFile(path)
	return string(b), err
}

// vpnAddCmd adds a WireGuard VPN client from its config file, or replaces the
// file of the one with that name, e.g. after the key was changed.
func vpnAddCmd(c *client, args []string) error {
	fs := flag.NewFlagSet("vpn add", flag.ContinueOnError)
	file := fs.String("f", "", "the WireGuard config file, or - to read it from stdin")
	filename := fs.String("filename", "", "the config file's name in UniFi; default: the -f file's name")
	apply := fs.Bool("apply", false, "make the change")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 || *file == "" {
		return errors.New("usage: unifi vpn add <name> -f <file|-> [-filename <name.conf>] [-apply]")
	}
	if strings.ContainsAny(*filename, `/\`) {
		return fmt.Errorf("-filename %q: a file name, not a path", *filename)
	}
	if *filename == "" && *file != "-" {
		*filename = filepath.Base(*file)
	}
	name := rest[0]
	text, err := readConfigFile(*file)
	if err != nil {
		return err
	}
	conf, err := parseWGFile(text)
	if err != nil {
		return err
	}

	site, err := c.siteName()
	if err != nil {
		return err
	}
	nets, err := c.networks()
	if err != nil {
		return err
	}
	body := map[string]any{
		"enabled":                             true,
		"wireguard_client_mode":               "file",
		"wireguard_client_configuration_file": text,
	}
	// From stdin with no -filename, an existing client keeps its file's name.
	if *filename != "" {
		body["wireguard_client_configuration_filename"] = *filename
	}

	var steps []step
	switch i := slices.IndexFunc(nets, func(n network) bool { return strings.EqualFold(n.Name, name) }); {
	case i < 0:
		body["name"] = name
		body["purpose"] = "vpn-client"
		body["vpn_type"] = "wireguard-client"
		if *filename == "" {
			body["wireguard_client_configuration_filename"] = strings.ToLower(strings.ReplaceAll(name, " ", "-")) + ".conf"
		}
		steps = append(steps, step{
			say: fmt.Sprintf("+ add WireGuard VPN client %q: address %s, peer %s", name, conf.address, conf.endpoint),
			run: func() error { return c.classicDo(http.MethodPost, "/api/s/"+site+"/rest/networkconf", body, nil) },
		})
	case nets[i].Purpose != "vpn-client":
		return fmt.Errorf("%q is already the name of a %s network", nets[i].Name, nets[i].Purpose)
	case strings.TrimSpace(nets[i].File) != strings.TrimSpace(text) || !nets[i].Enabled ||
		*filename != "" && nets[i].Filename != *filename:
		n := nets[i]
		steps = append(steps, step{
			say: fmt.Sprintf("~ replace VPN client %q's config file: %s", n.Name, fileChanges(n, conf, *filename)),
			run: func() error {
				return c.classicDo(http.MethodPut, "/api/s/"+site+"/rest/networkconf/"+n.ID, body, nil)
			},
		})
	}
	if err := applySteps(steps, *apply); err != nil {
		return err
	}
	if *file == "-" && !*apply && len(steps) > 0 {
		fmt.Fprintln(os.Stderr, "\nnote: if whatever made the file on stdin also gave the other end of the tunnel a new key,\nthe tunnel stays down until this runs with -apply")
	}
	return nil
}

// fileChanges says how a VPN client's new config file differs from its old
// one. filename is the file's new name, or "" to keep the old one.
func fileChanges(n network, conf wgFile, filename string) string {
	old, err := parseWGFile(n.File)
	if n.File == "" || err != nil {
		return "it was set up by hand; now " + conf.address + ", peer " + conf.endpoint
	}
	var s []string
	if filename != "" && filename != n.Filename {
		s = append(s, fmt.Sprintf("file name %q -> %q", n.Filename, filename))
	}
	if old.privateKey != conf.privateKey {
		s = append(s, "new private key")
	}
	if old.address != conf.address {
		s = append(s, "address "+old.address+" -> "+conf.address)
	}
	if old.endpoint != conf.endpoint {
		s = append(s, "peer "+old.endpoint+" -> "+conf.endpoint)
	}
	if !n.Enabled {
		s = append(s, "enabled")
	}
	if len(s) == 0 {
		s = append(s, "other lines changed")
	}
	return strings.Join(s, ", ")
}

// vpnRmCmd removes a VPN client. The console also removes the routes that go
// through it, without saying so, so they're listed as steps of their own.
func vpnRmCmd(c *client, args []string) error {
	fs := flag.NewFlagSet("vpn rm", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "make the change")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: unifi vpn rm <name> [-apply]")
	}
	site, err := c.siteName()
	if err != nil {
		return err
	}
	nets, err := c.networks()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(nets, func(n network) bool {
		return n.Purpose == "vpn-client" && strings.EqualFold(n.Name, rest[0])
	})
	if i < 0 {
		return fmt.Errorf("no VPN client named %q", rest[0])
	}
	n := nets[i]
	routes, err := c.routes()
	if err != nil {
		return err
	}
	var steps []step
	for _, r := range routes {
		if r.NetworkID != n.ID {
			continue
		}
		steps = append(steps, step{
			say: fmt.Sprintf("- remove route %q, which goes through it", r.Description),
			run: func() error {
				return c.console(http.MethodDelete, "/v2/api/site/"+site+"/trafficroutes/"+r.ID, nil, nil)
			},
		})
	}
	steps = append(steps, step{
		say: fmt.Sprintf("- remove VPN client %q", n.Name),
		run: func() error {
			return c.classicDo(http.MethodDelete, "/api/s/"+site+"/rest/networkconf/"+n.ID, nil, nil)
		},
	})
	return applySteps(steps, *apply)
}

// routeAddCmd adds a policy-based route that sends traffic for some addresses
// through a VPN client, or makes the one with that name match.
func routeAddCmd(c *client, args []string) error {
	fs := flag.NewFlagSet("routes add", flag.ContinueOnError)
	via := fs.String("via", "", "the VPN client to send the traffic through")
	from := fs.String("from", "Default", "the network the traffic comes from")
	killSwitch := fs.Bool("kill-switch", false, "block the traffic while the VPN is down, instead of sending it to the internet")
	apply := fs.Bool("apply", false, "make the change")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(rest) < 2 || *via == "" {
		return errors.New("usage: unifi routes add <name> <ip or subnet>... -via <vpn client> [-from Default] [-kill-switch] [-apply]")
	}
	name := rest[0]
	var addrs []any
	for _, a := range rest[1:] {
		s, v6, err := ipOrSubnet(a)
		if err != nil {
			return err
		}
		version := "v4"
		if v6 {
			version = "v6"
		}
		addrs = append(addrs, map[string]any{"ip_or_subnet": s, "ip_version": version, "port_ranges": []any{}, "ports": []any{}})
	}

	site, err := c.siteName()
	if err != nil {
		return err
	}
	nets, err := c.networks()
	if err != nil {
		return err
	}
	vi := slices.IndexFunc(nets, func(n network) bool {
		return n.Purpose == "vpn-client" && strings.EqualFold(n.Name, *via)
	})
	if vi < 0 {
		return fmt.Errorf("no VPN client named %q; unifi vpn lists them", *via)
	}
	fi := slices.IndexFunc(nets, func(n network) bool {
		return n.Purpose != "vpn-client" && n.Purpose != "wan" && strings.EqualFold(n.Name, *from)
	})
	if fi < 0 {
		return fmt.Errorf("no network named %q; unifi zones lists them", *from)
	}
	body := map[string]any{
		"description":         name,
		"enabled":             true,
		"matching_target":     "IP",
		"ip_addresses":        addrs,
		"ip_ranges":           []any{},
		"domains":             []any{},
		"regions":             []any{},
		"kill_switch_enabled": *killSwitch,
		"network_id":          nets[vi].ID,
		"next_hop":            "",
		"target_devices":      []any{map[string]any{"type": "NETWORK", "network_id": nets[fi].ID}},
	}
	ks := "off"
	if *killSwitch {
		ks = "on"
	}
	summary := fmt.Sprintf("%s from %s through %s, kill switch %s", strings.Join(rest[1:], ", "), nets[fi].Name, nets[vi].Name, ks)

	path := "/v2/api/site/" + site + "/trafficroutes"
	var routes []map[string]any
	if err := c.console(http.MethodGet, path, nil, &routes); err != nil {
		return err
	}
	var steps []step
	i := slices.IndexFunc(routes, func(r map[string]any) bool {
		d, _ := r["description"].(string)
		return strings.EqualFold(d, name)
	})
	if i < 0 {
		steps = append(steps, step{
			say: fmt.Sprintf("+ add route %q: %s", name, summary),
			run: func() error { return c.console(http.MethodPost, path, body, nil) },
		})
	} else {
		have := routes[i]
		var diff []string
		for k, v := range normalize(body) {
			if !same(v, have[k]) {
				diff = append(diff, k)
			}
		}
		if len(diff) > 0 {
			slices.Sort(diff)
			id, _ := have["_id"].(string)
			body["_id"] = id
			steps = append(steps, step{
				say: fmt.Sprintf("~ update route %q (%s): %s", name, strings.Join(diff, ", "), summary),
				run: func() error { return c.console(http.MethodPut, path+"/"+id, body, nil) },
			})
		}
	}
	return applySteps(steps, *apply)
}

// ipOrSubnet reads an address like 10.8.0.1 or a subnet like 10.8.0.0/24,
// and says whether it's IPv6.
func ipOrSubnet(s string) (string, bool, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String(), p.Addr().Is6(), nil
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.String(), ip.Is6(), nil
	}
	return "", false, fmt.Errorf("%q is not an IP address or subnet", s)
}

func routeRmCmd(c *client, args []string) error {
	fs := flag.NewFlagSet("routes rm", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "make the change")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: unifi routes rm <name> [-apply]")
	}
	site, err := c.siteName()
	if err != nil {
		return err
	}
	routes, err := c.routes()
	if err != nil {
		return err
	}
	var steps []step
	for _, r := range routes {
		if !strings.EqualFold(r.Description, rest[0]) {
			continue
		}
		steps = append(steps, step{
			say: fmt.Sprintf("- remove route %q", r.Description),
			run: func() error {
				return c.console(http.MethodDelete, "/v2/api/site/"+site+"/trafficroutes/"+r.ID, nil, nil)
			},
		})
	}
	if len(steps) == 0 {
		return fmt.Errorf("no route named %q", rest[0])
	}
	return applySteps(steps, *apply)
}
