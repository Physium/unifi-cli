package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/physium/unifi-cli/internal/unifi"
)

// stdin is where `vpn add -f -` reads the config file from.
var stdin io.Reader = os.Stdin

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
func vpnAddCmd(c *unifi.Client, args []string) error {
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
	conf, err := unifi.ParseWireGuardFile(text)
	if err != nil {
		return err
	}

	nets, err := c.Networks()
	if err != nil {
		return err
	}
	n, found := findNetwork(nets, name, nil)
	var steps []step
	switch {
	case !found:
		// From stdin with no -filename, the file is named after the client.
		newName := cmp.Or(*filename, strings.ToLower(strings.ReplaceAll(name, " ", "-"))+".conf")
		steps = append(steps, step{
			say: fmt.Sprintf("+ add WireGuard VPN client %q: address %s, peer %s", name, conf.Address, conf.Endpoint),
			run: func() error { return c.CreateVPNClient(name, text, newName) },
		})
	case !n.VPNClient():
		return fmt.Errorf("%q is already the name of a %s network", n.Name, n.Purpose)
	case strings.TrimSpace(n.File) != strings.TrimSpace(text) || !n.Enabled ||
		*filename != "" && n.Filename != *filename:
		// From stdin with no -filename, an existing client keeps its file's name.
		steps = append(steps, step{
			say: fmt.Sprintf("~ replace VPN client %q's config file: %s", n.Name, fileChanges(n, conf, *filename)),
			run: func() error { return c.UpdateVPNClient(n.ID, text, *filename) },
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

// findNetwork finds the network with that name, ignoring case, among those
// keep accepts; nil keep accepts any.
func findNetwork(nets []unifi.Network, name string, keep func(unifi.Network) bool) (unifi.Network, bool) {
	i := slices.IndexFunc(nets, func(n unifi.Network) bool {
		return strings.EqualFold(n.Name, name) && (keep == nil || keep(n))
	})
	if i < 0 {
		return unifi.Network{}, false
	}
	return nets[i], true
}

// fileChanges says how a VPN client's new config file differs from its old
// one. filename is the file's new name, or "" to keep the old one.
func fileChanges(n unifi.Network, conf unifi.WireGuardFile, filename string) string {
	old, err := unifi.ParseWireGuardFile(n.File)
	if n.File == "" || err != nil {
		return "it was set up by hand; now " + conf.Address + ", peer " + conf.Endpoint
	}
	var s []string
	if filename != "" && filename != n.Filename {
		s = append(s, fmt.Sprintf("file name %q -> %q", n.Filename, filename))
	}
	if old.PrivateKey != conf.PrivateKey {
		s = append(s, "new private key")
	}
	if old.Address != conf.Address {
		s = append(s, "address "+old.Address+" -> "+conf.Address)
	}
	if old.Endpoint != conf.Endpoint {
		s = append(s, "peer "+old.Endpoint+" -> "+conf.Endpoint)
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
func vpnRmCmd(c *unifi.Client, args []string) error {
	fs := flag.NewFlagSet("vpn rm", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "make the change")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: unifi vpn rm <name> [-apply]")
	}
	nets, err := c.Networks()
	if err != nil {
		return err
	}
	n, found := findNetwork(nets, rest[0], unifi.Network.VPNClient)
	if !found {
		return fmt.Errorf("no VPN client named %q", rest[0])
	}
	routes, err := c.Routes()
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
			run: func() error { return c.DeleteRoute(r.ID) },
		})
	}
	steps = append(steps, step{
		say: fmt.Sprintf("- remove VPN client %q", n.Name),
		run: func() error { return c.DeleteNetwork(n.ID) },
	})
	return applySteps(steps, *apply)
}
