// Command unifi reads the settings of the UniFi Network app on a UniFi OS
// console, and changes DNS records, firewall policies, VPN clients and
// policy-based routes, only with -apply. It reads its settings from a .env
// file in the folder it runs in, so the API key never has to be pasted
// anywhere.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/physium/unifi-cli/internal/unifi"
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
	c, err := clientFromEnv()
	if err != nil {
		return err
	}

	switch args[0] {
	case "info":
		return infoCmd(c)
	case "sites":
		return sitesCmd(c)
	case "devices":
		return devicesCmd(c)
	case "clients":
		return clientsCmd(c)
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
	case "get":
		if len(args) != 2 {
			return errors.New("usage: unifi get <path>")
		}
		return getCmd(c, args[1])
	case "raw":
		if len(args) != 2 {
			return errors.New("usage: unifi raw <path>")
		}
		return rawCmd(c, args[1])
	}
	return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
}

func clientFromEnv() (*unifi.Client, error) {
	cfg := unifi.Config{
		APIKey:    os.Getenv("UNIFI_API_KEY"),
		Host:      os.Getenv("UNIFI_HOST"),
		ConsoleID: os.Getenv("UNIFI_CONSOLE_ID"),
		Insecure:  os.Getenv("UNIFI_INSECURE") == "true",
		SiteID:    os.Getenv("UNIFI_SITE_ID"),
	}
	switch {
	case cfg.APIKey == "":
		return nil, errors.New("UNIFI_API_KEY is not set; copy .env.example to .env and fill it in")
	case cfg.Host == "" && cfg.ConsoleID == "":
		return nil, errors.New("set UNIFI_HOST (local console) or UNIFI_CONSOLE_ID (cloud) in .env")
	}
	return unifi.New(cfg)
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

func table(headers ...string) *tabwriter.Writer {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, strings.Join(headers, "\t"))
	return w
}
