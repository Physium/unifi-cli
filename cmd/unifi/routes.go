package main

import (
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/physium/unifi-cli/internal/unifi"
)

// routeAddCmd adds a policy-based route that sends traffic for some addresses
// through a VPN client, or makes the one with that name match.
func routeAddCmd(c *unifi.Client, args []string) error {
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

	nets, err := c.Networks()
	if err != nil {
		return err
	}
	vpn, found := findNetwork(nets, *via, unifi.Network.VPNClient)
	if !found {
		return fmt.Errorf("no VPN client named %q; unifi vpn lists them", *via)
	}
	source, found := findNetwork(nets, *from, func(n unifi.Network) bool { return !n.VPNClient() && !n.WAN() })
	if !found {
		return fmt.Errorf("no network named %q; unifi zones lists them", *from)
	}
	body, err := unifi.RouteSpec{
		Name:        name,
		Addresses:   rest[1:],
		VPNClientID: vpn.ID,
		FromID:      source.ID,
		KillSwitch:  *killSwitch,
	}.Body()
	if err != nil {
		return err
	}
	ks := "off"
	if *killSwitch {
		ks = "on"
	}
	summary := fmt.Sprintf("%s from %s through %s, kill switch %s", strings.Join(rest[1:], ", "), source.Name, vpn.Name, ks)

	routes, err := c.Routes()
	if err != nil {
		return err
	}
	var steps []step
	i := slices.IndexFunc(routes, func(r unifi.Route) bool { return strings.EqualFold(r.Description, name) })
	if i < 0 {
		steps = append(steps, step{
			say: fmt.Sprintf("+ add route %q: %s", name, summary),
			run: func() error { return c.CreateRoute(body) },
		})
	} else if diff := routes[i].Differences(body); len(diff) > 0 {
		id := routes[i].ID
		steps = append(steps, step{
			say: fmt.Sprintf("~ update route %q (%s): %s", name, strings.Join(diff, ", "), summary),
			run: func() error { return c.UpdateRoute(id, body) },
		})
	}
	return applySteps(steps, *apply)
}

func routeRmCmd(c *unifi.Client, args []string) error {
	fs := flag.NewFlagSet("routes rm", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "make the change")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: unifi routes rm <name> [-apply]")
	}
	routes, err := c.Routes()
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
			run: func() error { return c.DeleteRoute(r.ID) },
		})
	}
	if len(steps) == 0 {
		return fmt.Errorf("no route named %q", rest[0])
	}
	return applySteps(steps, *apply)
}
