package main

import (
	"errors"
	"flag"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/physium/unifi-cli/internal/unifi"
)

// policySyncCmd makes the firewall policies listed in a policy file match on
// the console, first in their zone pair, in file order. It updates or removes
// only the policies it made (they carry unifi.SyncMarker), takes over ones
// made in the UniFi app with a listed name, and leaves everything else alone.
func policySyncCmd(c *unifi.Client, args []string) error {
	fs := flag.NewFlagSet("policies sync", flag.ContinueOnError)
	file := fs.String("f", "policies.json", "the policy file")
	apply := fs.Bool("apply", false, "make the changes")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	wanted, err := unifi.ReadPolicyFile(*file)
	if err != nil {
		return err
	}
	zones, err := c.Zones()
	if err != nil {
		return err
	}
	zoneID := map[string]string{}
	for _, z := range zones {
		zoneID[z.Name] = z.ID
	}
	current, err := c.Policies()
	if err != nil {
		return err
	}
	have := map[string]unifi.Policy{}
	for _, p := range current {
		have[p.Name] = p
	}

	// ids is filled in as policies are created, for the ordering steps.
	ids := map[string]string{}
	var steps []step
	type pair struct{ from, to string }
	var pairs []pair
	names := map[pair][]string{}
	inFile := map[string]bool{}
	for _, w := range wanted {
		body, err := w.Body(zoneID)
		if err != nil {
			return err
		}
		pr := pair{w.From, w.To}
		if names[pr] == nil {
			pairs = append(pairs, pr)
		}
		names[pr] = append(names[pr], w.Name)
		inFile[w.Name] = true

		cur, ok := have[w.Name]
		switch {
		case !ok:
			steps = append(steps, step{
				say: fmt.Sprintf("+ add %q: %s", w.Name, summary(w)),
				run: func() error {
					id, err := c.CreatePolicy(body)
					ids[w.Name] = id
					return err
				},
			})
		case !cur.Mine():
			return fmt.Errorf("%q is the name of a built-in policy; pick another name", w.Name)
		default:
			ids[w.Name] = cur.ID
			diff := cur.Differences(body)
			if len(diff) == 0 {
				continue
			}
			say := fmt.Sprintf("~ update %q: %s", w.Name, strings.Join(diff, ", "))
			if !cur.Managed() {
				say = fmt.Sprintf("~ take over %q (made in the UniFi app) and set it to: %s", w.Name, summary(w))
			}
			steps = append(steps, step{say: say, run: func() error { return c.UpdatePolicy(cur.ID, body) }})
		}
	}

	var leftAlone []string
	for _, p := range current {
		switch {
		case !p.Mine() || inFile[p.Name]:
		case !p.Managed():
			leftAlone = append(leftAlone, p.Name)
		default:
			steps = append(steps, step{
				say: fmt.Sprintf("- remove %q: no longer in %s", p.Name, *file),
				run: func() error { return c.DeletePolicy(p.ID) },
			})
		}
	}

	for _, pr := range pairs {
		from, to := zoneID[pr.from], zoneID[pr.to]
		// reorder works out the zone pair's order with the file's policies first.
		reorder := func() (unifi.PolicyOrder, bool, error) {
			order, err := c.PolicyOrder(from, to)
			if err != nil {
				return order, false, err
			}
			order, changed := unifi.PutFirst(order, idsOf(names[pr], ids))
			return order, changed, nil
		}
		// Before -apply, a policy that doesn't exist yet has no ID, so its
		// place can only be settled once it's created.
		if !slices.ContainsFunc(names[pr], func(n string) bool { return ids[n] == "" }) {
			_, changed, err := reorder()
			if err != nil {
				return err
			}
			if !changed {
				continue
			}
		}
		steps = append(steps, step{
			say: fmt.Sprintf("~ put %s first in %s -> %s", quoteAll(names[pr]), pr.from, pr.to),
			run: func() error {
				order, changed, err := reorder()
				if err != nil || !changed {
					return err
				}
				return c.SetPolicyOrder(from, to, order)
			},
		})
	}

	if err := applySteps(steps, *apply); err != nil {
		return err
	}
	if len(leftAlone) > 0 {
		fmt.Printf("\nleft alone, not in %s: %s\n", *file, quoteAll(leftAlone))
	}
	return nil
}

// summary says what a policy from the file does, in one line.
func summary(p unifi.FilePolicy) string {
	s := fmt.Sprintf("%s %s -> %s", p.Action, p.From, p.To)
	if len(p.Src) > 0 {
		s += " from " + strings.Join(p.Src, ", ")
	}
	if len(p.Dst) > 0 {
		s += " to " + strings.Join(p.Dst, ", ")
	}
	if p.Protocol != "" {
		s += " " + p.Protocol
	}
	if len(p.Ports) > 0 {
		s += " port " + strings.Join(p.Ports, ", ")
	}
	if len(p.States) > 0 {
		s += ", " + strings.ToLower(strings.Join(p.States, "/")) + " connections only"
	}
	return s
}

func idsOf(names []string, ids map[string]string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = ids[n]
	}
	return out
}

func quoteAll(s []string) string {
	q := make([]string, len(s))
	for i, v := range s {
		q[i] = strconv.Quote(v)
	}
	return strings.Join(q, ", ")
}

// policyRmCmd removes a policy you made, by name or ID.
func policyRmCmd(c *unifi.Client, args []string) error {
	fs := flag.NewFlagSet("policies rm", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "make the change")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: unifi policies rm <name or id> [-apply]")
	}
	policies, err := c.Policies()
	if err != nil {
		return err
	}
	var steps []step
	for _, p := range policies {
		if p.ID != rest[0] && p.Name != rest[0] {
			continue
		}
		if !p.Mine() {
			return fmt.Errorf("%q is built in and can't be removed", p.Name)
		}
		steps = append(steps, step{
			say: fmt.Sprintf("- remove policy %q (%s)", p.Name, p.ID),
			run: func() error { return c.DeletePolicy(p.ID) },
		})
	}
	if len(steps) == 0 {
		return fmt.Errorf("no policy named %q", rest[0])
	}
	return applySteps(steps, *apply)
}
