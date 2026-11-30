package unifi

import (
	"encoding/json"
	"slices"
)

// policyFieldsSetByConsole are set by the console, not by a policy file.
var policyFieldsSetByConsole = []string{"id", "index", "metadata", "reportFlowEnabled"}

// Differences lists the top-level fields where the policy doesn't match a
// wanted body, such as FilePolicy.Body makes. A field the policy has but the
// body leaves out must be empty, so a filter added in the UniFi app shows up
// as a difference.
func (p Policy) Differences(want map[string]any) []string {
	diff := changedFields(want, p.raw)
	for k, v := range p.raw {
		if _, ok := want[k]; !ok && !slices.Contains(policyFieldsSetByConsole, k) && !empty(v) {
			diff = append(diff, k)
		}
	}
	slices.Sort(diff)
	return diff
}

// Differences lists the top-level fields where the route doesn't match a
// wanted body, such as RouteSpec.Body makes. Fields the body leaves out are
// ignored.
func (r Route) Differences(want map[string]any) []string {
	diff := changedFields(want, r.raw)
	slices.Sort(diff)
	return diff
}

// changedFields lists the top-level fields of want that have doesn't match.
func changedFields(want, have map[string]any) []string {
	var diff []string
	for k, v := range normalize(want) {
		if !same(v, have[k]) {
			diff = append(diff, k)
		}
	}
	return diff
}

func same(want, have any) bool {
	switch w := want.(type) {
	case map[string]any:
		h, ok := have.(map[string]any)
		if !ok {
			return false
		}
		for k, v := range w {
			if !same(v, h[k]) {
				return false
			}
		}
		for k, v := range h {
			if _, ok := w[k]; !ok && !empty(v) {
				return false
			}
		}
		return true
	case []any:
		// Lists are sets here (states, addresses, ports), so order doesn't matter.
		h, ok := have.([]any)
		if !ok || len(h) != len(w) {
			return false
		}
		for _, wv := range w {
			if !slices.ContainsFunc(h, func(hv any) bool { return same(wv, hv) }) {
				return false
			}
		}
		return true
	case nil:
		return empty(have)
	default:
		return want == have
	}
}

func empty(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case bool:
		return !v
	case string:
		return v == ""
	case float64:
		return v == 0
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// normalize round-trips v through JSON, so it compares like a decoded reply.
func normalize(v any) map[string]any {
	b, _ := json.Marshal(v)
	var m map[string]any
	json.Unmarshal(b, &m)
	return m
}
