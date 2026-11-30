package unifi

import (
	"cmp"
	"net/http"
	"time"
)

// Activity is an entry in the admin log (Settings > System Log > Admin
// Activity in the UniFi app): a change, or with Key ADMIN_ACCESS, a login.
type Activity struct {
	Timestamp int64  `json:"timestamp"` // Unix milliseconds
	Key       string `json:"key"`
	IP        string `json:"ip"`
	Operation string `json:"operation"`
	Admin     struct {
		Name string `json:"name"`
	} `json:"admin"`
	Meta struct {
		Section string `json:"section"`
		Name    string `json:"display_property_value"`
	} `json:"meta"`
	Updates []Update `json:"updates"`
}

func (e Activity) Time() time.Time { return time.UnixMilli(e.Timestamp) }

func (e Activity) Login() bool { return e.Key == "ADMIN_ACCESS" }

// Action is what was done, e.g. UPDATE, or LOGIN.
func (e Activity) Action() string {
	if e.Login() {
		return "LOGIN"
	}
	return cmp.Or(e.Operation, e.Key)
}

// Update is one field an Activity changed.
type Update struct {
	Path    string `json:"property_path"`
	Old     any    `json:"old_value"`
	New     any    `json:"new_value"`
	OldName string `json:"old_value_reference_name"`
	NewName string `json:"new_value_reference_name"`
	Hidden  bool   `json:"hide_value"`
}

// AdminActivity reads the admin log between two times, one page at a time.
// It uses the console's own API.
func (c *Client) AdminActivity(from, to time.Time) ([]Activity, error) {
	site, err := c.siteName()
	if err != nil {
		return nil, err
	}
	var all []Activity
	for pageNumber := 0; ; pageNumber++ {
		var page struct {
			Data  []Activity `json:"data"`
			Pages int        `json:"total_page_count"`
		}
		body := map[string]any{
			"timestampFrom": from.UnixMilli(),
			"timestampTo":   to.UnixMilli(),
			"pageNumber":    pageNumber,
			"pageSize":      100,
		}
		if err := c.console(http.MethodPost, "/v2/api/site/"+site+"/system-log/admin-activity", body, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)
		if pageNumber+1 >= page.Pages || len(page.Data) == 0 {
			return all, nil
		}
	}
}
