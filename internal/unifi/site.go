package unifi

// Version returns the Network app's version.
func (c *Client) Version() (string, error) {
	var info struct {
		ApplicationVersion string `json:"applicationVersion"`
	}
	err := c.get("/v1/info", &info)
	return info.ApplicationVersion, err
}

type Site struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Ref  string `json:"internalReference"` // the short name, e.g. "default"
}

func (c *Client) Sites() ([]Site, error) {
	var page struct {
		Data []Site `json:"data"`
	}
	err := c.get("/v1/sites?limit=200", &page)
	return page.Data, err
}

// Device is an adopted UniFi device: the gateway, a switch, an access point.
type Device struct {
	Name      string `json:"name"`
	Model     string `json:"model"`
	IPAddress string `json:"ipAddress"`
	State     string `json:"state"`
	Firmware  string `json:"firmwareVersion"`
}

func (c *Client) Devices() ([]Device, error) { return list[Device](c, "devices") }

// ConnectedClient is a device connected to the network, such as a phone.
type ConnectedClient struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	IPAddress  string `json:"ipAddress"`
	MACAddress string `json:"macAddress"`
}

func (c *Client) ConnectedClients() ([]ConnectedClient, error) {
	return list[ConnectedClient](c, "clients")
}
