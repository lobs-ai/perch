package config

// URLFor returns an app's primary HTTPS URL for a given reach. The tailnet
// host depends on the tailnet name (resolved in M6); until then it uses the
// app label under the tailnet TLD as a best-effort placeholder.
func URLFor(name, reach string) string {
	switch reach {
	case "public":
		return "https://" + name + "." + PublicDomain
	case "tailnet":
		return "https://" + name + "." + TailnetTLD
	default: // private
		return "https://" + name + "." + PrivateTLD
	}
}

// HostFor returns just the host (no scheme) for a reach.
func HostFor(name, reach string) string {
	switch reach {
	case "public":
		return name + "." + PublicDomain
	case "tailnet":
		return name + "." + TailnetTLD
	default:
		return name + "." + PrivateTLD
	}
}
