package tailnet

import "testing"

func TestParseStatus(t *testing.T) {
	js := []byte(`{
		"BackendState": "Running",
		"MagicDNSSuffix": "taild4b1e9.ts.net",
		"Self": {"DNSName": "rafemac.taild4b1e9.ts.net."}
	}`)
	s, err := parseStatus(js)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Up || s.Suffix != "taild4b1e9.ts.net" || s.SelfDNS != "rafemac.taild4b1e9.ts.net" {
		t.Fatalf("unexpected status: %+v", s)
	}
}

func TestParseStatusDown(t *testing.T) {
	s, _ := parseStatus([]byte(`{"BackendState":"Stopped","Self":{}}`))
	if s.Up {
		t.Fatal("stopped backend should not be Up")
	}
}

func TestParseWhois(t *testing.T) {
	js := []byte(`{
		"Node": {"Name": "rafemac.taild4b1e9.ts.net."},
		"UserProfile": {"LoginName": "you@gmail.com", "DisplayName": "You"}
	}`)
	id, err := parseWhois(js)
	if err != nil {
		t.Fatal(err)
	}
	if id.LoginName != "you@gmail.com" || id.DisplayName != "You" || id.NodeName != "rafemac.taild4b1e9.ts.net" {
		t.Fatalf("unexpected identity: %+v", id)
	}
}

func TestParseWhoisNoUser(t *testing.T) {
	if _, err := parseWhois([]byte(`{"Node":{"Name":"x."}}`)); err == nil {
		t.Fatal("expected error when no tailnet user present")
	}
}
