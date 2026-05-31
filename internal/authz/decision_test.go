package authz

import "testing"

const owner = "me@example.com"

func TestLoopbackTrustPrivateMe(t *testing.T) {
	d, id := Decide(Request{Access: "me", Owner: owner, Reach: "private", FromLoopback: true})
	if d != Allow {
		t.Fatalf("private+me from loopback should allow, got %v", d)
	}
	if id.Email != owner || id.Via != ViaLoopback {
		t.Fatalf("expected owner via loopback, got %+v", id)
	}
}

func TestPrivateMeFromNonLoopbackDeniesWithoutOIDC(t *testing.T) {
	// A LAN client resolving the private host must not get owner trust.
	d, _ := Decide(Request{Access: "me", Owner: owner, Reach: "private", FromLoopback: false})
	if d != Deny {
		t.Fatalf("non-loopback private+me without OIDC should deny, got %v", d)
	}
}

func TestMeOverOIDC(t *testing.T) {
	base := Request{Access: "me", Owner: owner, Reach: "public", OIDCConfigured: true}

	// Unauthenticated → challenge (redirect to login).
	if d, _ := Decide(base); d != Challenge {
		t.Fatalf("unauth should challenge, got %v", d)
	}
	// Authenticated as owner → allow.
	r := base
	r.Authenticated, r.VerifiedEmail = true, owner
	if d, id := Decide(r); d != Allow || id.Via != ViaOIDC || id.Email != owner {
		t.Fatalf("owner should allow via oidc, got %v %+v", d, id)
	}
	// Authenticated as someone else → deny (403).
	r.VerifiedEmail = "intruder@evil.com"
	if d, _ := Decide(r); d != Deny {
		t.Fatalf("non-owner should deny, got %v", d)
	}
}

func TestAllowlist(t *testing.T) {
	base := Request{
		Access: "allowlist", Owner: owner, Reach: "public", OIDCConfigured: true,
		Allow: []string{"amy@example.com", "bob@example.com"}, Authenticated: true,
	}
	r := base
	r.VerifiedEmail = "AMY@example.com" // case-insensitive
	if d, _ := Decide(r); d != Allow {
		t.Fatalf("allowlisted email should allow, got %v", d)
	}
	r.VerifiedEmail = "carol@example.com"
	if d, _ := Decide(r); d != Deny {
		t.Fatalf("non-allowlisted email should deny, got %v", d)
	}
}

func TestServiceToken(t *testing.T) {
	base := Request{Access: "service-token", Owner: owner, Reach: "public"}

	// No bearer → deny.
	if d, _ := Decide(base); d != Deny {
		t.Fatalf("service-token without bearer should deny, got %v", d)
	}
	// Valid bearer → allow via token.
	r := base
	r.BearerValid = true
	if d, id := Decide(r); d != Allow || id.Via != ViaToken {
		t.Fatalf("valid bearer should allow via token, got %v %+v", d, id)
	}
}

// A valid token also authenticates a `me` app (machine access to your own app).
func TestTokenWorksOnMeApp(t *testing.T) {
	d, id := Decide(Request{Access: "me", Owner: owner, Reach: "public", OIDCConfigured: true, BearerValid: true})
	if d != Allow || id.Via != ViaToken {
		t.Fatalf("valid bearer on me app should allow via token, got %v %+v", d, id)
	}
}

func TestTailnetAccess(t *testing.T) {
	// A resolved tailnet user (whois succeeded → Authenticated) is allowed, with
	// via=tailnet, no OIDC.
	r := Request{
		Access: "tailnet", Reach: "tailnet",
		Authenticated: true, VerifiedEmail: "peer@example.com", VerifiedVia: ViaTailnet,
	}
	if d, id := Decide(r); d != Allow || id.Via != ViaTailnet || id.Email != "peer@example.com" {
		t.Fatalf("tailnet user should allow via tailnet, got %v %+v", d, id)
	}
	// A non-tailnet connection (whois failed → not authenticated, no OIDC) is denied.
	r.Authenticated, r.VerifiedEmail = false, ""
	if d, _ := Decide(r); d != Deny {
		t.Fatalf("non-tailnet host should be denied, got %v", d)
	}
}

func TestTailnetMeEnforcesOwner(t *testing.T) {
	// access=me over tailnet uses the whois-verified email.
	base := Request{Access: "me", Owner: owner, Reach: "tailnet", Authenticated: true, VerifiedVia: ViaTailnet}
	r := base
	r.VerifiedEmail = owner
	if d, id := Decide(r); d != Allow || id.Via != ViaTailnet {
		t.Fatalf("owner over tailnet should allow via tailnet, got %v %+v", d, id)
	}
	r.VerifiedEmail = "other@example.com"
	if d, _ := Decide(r); d != Deny {
		t.Fatalf("non-owner over tailnet should deny, got %v", d)
	}
}

func TestOpenAccess(t *testing.T) {
	d, id := Decide(Request{Access: "open", Reach: "public"})
	if d != Allow || id.Via != ViaOpen {
		t.Fatalf("open access should allow anonymously, got %v %+v", d, id)
	}
}

func TestOpenPathsBypass(t *testing.T) {
	r := Request{
		Access: "me", Owner: owner, Reach: "public", OIDCConfigured: true,
		OpenPaths: []string{"/health", "/public/*"},
		Path:      "/health",
	}
	if d, id := Decide(r); d != Allow || id.Via != ViaOpen {
		t.Fatalf("open path should bypass auth, got %v %+v", d, id)
	}
	r.Path = "/public/style.css"
	if d, _ := Decide(r); d != Allow {
		t.Fatalf("glob open path should bypass, got %v", d)
	}
	// A non-exempt path still requires auth.
	r.Path = "/private"
	if d, _ := Decide(r); d != Challenge {
		t.Fatalf("non-exempt path should challenge, got %v", d)
	}
}

// The decision never trusts a client-asserted email: identity only ever comes
// from VerifiedEmail (set by the caller from oauth2-proxy), never from request
// inputs. This test documents that invariant at the decision layer.
func TestNoIdentityWithoutVerification(t *testing.T) {
	// Authenticated=false but VerifiedEmail set (as if spoofed) → still challenge,
	// because the gate keys off Authenticated, not a bare email.
	r := Request{Access: "me", Owner: owner, Reach: "public", OIDCConfigured: true, VerifiedEmail: owner}
	if d, _ := Decide(r); d != Challenge {
		t.Fatalf("email without Authenticated should not grant access, got %v", d)
	}
}
