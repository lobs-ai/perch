package cli

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/rafe/perch/internal/api"
)

func init() {
	register(&command{
		name:    "i",
		summary: "interactive menu — pick an app and act on it (no flags to memorise)",
		usage:   "i",
		run:     cmdInteractive,
	})
}

// cmdInteractive runs a small line-based menu over the daemon. It's the friendly
// front door: list apps, drill into one, and run the same actions the flag-based
// commands expose — without remembering any of them.
func cmdInteractive(args []string) error {
	if !isInteractive() {
		return fmt.Errorf("interactive mode needs a terminal (try `perch ls`, or `perch help`)")
	}
	c := client()
	h, err := c.Health()
	if err != nil {
		fmt.Println("perchd is down. Start it with:  bin/perch start")
		return errSilent
	}
	fmt.Printf("\n🪺  perch — connected (v%s · %d apps · %d running · caddy %s)\n", h.Version, h.Apps, h.Running, h.Caddy)
	fmt.Println("   Tip: the web dashboard is at " + dashboardURL(h.HTTPSPort))

	for {
		apps, err := c.Apps()
		if err != nil {
			fmt.Println("error listing apps:", err)
			return errSilent
		}
		fmt.Println()
		if len(apps) == 0 {
			fmt.Println("No apps registered yet.")
		} else {
			fmt.Println("Apps:")
			for i, a := range apps {
				fmt.Printf("  %2d) %-20s %-8s %-12s %s\n", i+1, a.Name, a.Reach, statusGlyph(a), a.URL)
			}
		}
		fmt.Println("\nChoose an app by number, or:  [n]ew  [d]octor  [s]ecrets  [r]efresh  [q]uit")
		in := ask("> ")
		switch strings.ToLower(in) {
		case "", "r":
			continue
		case "q", "quit", "exit":
			fmt.Println("bye 👋")
			return nil
		case "n", "new":
			interactiveNew(c)
		case "d", "doctor":
			runDoctorReport(c)
		case "s", "secrets":
			interactiveSecrets(c)
		default:
			n, err := strconv.Atoi(in)
			if err != nil || n < 1 || n > len(apps) {
				fmt.Println("didn't catch that.")
				continue
			}
			appMenu(c, apps[n-1].Name)
		}
	}
}

// appMenu drills into a single app.
func appMenu(c *api.Client, name string) {
	for {
		a, err := c.App(name)
		if err != nil {
			fmt.Println("error:", err)
			return
		}
		fmt.Printf("\n── %s ──────────────────────────────\n", a.Name)
		fmt.Printf("  url     %s\n", a.URL)
		fmt.Printf("  policy  reach=%s  access=%s%s\n", a.Reach, a.Access, reauthSuffix(a))
		if len(a.Allow) > 0 {
			fmt.Printf("  allow   %s\n", strings.Join(a.Allow, ", "))
		}
		fmt.Printf("  status  %s", statusGlyph(*a))
		if a.Port != 0 {
			fmt.Printf("  (port %d)", a.Port)
		}
		fmt.Println()

		running := a.Status == "ready" || a.Status == "starting" || a.Status == "unhealthy"
		toggle := "[u]p"
		if running {
			toggle = "[s]top"
		}
		fmt.Printf("\nActions:  [o]pen  [l]ogs  [R]estart  %s  [p]ublish  [v] make private\n", toggle)
		fmt.Println("          [a]ccess  [w] share with…  [t]okens  [x] delete  [b]ack")
		switch strings.ToLower(ask("> ")) {
		case "b", "":
			return
		case "o", "open":
			if err := openURL(a.URL); err != nil {
				fmt.Println(a.URL)
			} else {
				fmt.Println("opening", a.URL)
			}
		case "l", "logs":
			showLogs(c, name)
		case "r", "restart":
			act(c, name, "restart")
		case "s", "stop":
			if running {
				act(c, name, "down")
			} else {
				act(c, name, "up")
			}
		case "u", "up":
			act(c, name, "up")
		case "p", "publish":
			reach := "public"
			patchInteractive(c, name, api.PolicyPatch{Reach: &reach})
		case "v", "private":
			reach := "private"
			patchInteractive(c, name, api.PolicyPatch{Reach: &reach})
		case "a", "access":
			if i := choose("Access:", []string{"me", "allowlist", "tailnet", "service-token", "open"}); i >= 0 {
				access := []string{"me", "allowlist", "tailnet", "service-token", "open"}[i]
				patchInteractive(c, name, api.PolicyPatch{Access: &access})
			}
		case "w", "share":
			emails := splitEmails(ask("emails (comma-separated): "))
			if len(emails) == 0 {
				fmt.Println("no emails given.")
				continue
			}
			access := "allowlist"
			patchInteractive(c, name, api.PolicyPatch{Access: &access, AddAllow: emails})
		case "t", "tokens":
			tokenMenu(c, name)
		case "x", "delete":
			if confirm(fmt.Sprintf("Remove %s (stop + unregister)?", name)) {
				if err := c.DeleteApp(name); err != nil {
					fmt.Println("error:", err)
				} else {
					fmt.Println("removed", name)
					return
				}
			}
		default:
			fmt.Println("didn't catch that.")
		}
	}
}

func tokenMenu(c *api.Client, name string) {
	for {
		toks, err := c.ListTokens(name)
		if err != nil {
			fmt.Println("error:", err)
			return
		}
		fmt.Printf("\nTokens for %s:\n", name)
		if len(toks) == 0 {
			fmt.Println("  (none)")
		}
		for i, t := range toks {
			status := "active"
			if t.Revoked {
				status = "revoked"
			}
			label := t.Label
			if label == "" {
				label = "-"
			}
			fmt.Printf("  %2d) %s  %-12s %s\n", i+1, t.ID, label, status)
		}
		fmt.Println("\n[i]ssue  number to revoke  [b]ack")
		in := ask("> ")
		switch strings.ToLower(in) {
		case "b", "":
			return
		case "i", "issue":
			label := ask("label (optional): ")
			t, err := c.IssueToken(name, label)
			if err != nil {
				fmt.Println("error:", err)
				continue
			}
			fmt.Printf("\n  %s\n\n", t.Secret)
			fmt.Println("  ^ shown once. Use:  curl -H 'Authorization: Bearer <token>' " + "<app-url>")
		default:
			n, err := strconv.Atoi(in)
			if err != nil || n < 1 || n > len(toks) {
				fmt.Println("didn't catch that.")
				continue
			}
			if confirm("revoke " + toks[n-1].ID + "?") {
				if err := c.RevokeToken(name, toks[n-1].ID); err != nil {
					fmt.Println("error:", err)
				} else {
					fmt.Println("revoked")
				}
			}
		}
	}
}

func interactiveSecrets(c *api.Client) {
	for {
		refs, err := c.Secrets()
		if err != nil {
			fmt.Println("error:", err)
			return
		}
		fmt.Println("\nSecrets (names only):")
		if len(refs) == 0 {
			fmt.Println("  (none)")
		}
		for _, r := range refs {
			fmt.Printf("  %s / %s\n", r.Scope, r.Key)
		}
		fmt.Println("\n[s]et  [r]emove  [b]ack")
		switch strings.ToLower(ask("> ")) {
		case "b", "":
			return
		case "s", "set":
			scope := askDefault("scope", "global")
			key := ask("key: ")
			if key == "" {
				continue
			}
			val := ask("value: ")
			if err := c.SetSecret(scope, key, val); err != nil {
				fmt.Println("error:", err)
			} else {
				fmt.Printf("set %s in %s\n", key, scope)
			}
		case "r", "remove":
			scope := askDefault("scope", "global")
			key := ask("key: ")
			if key == "" {
				continue
			}
			if err := c.DelSecret(scope, key); err != nil {
				fmt.Println("error:", err)
			} else {
				fmt.Printf("removed %s from %s\n", key, scope)
			}
		}
	}
}

// interactiveNew scaffolds a project, prompting for name + template.
func interactiveNew(c *api.Client) {
	name := ask("project name: ")
	if name == "" {
		fmt.Println("cancelled.")
		return
	}
	tmpl := pickTemplate("node")
	// Reuse the same path the `new` command takes.
	if err := cmdNew([]string{name, "--template", tmpl}); err != nil {
		fmt.Println("error:", err)
	}
}

// --- shared helpers --------------------------------------------------------

func act(c *api.Client, name, action string) {
	a, err := c.AppAction(name, action)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Printf("%s: %s → %s\n", name, action, a.Status)
}

func patchInteractive(c *api.Client, name string, p api.PolicyPatch) {
	a, err := c.PatchPolicy(name, p)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Printf("%s  →  %s  (reach=%s access=%s)\n", a.Name, a.URL, a.Reach, a.Access)
}

func showLogs(c *api.Client, name string) {
	rc, err := c.Logs(name, false)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	defer rc.Close()
	fmt.Println("── logs ──")
	io.Copy(os.Stdout, io.LimitReader(rc, 1<<20))
	fmt.Println("── end ── (follow with `perch logs -f " + name + "`)")
}

func runDoctorReport(c *api.Client) {
	rep, err := c.Doctor()
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println()
	failed := 0
	for _, ck := range rep.Checks {
		mark := "✅"
		if !ck.OK {
			mark = "❌"
			failed++
		}
		fmt.Printf("  %s  %-16s %s\n", mark, ck.Name, ck.Detail)
	}
	if failed > 0 {
		fmt.Printf("\n%d check(s) need attention:\n", failed)
		for _, ck := range rep.Checks {
			if !ck.OK && ck.Fix != "" {
				fmt.Printf("  • %s:\n      %s\n", ck.Name, ck.Fix)
			}
		}
	} else {
		fmt.Println("\nall checks passed.")
	}
}

func reauthSuffix(a *api.App) string {
	if a.Reauth != "" {
		return "  reauth=" + a.Reauth
	}
	return ""
}

func splitEmails(s string) []string {
	var out []string
	for _, e := range strings.Split(s, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}
