package cli

import "fmt"

func init() {
	register(&command{
		name:    "status",
		summary: "show daemon + app summary",
		usage:   "status",
		run:     cmdStatus,
	})
}

func cmdStatus(args []string) error {
	h, err := client().Health()
	if err != nil {
		// Down is a normal state; print cleanly and exit non-zero so scripts
		// (bin/perch) can detect readiness.
		fmt.Println("perchd: down")
		return errSilent
	}
	caddy := h.Caddy
	fmt.Printf("perchd up — %d apps, %d running, caddy %s (v%s, up %s, pid %d)\n",
		h.Apps, h.Running, caddy, h.Version, h.Uptime, h.PID)
	fmt.Printf("dashboard: %s\n", dashboardURL(h.HTTPSPort))
	return nil
}
