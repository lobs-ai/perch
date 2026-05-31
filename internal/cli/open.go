package cli

import (
	"fmt"
	"os/exec"
	"runtime"
)

func init() {
	register(&command{
		name:    "open",
		summary: "open an app's URL in your browser",
		usage:   "open <name>",
		run:     cmdOpen,
	})
}

func cmdOpen(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: perch open <name>")
	}
	app, err := client().App(args[0])
	if err != nil {
		return err
	}
	if err := openURL(app.URL); err != nil {
		// Don't fail hard — print the URL so it's still one click/copy away.
		fmt.Printf("%s\n", app.URL)
		return nil
	}
	fmt.Printf("opening %s\n", app.URL)
	return nil
}

// openURL launches the platform browser opener for url.
func openURL(url string) error {
	var bin string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		bin = "open"
	case "windows":
		bin, args = "rundll32", []string{"url.dll,FileProtocolHandler"}
	default:
		bin = "xdg-open"
	}
	return exec.Command(bin, append(args, url)...).Start()
}
