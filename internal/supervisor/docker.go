package supervisor

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// dockerCommand builds the project's image and returns the `docker run` command
// line. The container is published only on 127.0.0.1 (invariant #1) and is
// given PORT so a contract-aware image binds the right port; for images with a
// fixed EXPOSE we map that container port to the loopback port instead. `exec`
// replaces the shell so signals reach docker directly, and --rm cleans up.
func (p *process) dockerCommand() (string, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return "", fmt.Errorf("Dockerfile detected but docker is not installed")
	}
	img := "perch-" + p.name + ":latest"

	lw, err := newLogWriter(p.name)
	if err != nil {
		return "", err
	}
	defer lw.Close()
	build := exec.Command("docker", "build", "-t", img, p.spec.Dir)
	build.Stdout = lw
	build.Stderr = lw
	if err := build.Run(); err != nil {
		return "", fmt.Errorf("docker build: %w", err)
	}

	cport := p.port
	if exposed := dockerfileExpose(p.spec.Dir); exposed != 0 {
		cport = exposed
	}
	return fmt.Sprintf(
		"exec docker run --rm --name perch-%s -e PORT=%d -p 127.0.0.1:%d:%d %s",
		p.name, p.port, p.port, cport, img,
	), nil
}

// dockerfileExpose returns the first EXPOSE port declared in the Dockerfile, or
// 0 if none (in which case the app is expected to honour $PORT).
func dockerfileExpose(dir string) int {
	f, err := os.Open(filepath.Join(dir, "Dockerfile"))
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && strings.EqualFold(fields[0], "EXPOSE") {
			// EXPOSE may be "8080" or "8080/tcp".
			port := strings.SplitN(fields[1], "/", 2)[0]
			if n, err := strconv.Atoi(port); err == nil {
				return n
			}
		}
	}
	return 0
}
