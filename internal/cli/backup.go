package cli

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/rafe/perch/internal/config"
)

func init() {
	register(&command{
		name:    "backup",
		summary: "archive the registry, secrets and keys to a .tgz",
		usage:   "backup [file.tgz]",
		run:     cmdBackup,
	})
	register(&command{
		name:    "restore",
		summary: "restore state from a backup (stop the daemon first)",
		usage:   "restore <file.tgz>",
		run:     cmdRestore,
	})
}

// backupPaths are the state files/dirs under $PERCH_HOME worth preserving. The
// SQLite WAL/SHM are included so an in-flight write is captured.
var backupPaths = []string{
	"registry.db", "registry.db-wal", "registry.db-shm",
	"age.key", "secrets", "certs",
}

func cmdBackup(args []string) error {
	out := "perch-backup.tgz"
	if len(args) == 1 {
		out = args[0]
	} else if len(args) > 1 {
		return fmt.Errorf("usage: perch backup [file.tgz]")
	}
	home := config.Home()
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()

	var n int
	for _, rel := range backupPaths {
		abs := filepath.Join(home, rel)
		if _, err := os.Stat(abs); err != nil {
			continue // skip what isn't present
		}
		err := filepath.Walk(abs, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() {
				return nil
			}
			rp, err := filepath.Rel(home, p)
			if err != nil {
				return err
			}
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = rp
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			src, err := os.Open(p)
			if err != nil {
				return err
			}
			defer src.Close()
			_, err = io.Copy(tw, src)
			n++
			return err
		})
		if err != nil {
			return err
		}
	}
	fmt.Printf("backed up %d files to %s\n", n, out)
	return nil
}

func cmdRestore(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: perch restore <file.tgz>")
	}
	home := config.Home()
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	var n int
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		// Refuse path traversal: the entry must stay within $PERCH_HOME.
		clean := filepath.Clean(hdr.Name)
		if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			return fmt.Errorf("unsafe path in archive: %q", hdr.Name)
		}
		dest := filepath.Join(home, clean)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return err
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode))
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, tr); err != nil {
			out.Close()
			return err
		}
		out.Close()
		n++
	}
	fmt.Printf("restored %d files into %s\n", n, home)
	fmt.Println("run `bin/perch restart` to load the restored state")
	return nil
}
