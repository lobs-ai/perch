package supervisor

import (
	"bytes"
	"io"
	"os"
	"sync"
	"time"

	"github.com/rafe/perch/internal/config"
)

var redaction = []byte("***")

// scrubWriter redacts known secret values from captured output before it is
// persisted. It is best-effort: a secret split across two Write calls can slip
// through, so apps are still expected not to echo their environment. Values
// shorter than 4 bytes are not scrubbed to avoid mangling ordinary log text.
type scrubWriter struct {
	w       io.WriteCloser
	secrets [][]byte
}

// newScrubbingLogWriter wraps the app log writer, redacting the given secret
// values. With no secrets it returns the plain writer unwrapped.
func newScrubbingLogWriter(name string, env map[string]string) (io.WriteCloser, error) {
	lw, err := newLogWriter(name)
	if err != nil {
		return nil, err
	}
	var secrets [][]byte
	for _, v := range env {
		if len(v) >= 4 {
			secrets = append(secrets, []byte(v))
		}
	}
	if len(secrets) == 0 {
		return lw, nil
	}
	return &scrubWriter{w: lw, secrets: secrets}, nil
}

func (s *scrubWriter) Write(p []byte) (int, error) {
	out := p
	replaced := false
	for _, sec := range s.secrets {
		if bytes.Contains(out, sec) {
			if !replaced {
				out = append([]byte(nil), p...) // copy before mutating
				replaced = true
			}
			out = bytes.ReplaceAll(out, sec, redaction)
		}
	}
	if _, err := s.w.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil // report the original length: a full, successful write
}

func (s *scrubWriter) Close() error { return s.w.Close() }

// logWriter appends captured child output to the app's on-disk log. A single
// writer is shared between stdout and stderr, so writes are serialised to keep
// lines from interleaving mid-write.
type logWriter struct {
	mu sync.Mutex
	f  *os.File
}

// newLogWriter opens (creating/appending) the log file for an app.
func newLogWriter(name string) (*logWriter, error) {
	if err := os.MkdirAll(config.LogDir(), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(config.AppLog(name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &logWriter{f: f}, nil
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Write(p)
}

func (w *logWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}

// openLog returns a reader over an app's log. Without follow it streams the
// current file to EOF. With follow it additionally tails appended output until
// the reader is closed (e.g. the client disconnects).
func openLog(name string, follow bool) (io.ReadCloser, error) {
	f, err := os.Open(config.AppLog(name))
	if err != nil {
		if os.IsNotExist(err) {
			// No output yet: hand back an empty (optionally blocking) stream
			// rather than a 404, so `logs -f` on a just-started app works.
			if !follow {
				return io.NopCloser(emptyReader{}), nil
			}
		} else {
			return nil, err
		}
		// follow with no file yet: create it so we can tail.
		f, err = os.OpenFile(config.AppLog(name), os.O_CREATE|os.O_RDONLY, 0o600)
		if err != nil {
			return nil, err
		}
	}
	if !follow {
		return f, nil
	}
	return &tailReader{f: f, closed: make(chan struct{})}, nil
}

type emptyReader struct{}

func (emptyReader) Read([]byte) (int, error) { return 0, io.EOF }

// tailReader streams a file and, on reaching EOF, waits for more data instead
// of returning io.EOF — like `tail -f`. It stops when Close is called.
type tailReader struct {
	f      *os.File
	closed chan struct{}
	once   sync.Once
}

func (t *tailReader) Read(p []byte) (int, error) {
	for {
		select {
		case <-t.closed:
			return 0, io.EOF
		default:
		}
		n, err := t.f.Read(p)
		if n > 0 {
			return n, nil
		}
		if err != nil && err != io.EOF {
			return 0, err
		}
		select {
		case <-t.closed:
			return 0, io.EOF
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (t *tailReader) Close() error {
	t.once.Do(func() { close(t.closed) })
	return t.f.Close()
}
