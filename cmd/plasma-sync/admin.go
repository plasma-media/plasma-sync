package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/plasma-media/plasma-sync/internal/server"
	"github.com/plasma-media/plasma-sync/internal/storage"
)

// The filesystem-protected socket keeps administrative authority off TCP and
// delivers CLI revocations to the process that owns the in-flight requests.
type adminListener struct {
	net.Listener
	lock *os.File
	dir  *os.File
	once sync.Once
}

func (l *adminListener) Close() error {
	var err error
	l.once.Do(func() {
		err = l.Listener.Close()
		_ = l.dir.Close()
		_ = unix.Flock(int(l.lock.Fd()), unix.LOCK_UN)
		_ = l.lock.Close()
	})
	return err
}

func adminListen(dir string, auth *server.TokenAuthenticator) (net.Listener, error) {
	path := filepath.Join(dir, "admin.sock")
	lock, err := os.OpenFile(filepath.Join(dir, "admin.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("server already owns data directory")
	}
	// The process lock makes removing a stale socket after SIGKILL safe.
	if info, statErr := os.Lstat(path); statErr == nil {
		if info.Mode()&os.ModeSocket == 0 {
			lock.Close()
			return nil, fmt.Errorf("admin socket path is not a socket")
		}
		if err = os.Remove(path); err != nil {
			lock.Close()
			return nil, err
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		lock.Close()
		return nil, statErr
	}
	directory, err := os.Open(dir)
	if err != nil {
		lock.Close()
		return nil, err
	}
	// Linux resolves this short pathname through an open directory FD; the
	// physical socket remains in data-dir, regardless of its absolute length.
	shortPath := fmt.Sprintf("/proc/self/fd/%d/admin.sock", directory.Fd())
	ln, err := net.Listen("unix", shortPath)
	if err != nil {
		lock.Close()
		directory.Close()
		return nil, fmt.Errorf("admin socket: %w", err)
	}
	if err = os.Chmod(path, 0600); err != nil {
		ln.Close()
		directory.Close()
		lock.Close()
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("DELETE /devices/{id}", func(w http.ResponseWriter, r *http.Request) {
		err := auth.Revoke(r.Context(), r.PathValue("id"))
		if errors.Is(err, storage.ErrNotFound) {
			w.WriteHeader(404)
			return
		}
		if err != nil {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(204)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return &adminListener{Listener: ln, lock: lock, dir: directory}, nil
}

func identityCommand(ctx context.Context, dir string, args []string, in io.Reader, out io.Writer) error {
	if len(args) < 2 || !((args[0] == "devices" && (args[1] == "list" && len(args) == 2 || args[1] == "revoke" && len(args) == 3)) || (args[0] == "password" && args[1] == "set" && len(args) == 2)) {
		return fmt.Errorf("usage: plasma-sync devices list | devices revoke ID | password set (password from stdin)")
	}
	if args[0] == "devices" && args[1] == "revoke" {
		path := filepath.Join(dir, "admin.sock")
		if _, err := os.Lstat(path); err == nil {
			directory, err := os.Open(dir)
			if err != nil {
				return err
			}
			defer directory.Close()
			shortPath := fmt.Sprintf("/proc/self/fd/%d/admin.sock", directory.Fd())
			tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", shortPath)
			}}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			req, err := http.NewRequestWithContext(ctx, "DELETE", "http://local/devices/"+url.PathEscape(args[2]), nil)
			if err != nil {
				return err
			}
			resp, err := client.Do(req)
			if err != nil {
				return fmt.Errorf("admin revoke failed; server socket must be reachable")
			}
			defer resp.Body.Close()
			if resp.StatusCode != 204 {
				return fmt.Errorf("admin revoke: HTTP %d", resp.StatusCode)
			}
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	db, err := storage.Open(ctx, dir)
	if err != nil {
		return err
	}
	defer db.Close()
	repo := storage.New(db)
	if args[0] == "password" {
		data, err := io.ReadAll(io.LimitReader(in, 75))
		if err != nil {
			return err
		}
		password := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		return server.SetPassword(ctx, repo, password, false)
	}
	if args[1] == "revoke" {
		return repo.RevokeDevice(ctx, args[2], time.Now().UnixMilli())
	}
	devices, err := repo.Devices(ctx)
	if err != nil {
		return err
	}
	// Explicit projection: never serialize storage.Device.TokenHash.
	rows := make([]map[string]any, 0, len(devices))
	for _, d := range devices {
		rows = append(rows, map[string]any{"id": d.ID, "name": d.Name, "revoked": d.RevokedAt.Valid})
	}
	return json.NewEncoder(out).Encode(rows)
}
