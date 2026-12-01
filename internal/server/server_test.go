package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type pinger struct{ err error }

func (p pinger) PingContext(context.Context) error { return p.err }

func TestHealthz(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	r := do(h, "GET", "/healthz", "", nil)
	if r.status != 200 || r.body.String() != "{\"status\":\"ok\"}\n" || r.header.Get("Content-Type") != "application/json" {
		t.Fatalf("status %d: %s", r.status, r.body.String())
	}
	// Method and body rules from S1 still hold.
	if r := do(h, "POST", "/healthz", "", nil); r.status != http.StatusMethodNotAllowed {
		t.Fatal(r.status)
	}
	if r := do(h, "GET", "/healthz", "", []byte(strings.Repeat("x", int(MaxBodyBytes)+1))); r.status != http.StatusRequestEntityTooLarge {
		t.Fatal(r.status)
	}
	broken := Handler(Dependencies{DB: pinger{errors.New("offline")}, Auth: &fakeAuth{}, Version: "dev"})
	if r := do(broken, "GET", "/healthz", "", nil); r.status != http.StatusServiceUnavailable {
		t.Fatal(r.status)
	}
}

func TestGracefulShutdownWaitsForRequest(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		_, _ = io.WriteString(w, "finished")
	}), logger)
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, srv, ln) }()
	result := make(chan string, 1)
	go func() {
		client := http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get("http://" + ln.Addr().String())
		if err != nil {
			result <- err.Error()
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		result <- string(b)
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("request never entered")
	}
	cancel()
	select {
	case err := <-done:
		t.Fatalf("returned during request: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	select {
	case got := <-result:
		if got != "finished" {
			t.Fatal(got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("request stuck")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown stuck")
	}
}
