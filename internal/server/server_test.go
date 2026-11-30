package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type pinger struct{ err error }

func (p pinger) PingContext(context.Context) error { return p.err }

func TestEndpoints(t *testing.T) {
	h := Handler(pinger{}, "test-version")
	for _, tc := range []struct {
		method, path, body string
		status             int
		want               string
	}{
		{"GET", "/healthz", "", 200, "{\"status\":\"ok\"}\n"},
		{"GET", "/v1/info", "", 200, "{\"name\":\"plasma-sync\",\"version\":\"test-version\",\"protocol\":1}\n"},
		{"POST", "/healthz", "", 405, ""}, {"GET", "/v1/dataset", "", 404, ""},
		{"GET", "/healthz", strings.Repeat("x", int(MaxBodyBytes)+1), 413, ""},
	} {
		t.Run(tc.method+tc.path+http.StatusText(tc.status), func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			r.ContentLength = -1
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status %d", w.Code)
			}
			if tc.want != "" && (w.Body.String() != tc.want || w.Header().Get("Content-Type") != "application/json") {
				t.Fatal(w.Body.String())
			}
		})
	}
	w := httptest.NewRecorder()
	Handler(pinger{errors.New("offline")}, "dev").ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	if w.Code != 503 {
		t.Fatal(w.Code)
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
