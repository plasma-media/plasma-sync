package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"github.com/plasma-media/plasma-sync/internal/server"
	"github.com/plasma-media/plasma-sync/internal/storage"
	"golang.org/x/crypto/bcrypt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdminCLI(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := storage.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := storage.New(db)
	token := "pss_CLI-secret"
	sum := sha256.Sum256([]byte(token))
	if err = repo.CreateDevice(ctx, storage.Device{ID: "tv", Name: "TV", TokenHash: sum[:]}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = identityCommand(ctx, dir, []string{"devices", "list"}, nil, &out); err != nil || !strings.Contains(out.String(), "tv") || strings.Contains(out.String(), token) || strings.Contains(out.String(), "TokenHash") {
		t.Fatal(err, out.String())
	}
	if err = identityCommand(ctx, dir, []string{"password", "set"}, strings.NewReader("new-password\n"), &out); err != nil {
		t.Fatal(err)
	}
	hash, _ := repo.PasswordHash(ctx)
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte("new-password")) != nil {
		t.Fatal("password not reset")
	}
	if err = identityCommand(ctx, dir, []string{"password", "set"}, strings.NewReader(strings.Repeat("x", 73)), &out); err == nil {
		t.Fatal("long password accepted")
	}
	auth := &server.TokenAuthenticator{Repo: repo}
	deviceCtx, _, err := auth.Authorize(ctx, token)
	if err != nil {
		t.Fatal("reset revoked token", err)
	}
	ln, err := adminListen(dir, auth)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if second, err := adminListen(dir, auth); err == nil {
		second.Close()
		t.Fatal("second server acquired live socket")
	}
	info, err := os.Stat(filepath.Join(dir, "admin.sock"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	if err = identityCommand(ctx, dir, []string{"devices", "revoke", "tv"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	select {
	case <-deviceCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("CLI did not push revoke")
	}
	if err = identityCommand(ctx, dir, []string{"devices", "revoke", "missing"}, nil, &out); err == nil {
		t.Fatal("missing device accepted")
	}
	ln.Close()
	if err = identityCommand(ctx, dir, []string{"devices", "revoke", "tv"}, nil, &out); err != nil {
		t.Fatal("offline revoke", err)
	}
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "admin.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close()
	restarted, err := adminListen(dir, auth)
	if err != nil {
		t.Fatal("stale socket prevented restart", err)
	}
	restarted.Close()
}

func TestLongDataDirectorySupportsAdminSocket(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("long-directory-", 12))
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := storage.New(db)
	token := sha256.Sum256([]byte("token"))
	if err := repo.CreateDevice(t.Context(), storage.Device{ID: "tv", Name: "TV", TokenHash: token[:]}); err != nil {
		t.Fatal(err)
	}
	auth := &server.TokenAuthenticator{Repo: repo}
	ctx, _, err := auth.Authorize(t.Context(), "token")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := adminListen(dir, auth)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := identityCommand(t.Context(), dir, []string{"devices", "revoke", "tv"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("long-path revoke failed")
	}
}
