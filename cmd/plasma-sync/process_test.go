package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestServerProcessHelper(t *testing.T) {
	if os.Getenv("PS_TEST_SERVER") != "1" {
		return
	}
	os.Args = []string{"plasma-sync"}
	if err := run(); err != nil {
		t.Fatal(err)
	}
}
func TestEnvPasswordAndCLIPushOverHTTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	dir := t.TempDir()
	const password = "env-password-never-log"
	cmd := exec.Command(os.Args[0], "-test.run=^TestServerProcessHelper$")
	cmd.Env = append(os.Environ(), "PS_TEST_SERVER=1", "PLASMA_SYNC_ADDR="+addr, "PLASMA_SYNC_DATA_DIR="+dir, "PLASMA_SYNC_PASSWORD="+password, "PLASMA_SYNC_MDNS=false")
	// Read the buffer only after Wait: subprocess logging is concurrent.
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var token string
	defer func() {
		cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
		for _, s := range []string{password, token} {
			if s != "" && strings.Contains(logs.String(), s) {
				t.Error("server logged secret")
			}
		}
	}()
	client := &http.Client{Timeout: 15 * time.Second}
	origin := "http://" + addr
	deadline := time.Now().Add(15 * time.Second)
	for {
		resp, err := client.Get(origin + "/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("server did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	resp, err := client.Post(origin+"/v1/setup", "application/json", strings.NewReader(`{"password":"replace"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 409 {
		t.Fatal("env password not installed", resp.StatusCode)
	}
	resp, err = client.Post(origin+"/v1/login", "application/json", strings.NewReader(`{"password":"`+password+`","deviceName":"TV"}`))
	if err != nil {
		t.Fatal(err)
	}
	var grant struct {
		Token string `json:"token"`
		ID    string `json:"deviceId"`
	}
	err = json.NewDecoder(resp.Body).Decode(&grant)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 201 {
		t.Fatal("login", err, resp.StatusCode)
	}
	token = grant.Token
	poll := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("GET", origin+"/v1/dataset/changes?since=0&timeout=25", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		r, err := client.Do(req)
		if err != nil {
			poll <- 0
			return
		}
		defer r.Body.Close()
		_, _ = io.Copy(io.Discard, r.Body)
		poll <- r.StatusCode
	}()
	// The deterministic in-package test asserts an established subscription;
	// this process test verifies the real socket transport and CLI handoff.
	time.Sleep(100 * time.Millisecond)
	if err := identityCommand(t.Context(), dir, []string{"devices", "revoke", grant.ID}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	select {
	case status := <-poll:
		if status != 401 {
			t.Fatal("poll not revoked", status)
		}
	case <-time.After(time.Second):
		t.Fatal("CLI did not close poll")
	}
}
