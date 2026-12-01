package main

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMainDiagnosticsHelper(t *testing.T) {
	if os.Getenv("PS_TEST_MAIN_DIAGNOSTICS") != "1" {
		return
	}
	os.Args = []string{"plasma-sync"}
	main()
}

func TestStartupDiagnosticsExposeCauseWithoutCredentials(t *testing.T) {
	const password = "startup-password-secret"
	token := "pss_" + strings.Repeat("z", 43)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	denied := filepath.Join(t.TempDir(), password+"-"+token)
	if err := os.Mkdir(denied, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(denied, 0700) })
	for _, tc := range []struct{ dir, addr, cause string }{
		{t.TempDir(), ln.Addr().String(), "address already in use"},
		{denied, "127.0.0.1:0", "permission denied"},
	} {
		if tc.cause == "permission denied" && os.Geteuid() == 0 {
			t.Log("root bypasses directory permissions; redactor unit test covers the diagnostic")
			continue
		}
		// Port zero is rejected by config, so use a valid literal for the DATA_DIR
		// error; binding is never reached for the inaccessible directory.
		addr := tc.addr
		if addr == "127.0.0.1:0" {
			addr = "127.0.0.1:8080"
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestMainDiagnosticsHelper$")
		cmd.Env = append(os.Environ(), "PS_TEST_MAIN_DIAGNOSTICS=1", "PLASMA_SYNC_DATA_DIR="+tc.dir, "PLASMA_SYNC_ADDR="+addr, "PLASMA_SYNC_PASSWORD="+password, "PLASMA_SYNC_MDNS=false")
		output, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatal("startup unexpectedly succeeded")
		}
		if !bytes.Contains(output, []byte(tc.cause)) {
			t.Fatalf("startup cause hidden: %s", output)
		}
		for _, secret := range []string{password, token} {
			if bytes.Contains(output, []byte(secret)) {
				t.Fatal("startup diagnostic leaked credential")
			}
		}
	}
}
