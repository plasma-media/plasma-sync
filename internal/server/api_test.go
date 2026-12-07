package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Every §3.2 data route requires a device token: 401 without one (task rule,
// §3.1). /v1/login and /v1/devices belong to S4 and are intentionally absent.
func TestAuthRequired(t *testing.T) {
	h, _, auth := openAPI(t, nil)
	objectID := packetID(packetBody("g", "gen", ""))
	routes := []struct{ method, path string }{
		{"GET", "/v1/dataset"},
		{"GET", "/v1/dataset/changes?since=0&timeout=0"},
		{"DELETE", "/v1/dataset?confirm=x"},
		{"POST", "/v1/dataset/head"},
		{"POST", "/v1/stagings"},
		{"GET", "/v1/stagings/abc/blocks/0"},
		{"PUT", "/v1/stagings/abc/blocks/0"},
		{"GET", "/v1/generations/gen/packets"},
		{"PUT", "/v1/generations/gen/packets/" + objectID},
	}
	for _, route := range routes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			r := do(h, route.method, route.path, "", nil)
			if r.status != http.StatusUnauthorized {
				t.Fatalf("status %d", r.status)
			}
			p := problemOf(t, r)
			if p.Code != CodeUnauthorized || r.header.Get("WWW-Authenticate") == "" {
				t.Fatalf("problem %+v", p)
			}
			r = do(h, route.method, route.path, "pss-unknown", nil)
			if r.status != http.StatusUnauthorized || problemOf(t, r).Code != CodeUnauthorized {
				t.Fatalf("unknown token: %d %s", r.status, r.body.String())
			}
			auth.revoke("tv1")
			r = do(h, route.method, route.path, "pss-one", nil)
			if r.status != http.StatusUnauthorized || problemOf(t, r).Code != CodeRevoked {
				t.Fatalf("revoked token: %d %s", r.status, r.body.String())
			}
		})
	}
}

// /v1/info answers the §3.2 discovery shape with the §3.4 limits, and the
// protocol header rule of §3.1 rejects other versions.
func TestInfoEndpointAndProtocolHeader(t *testing.T) {
	// Reset the relaxed harness budget: this test asserts the production
	// limits that /v1/info publishes.
	h, _, _ := openAPI(t, func(d *Dependencies, dir string) {
		d.Limits = DefaultLimits(1 << 30)
		d.Version = "0.1.0"
	})
	for _, tc := range []struct {
		name, header string
		status       int
		code         string
	}{
		{"absent", "", http.StatusOK, ""},
		{"one", "1", http.StatusOK, ""},
		{"two", "2", http.StatusBadRequest, CodeProtocolUnsupported},
		{"garbage", "v1", http.StatusBadRequest, CodeProtocolUnsupported},
	} {
		t.Run("protocol "+tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/v1/info", nil)
			if tc.header != "" {
				r.Header.Set("Plasma-Sync-Protocol", tc.header)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status %d", w.Code)
			}
			if tc.code != "" {
				var p problem
				decodeJSON(t, response{status: w.Code, header: w.Header(), body: *w.Body}, &p)
				if p.Code != tc.code {
					t.Fatalf("code %s", p.Code)
				}
				return
			}
			var info struct {
				Server    string `json:"server"`
				Version   string `json:"version"`
				Protocols []int  `json:"protocols"`
				ServerID  string `json:"serverId"`
				Limits    Limits `json:"limits"`
			}
			decodeJSON(t, response{status: w.Code, header: w.Header(), body: *w.Body}, &info)
			if info.Server != "plasma-sync" || info.Version != "0.1.0" || len(info.Protocols) != 1 || info.Protocols[0] != 1 {
				t.Fatalf("%+v", info)
			}
			if info.ServerID == "" || len(info.ServerID) != 32 {
				t.Fatalf("serverId %q", info.ServerID)
			}
			if info.Limits.MaxPacketBytes != 1<<20 || info.Limits.MaxBlockBytes != 256<<10 ||
				info.Limits.MaxBlocksPerSnapshot != 256 || info.Limits.MaxPacketsPerPage != 64 ||
				info.Limits.MaxPageBytes != 4<<20 || info.Limits.MaxJSONBodyBytes != 16<<10 ||
				info.Limits.MaxLongPollSeconds != 25 || info.Limits.MaxStorageBytes != 1<<30 ||
				info.Limits.RequestsPerSecondPerToken != 10 || info.Limits.ConcurrentConnectionsPerToken != 4 ||
				info.Limits.LongPollsPerToken != 1 {
				t.Fatalf("limits %+v", info.Limits)
			}
			// The same rule applies to data routes.
			r2 := do(h, "GET", "/v1/dataset", "pss-one", nil)
			if r2.status != http.StatusOK {
				t.Fatalf("dataset status %d", r2.status)
			}
			authed := httptest.NewRequest("GET", "/v1/dataset", nil)
			authed.Header.Set("Authorization", "Bearer pss-one")
			authed.Header.Set("Plasma-Sync-Protocol", "2")
			w2 := httptest.NewRecorder()
			h.ServeHTTP(w2, authed)
			if w2.Code != http.StatusBadRequest {
				t.Fatalf("dataset with protocol 2: %d", w2.Code)
			}
		})
	}
	// /healthz is not a /v1 route: the header is not evaluated there.
	r := httptest.NewRequest("GET", "/healthz", nil)
	r.Header.Set("Plasma-Sync-Protocol", "2")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("healthz: %d", w.Code)
	}
}

// GET /v1/dataset answers the §3.2 cut: explicit head == null on the empty
// server (not 404), then group, generation, parent, ancestors, staging and
// blockCount, with a revision that covers later packets (§3.1).
func TestInspectDataset(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	r := do(h, "GET", "/v1/dataset", "pss-one", nil)
	if r.status != http.StatusOK {
		t.Fatalf("status %d", r.status)
	}
	var empty datasetResponse
	decodeJSON(t, r, &empty)
	if empty.Head != nil || empty.Revision != 0 || empty.ServerID == "" {
		t.Fatalf("%+v", empty)
	}
	if !strings.Contains(r.body.String(), `"head":null`) {
		t.Fatalf("head must be explicit null: %s", r.body.String())
	}

	rc := publish(t, h, "pss-one", "g1", "gen1", nil, []string{"snap"}, 0)
	if rc.status != http.StatusCreated {
		t.Fatalf("publish status %d: %s", rc.status, rc.body.String())
	}
	head := headJSONOf(t, rc)
	if head.Group != "g1" || head.Generation != "gen1" || head.Parent != nil ||
		len(head.Ancestors) != 0 || head.Staging == "" || head.BlockCount != 1 {
		t.Fatalf("%+v", head)
	}

	// A packet moves the revision without touching the head generation.
	p := packetBody("g1", "gen1", `,"events":[]`)
	rp := putPacket(h, "pss-two", "gen1", p)
	if rp.status != http.StatusCreated {
		t.Fatalf("packet status %d: %s", rp.status, rp.body.String())
	}
	r = do(h, "GET", "/v1/dataset", "pss-two", nil)
	var cut datasetResponse
	decodeJSON(t, r, &cut)
	if cut.Revision != 2 || cut.Head.Generation != "gen1" || cut.ServerID != empty.ServerID {
		t.Fatalf("%+v", cut)
	}

	// A second generation extends the chain; ancestors run oldest first.
	rc = publish(t, h, "pss-one", "g1", "gen2", strPtr("gen1"), []string{"snap2"}, 2)
	if rc.status != http.StatusCreated {
		t.Fatalf("second publish status %d: %s", rc.status, rc.body.String())
	}
	head = headJSONOf(t, rc)
	if head.Parent == nil || *head.Parent != "gen1" || len(head.Ancestors) != 1 || head.Ancestors[0] != "gen1" {
		t.Fatalf("%+v", head)
	}
}

func strPtr(v string) *string { return &v }
