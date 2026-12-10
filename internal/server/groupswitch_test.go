package server

import (
	"net/http"
	"testing"
)

// PS-GROUP: after a group switch the packet group check follows the new head:
// old-group packets are rejected, new-group packets are accepted, and the old
// generation still requires bootstrap. The wire head shows the new group with
// the old generation among its ancestors.
func TestGroupSwitchPacketGroups(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	if r := publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0); r.status != http.StatusCreated {
		t.Fatalf("root: %d %s", r.status, r.body.String())
	}
	// Packets of the current group are accepted before the switch.
	if r := putPacket(h, "pss-one", "gen1", packetBody("g1", "gen1", `,"before":1`)); r.status != http.StatusCreated {
		t.Fatalf("packet before switch: %d %s", r.status, r.body.String())
	}
	// The switch: another group, parent == head. The packet above advanced
	// the revision, so the CAS expects 2.
	if r := publish(t, h, "pss-two", "g2", "gen2", strPtr("gen1"), []string{"s2"}, 2); r.status != http.StatusCreated {
		t.Fatalf("switch: %d %s", r.status, r.body.String())
	}
	// Old-group packets are rejected.
	if r := putPacket(h, "pss-one", "gen2", packetBody("g1", "gen2", `,"old":1`)); r.status != http.StatusBadRequest || problemOf(t, r).Code != CodeInvalid {
		t.Fatalf("old group packet: %d %s", r.status, r.body.String())
	}
	// New-group packets are accepted.
	if r := putPacket(h, "pss-one", "gen2", packetBody("g2", "gen2", `,"new":1`)); r.status != http.StatusCreated {
		t.Fatalf("new group packet: %d %s", r.status, r.body.String())
	}
	// The old generation still requires bootstrap, even with the new group.
	if r := putPacket(h, "pss-one", "gen1", packetBody("g2", "gen1", `,"gen1":1`)); r.status != http.StatusConflict || problemOf(t, r).Code != CodeBootstrapRequired {
		t.Fatalf("old generation packet: %d %s", r.status, r.body.String())
	}
	// The wire head shows the new group with the old generation as ancestor.
	r := do(h, "GET", "/v1/dataset", "pss-one", nil)
	var cut datasetResponse
	decodeJSON(t, r, &cut)
	if cut.Head == nil || cut.Head.Group != "g2" || cut.Head.Generation != "gen2" || cut.Head.Parent == nil || *cut.Head.Parent != "gen1" || len(cut.Head.Ancestors) != 1 || cut.Head.Ancestors[0] != "gen1" {
		t.Fatalf("%+v", cut)
	}
}

// PS-GROUP-2: a lagging TV after the switch still sends the old group with
// the old generation. The generation check runs first, so the answer is 409
// bootstrap_required with the current head — the client re-reads it — never
// a permanent 400. A retry after a lost ACK behaves the same, even though
// the packet is already stored; the old group in the new generation stays
// 400 invalid.
func TestGroupSwitchLaggingPacketBootstrap(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	if r := publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0); r.status != http.StatusCreated {
		t.Fatalf("root: %d %s", r.status, r.body.String())
	}
	// The lagging TV writes its packet of the old state; the ACK is lost.
	old := packetBody("g1", "gen1", `,"lag":1`)
	if r := putPacket(h, "pss-one", "gen1", old); r.status != http.StatusCreated {
		t.Fatalf("packet before switch: %d %s", r.status, r.body.String())
	}
	// The switch to a new group continues the old generation; the packet
	// above advanced the revision, so the CAS expects 2.
	if r := publish(t, h, "pss-one", "g2", "gen2", strPtr("gen1"), []string{"s2"}, 2); r.status != http.StatusCreated {
		t.Fatalf("switch: %d %s", r.status, r.body.String())
	}
	// The retry after the lost ACK: old group, old generation, already
	// stored — still bootstrap_required, never a permanent 400.
	r := putPacket(h, "pss-one", "gen1", old)
	if r.status != http.StatusConflict || problemOf(t, r).Code != CodeBootstrapRequired {
		t.Fatalf("retry after lost ACK: %d %s", r.status, r.body.String())
	}
	// The problem carries the new head so the client can reconcile.
	p := problemOf(t, r)
	if p.Head == nil || p.Head.Group != "g2" || p.Head.Generation != "gen2" {
		t.Fatalf("%+v", p)
	}
	// A further retry from another device behaves the same.
	if r := putPacket(h, "pss-two", "gen1", old); r.status != http.StatusConflict || problemOf(t, r).Code != CodeBootstrapRequired {
		t.Fatalf("second retry: %d %s", r.status, r.body.String())
	}
	// The old group in the new generation is invalid data, not bootstrap.
	if r := putPacket(h, "pss-one", "gen2", packetBody("g1", "gen2", `,"old":1`)); r.status != http.StatusBadRequest || problemOf(t, r).Code != CodeInvalid {
		t.Fatalf("old group in new generation: %d %s", r.status, r.body.String())
	}
}