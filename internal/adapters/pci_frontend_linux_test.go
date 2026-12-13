//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

package adapters

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDVBPassivePCIIdentity(t *testing.T) {
	for _, test := range []struct {
		name, status string
		owner        externalOwner
	}{
		{"externally-owned", "busy_external", externalOwner{pid: 7, command: "astra"}},
		{"unknown-owner", "error", externalOwner{warning: "ownership incomplete"}},
		{"driver-reported", "available", externalOwner{free: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			sysRoot, devRoot := filepath.Join(root, "sys"), filepath.Join(root, "dev")
			adapterDir := filepath.Join(devRoot, "dvb", "adapter20")
			if err := os.MkdirAll(adapterDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(sysRoot, 0o755); err != nil {
				t.Fatal(err)
			}
			ids := [4]string{"0x544d", "0x6178", "0x6504", "0x0001"}
			writePCIFrontendFixture(t, sysRoot, "dvb20.frontend0", "212:1283", ids)
			writePCIFrontendFixture(t, sysRoot, "dvb20.frontend1", "1:3", ids)
			node := filepath.Join(adapterDir, "frontend0")
			// /dev/null supplies an inert character-device number for the frontend1 alias.
			if err := os.Symlink("/dev/null", node); err != nil {
				t.Fatal(err)
			}

			deps := defaultDetectionDeps(func(_ frontendNode, _ string) frontendInspection {
				if !test.owner.free {
					t.Fatal("owned or uncertain frontend was probed")
				}
				return frontendInspection{model: "Driver model", frontendType: "DVB-S/S2"}
			})
			deps.lookupOwners = func(_ context.Context, _ string, _ []string) (map[string]externalOwner, error) {
				return map[string]externalOwner{node: test.owner}, nil
			}
			cards, err := detectDVBAtWithDepsContext(context.Background(), devRoot, sysRoot, "", deps)
			if err != nil || len(cards) != 1 {
				t.Fatalf("detection returned %d cards, error %v", len(cards), err)
			}
			card := cards[0]
			if card.Address != "20.0" || card.Status != test.status || !strings.HasPrefix(card.DeviceKey, "dvb:") {
				t.Fatalf("address, stable key or owner status changed: %+v", card)
			}
			if card.Manufacturer != "TurboSight" {
				t.Fatalf("manufacturer not identified: %q", card.Manufacturer)
			}
			if test.owner.free {
				if card.Model != "Driver model" || card.FrontendType != "DVB-S/S2" || len(card.DeliverySystems) == 0 {
					t.Fatalf("driver metadata did not take precedence: %+v", card)
				}
			} else if !strings.Contains(card.Model, "TBS 6504") || card.FrontendType != "unknown" || len(card.DeliverySystems) != 0 {
				t.Fatalf("display fallback missing or guessed tuning capabilities: %+v", card)
			}
		})
	}
}
