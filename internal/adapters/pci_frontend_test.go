// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

package adapters

import (
	"os"
	"path/filepath"
	"testing"
)

func writePCIFrontendFixture(t *testing.T, root, frontend, deviceNumber string, ids [4]string) (string, string) {
	t.Helper()
	sysRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	physical := filepath.Join(sysRoot, "devices", "pci0000:00", "0000:02:00.0")
	device := filepath.Join(physical, "dvb", frontend)
	for _, path := range []string{device, filepath.Join(sysRoot, "dev", "char"), filepath.Join(sysRoot, "class", "dvb")} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i, name := range []string{"vendor", "device", "subsystem_vendor", "subsystem_device"} {
		if err := os.WriteFile(filepath.Join(physical, name), []byte(ids[i]+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(device, "dev"), []byte(deviceNumber+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for path, target := range map[string]string{
		filepath.Join(device, "device"):                     physical,
		filepath.Join(sysRoot, "dev", "char", deviceNumber): device,
		filepath.Join(sysRoot, "class", "dvb", frontend):    device,
	} {
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	return physical, device
}

func TestPCIFrontendBoard(t *testing.T) {
	for _, test := range []struct {
		ids          [4]string
		manufacturer string
		model        string
	}{
		{[4]string{"0x14f1", "0x8880", "0x0070", "0x6a28"}, "Hauppauge", "Hauppauge WinTV-QuadHD-DVB (Silicon Labs Si2168)"},
		{[4]string{"0x14f1", "0x8880", "0x0070", "0x6b28"}, "Hauppauge", "Hauppauge WinTV-QuadHD-DVB (Silicon Labs Si2168)"},
		{[4]string{"0x544d", "0x6178", "0x6504", "0x0001"}, "TurboSight", "TurboSight TBS 6504 DVB-S/S2/S2X/T/T2/C/C2/ISDB-T"},
		{[4]string{"0x544d", "0x6178", "0x6590", "0x0001"}, "TurboSight", "TurboSight TBS 6590 DVB-S/S2/S2X/T/T2/C/C2/ISDB-T +"},
		{[4]string{"0x544d", "0x6178", "0x6909", "0x0009"}, "TurboSight", "TurboSight TBS 6909x (Octa DVB-S/S2/S2X)"},
		{[4]string{"0x544d", "0x6178", "0x6909", "0x0010"}, "TurboSight", "TurboSight TBS 6909x (Octa DVB-S/S2/S2X)"},
		{[4]string{"0x544d", "0x6178", "0x6916", "0x0001"}, "TurboSight", "TurboSight TBS 6916 (Octa DVB-S/S2/S2X)"},
	} {
		t.Run(test.ids[2]+":"+test.ids[3], func(t *testing.T) {
			root := t.TempDir()
			physical, _ := writePCIFrontendFixture(t, root, "dvb20.frontend1", "212:1299", test.ids)
			board, ok := pciFrontendBoardAt(root, "212:1299", physical)
			if !ok || board.model != test.model || board.manufacturer != test.manufacturer {
				t.Fatalf("identified board = %+v, %t; want %s / %s", board, ok, test.manufacturer, test.model)
			}
		})
	}
	for _, mode := range []string{"wrong-number", "wrong-board", "unknown-subsystem", "not-a-frontend"} {
		t.Run("refuse-"+mode, func(t *testing.T) {
			root := t.TempDir()
			name := "dvb20.frontend1"
			ids := [4]string{"0x544d", "0x6178", "0x6504", "0x0001"}
			if mode == "not-a-frontend" {
				name = "dvb20.demux1"
			}
			if mode == "unknown-subsystem" {
				ids[3] = "0x0002"
			}
			physical, device := writePCIFrontendFixture(t, root, name, "212:1299", ids)
			if mode == "wrong-number" {
				if err := os.WriteFile(filepath.Join(device, "dev"), []byte("212:1283\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "wrong-board" {
				physical = filepath.Join(filepath.Dir(physical), "0000:03:00.0")
			}
			if got, ok := pciFrontendBoardAt(root, "212:1299", physical); ok {
				t.Fatalf("uncorrelated device identified as %+v", got)
			}
		})
	}
}
