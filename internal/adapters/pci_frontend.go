// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

package adapters

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type pciBoardIdentity struct {
	manufacturer string
	model        string
}

var (
	dvbDeviceNumber = regexp.MustCompile(`^[0-9]{1,10}:[0-9]{1,10}$`)
	dvbFrontendName = regexp.MustCompile(`^dvb[0-9]+\.frontend[0-9]+$`)
	pciAddress      = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
)

// Exact PCI IDs and names cross-checked against the kernel's registration data.
// These identify the hardware for display, not the modes a frontend can tune.
var pciFrontendBoards = map[[4]uint16]pciBoardIdentity{
	{0x14f1, 0x8880, 0x0070, 0x6a28}: {"Hauppauge", "Hauppauge WinTV-QuadHD-DVB (Silicon Labs Si2168)"},
	{0x14f1, 0x8880, 0x0070, 0x6b28}: {"Hauppauge", "Hauppauge WinTV-QuadHD-DVB (Silicon Labs Si2168)"},
	{0x544d, 0x6178, 0x6504, 0x0001}: {"TurboSight", "TurboSight TBS 6504 DVB-S/S2/S2X/T/T2/C/C2/ISDB-T"},
	{0x544d, 0x6178, 0x6590, 0x0001}: {"TurboSight", "TurboSight TBS 6590 DVB-S/S2/S2X/T/T2/C/C2/ISDB-T +"},
	{0x544d, 0x6178, 0x6909, 0x0009}: {"TurboSight", "TurboSight TBS 6909x (Octa DVB-S/S2/S2X)"},
	{0x544d, 0x6178, 0x6909, 0x0010}: {"TurboSight", "TurboSight TBS 6909x (Octa DVB-S/S2/S2X)"},
	{0x544d, 0x6178, 0x6916, 0x0001}: {"TurboSight", "TurboSight TBS 6916 (Octa DVB-S/S2/S2X)"},
}

func pciFrontendBoardAt(sysRoot, deviceNumber, expectedPhysical string) (pciBoardIdentity, bool) {
	if !dvbDeviceNumber.MatchString(deviceNumber) || !pciAddress.MatchString(filepath.Base(expectedPhysical)) {
		return pciBoardIdentity{}, false
	}
	root, err := filepath.EvalSymlinks(sysRoot)
	if err != nil || !strings.HasPrefix(expectedPhysical, filepath.Join(root, "devices")+string(filepath.Separator)) {
		return pciBoardIdentity{}, false
	}
	// Follow the character-device number, not the adapter/index in its pathname.
	// An administrator may expose frontend1 using the frontend0 device name.
	frontend, err := filepath.EvalSymlinks(filepath.Join(root, "dev", "char", deviceNumber))
	if err != nil || !dvbFrontendName.MatchString(filepath.Base(frontend)) ||
		!strings.HasPrefix(frontend, expectedPhysical+string(filepath.Separator)) {
		return pciBoardIdentity{}, false
	}
	actualPhysical, err := filepath.EvalSymlinks(filepath.Join(frontend, "device"))
	if err != nil || actualPhysical != expectedPhysical {
		return pciBoardIdentity{}, false
	}
	number, err := os.ReadFile(filepath.Join(frontend, "dev"))
	if err != nil || strings.TrimSpace(string(number)) != deviceNumber {
		return pciBoardIdentity{}, false
	}

	var ids [4]uint16
	for i, attr := range []string{"vendor", "device", "subsystem_vendor", "subsystem_device"} {
		data, err := os.ReadFile(filepath.Join(actualPhysical, attr))
		id := strings.TrimSpace(string(data))
		if err != nil || len(id) != 6 || !strings.HasPrefix(id, "0x") {
			return pciBoardIdentity{}, false
		}
		value, err := strconv.ParseUint(id[2:], 16, 16)
		if err != nil {
			return pciBoardIdentity{}, false
		}
		ids[i] = uint16(value)
	}
	board, ok := pciFrontendBoards[ids]
	return board, ok
}
