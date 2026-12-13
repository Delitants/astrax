// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

package httpapi

import (
	"bytes"
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"

	"astrax/internal/model"
)

type managementStatus struct {
	model.Status
	Build     string        `json:"build"`
	Resources hostResources `json:"resources"`
}

type hostResources struct {
	Load1m *float64    `json:"load_1m,omitempty"`
	Memory *hostMemory `json:"memory,omitempty"`
}

type hostMemory struct {
	UsedBytes  uint64 `json:"used_bytes"`
	TotalBytes uint64 `json:"total_bytes"`
}

var serverBuild = buildDescription()

func buildDescription() string {
	toolchain := "Go " + strings.TrimPrefix(runtime.Version(), "go")
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" && len(setting.Value) >= 12 {
				return setting.Value[:12] + " / " + toolchain
			}
		}
	}
	return toolchain
}

func readHostResources() hostResources {
	if runtime.GOOS != "linux" {
		return hostResources{}
	}
	load, _ := os.ReadFile("/proc/loadavg")
	memory, _ := os.ReadFile("/proc/meminfo")
	return parseHostResources(load, memory)
}

func parseHostResources(load, memory []byte) hostResources {
	var result hostResources
	if fields := bytes.Fields(load); len(fields) != 0 {
		if value, err := strconv.ParseFloat(string(fields[0]), 64); err == nil && value >= 0 && !math.IsInf(value, 0) {
			result.Load1m = &value
		}
	}
	var total, available uint64
	var haveAvailable bool
	for _, line := range bytes.Split(memory, []byte{'\n'}) {
		fields := bytes.Fields(line)
		if len(fields) != 3 || string(fields[2]) != "kB" {
			continue
		}
		switch string(fields[0]) {
		case "MemTotal:":
			total, _ = parseKiB(fields[1])
		case "MemAvailable:":
			available, haveAvailable = parseKiB(fields[1])
		}
	}
	if total > 0 && haveAvailable && available <= total {
		result.Memory = &hostMemory{UsedBytes: total - available, TotalBytes: total}
	}
	return result
}

func parseKiB(value []byte) (uint64, bool) {
	n, err := strconv.ParseUint(string(value), 10, 54)
	if err != nil {
		return 0, false
	}
	return n * 1024, true
}
