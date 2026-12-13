// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"astrax/internal/model"
)

func TestManagementStatusIncludesBuildButKeepsExternalContract(t *testing.T) {
	s, _, _ := managementAuthFixture(t)
	const statusPath = "/api/v1/status"
	request := managementTestRequest(t, s, rawManagementRequest(http.MethodGet, statusPath, nil))
	response := serveManagement(s, request)
	var result struct {
		model.Status
		Build string `json:"build"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil {
		t.Fatalf("management status: %d %s", response.Code, response.Body.String())
	}
	if result.Version == "" || result.StartedAt.IsZero() || !strings.Contains(result.Build, "Go ") {
		t.Fatalf("missing version, uptime source, or build metadata: %+v", result)
	}

	_, token, err := s.store.CreateAPIToken(model.CreateAPITokenRequest{Name: "status-reader", Scopes: []string{model.ScopeRead}})
	if err != nil {
		t.Fatal(err)
	}
	external := externalRequest(s.ExternalHandler(), http.MethodGet, statusPath, token, "")
	if external.Code != http.StatusOK || strings.Contains(external.Body.String(), `"resources"`) || strings.Contains(external.Body.String(), `"build"`) {
		t.Fatalf("unexpected external status projection: %d %s", external.Code, external.Body.String())
	}
}

func TestParseHostResourcesReportsMemoryAndZeroLoad(t *testing.T) {
	got := parseHostResources([]byte("0.00 0.12 0.09 1/42 100\n"), []byte("MemTotal: 8192 kB\nMemFree: 1200 kB\nMemAvailable: 6144 kB\n"))
	if got.Load1m == nil || *got.Load1m != 0 {
		t.Fatalf("zero load should be reported: %+v", got.Load1m)
	}
	if got.Memory == nil || got.Memory.UsedBytes != 2048*1024 || got.Memory.TotalBytes != 8192*1024 {
		t.Fatalf("unexpected memory: %+v", got.Memory)
	}
}

func TestParseHostResourcesDoesNotFabricateUnavailableValues(t *testing.T) {
	for _, sample := range []struct{ load, mem string }{
		{"", ""},
		{"NaN 0 0", "MemTotal: 8 kB\nMemFree: 4 kB\n"},
		{"-0.5 0 0", "MemTotal: 8 kB\nMemAvailable: 9 kB\n"},
		{"+Inf 0 0", "MemTotal: 999999999999999999999 kB\nMemAvailable: 0 kB\n"},
		{"invalid", "MemTotal: 8 B\nMemAvailable: 0 B\n"},
	} {
		got := parseHostResources([]byte(sample.load), []byte(sample.mem))
		if got.Load1m != nil || got.Memory != nil {
			t.Fatalf("invalid input reported as a metric: %+v", got)
		}
	}
}
