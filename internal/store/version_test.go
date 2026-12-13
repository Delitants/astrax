// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

package store

import (
	"testing"
	"time"

	"astrax/internal/model"
)

func TestStatusReportsRunningVersionWithOlderConfig(t *testing.T) {
	const saved = "0.1.2"
	s := &Store{config: model.Config{Version: saved}}
	if got := s.statusLocked(time.Unix(0, 0)).Version; got != model.DefaultVersion {
		t.Fatalf("status version = %q, want running version %q", got, model.DefaultVersion)
	}
	if s.config.Version != saved {
		t.Fatal("status read changed the saved configuration version")
	}
}
