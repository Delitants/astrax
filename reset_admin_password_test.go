// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"astrax/internal/adminauth"
)

func TestResetAdministratorCLIRequiresRuntimeLeaseAndUsesStdin(t *testing.T) {
	config := filepath.Join(t.TempDir(), "astrax-recovery-test.json")
	if err := os.WriteFile(config, []byte(`{"admin_auth_initialized":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := adminauth.Open(config, false)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	setup, err := os.ReadFile(adminauth.SetupSecretPath(config))
	if err != nil {
		t.Fatal(err)
	}
	const oldPassword = "Local-recovery-fixture-OLD@2026"
	const newPassword = "Local-recovery-fixture-NEW@2026"
	if err := m.Enroll(strings.TrimSpace(string(setup)), oldPassword); err != nil {
		t.Fatal(err)
	}
	m.Close()
	args := []string{"--config", config, "--username", "admin", "--password-stdin"}
	var output bytes.Buffer
	if err := runResetAdminPassword(args, strings.NewReader(newPassword+"\n"), &output); err == nil {
		t.Fatal("reset proceeded without a runtime lease")
	}
	lease, err := adminauth.LockRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if err := runResetAdminPassword(args, strings.NewReader(newPassword+"\n"), &output); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), newPassword) || !strings.Contains(output.String(), "password reset") {
		t.Fatal("recovery output omitted confirmation or disclosed the password")
	}
	current, err := adminauth.Open(config, true)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	if _, err := current.LoginUser("recovery-fixture", "admin", newPassword); err != nil {
		t.Fatal("new password failed to authenticate after restart")
	}
}

func TestResetAdministratorCLIRejectsExtraInputAndDocumentsOnlyStdin(t *testing.T) {
	var help bytes.Buffer
	if err := runResetAdminPassword([]string{"--help"}, strings.NewReader(""), &help); err != nil && err != flag.ErrHelp {
		t.Fatal(err)
	}
	if !strings.Contains(help.String(), "--password-stdin") {
		t.Fatal("recovery help is missing the password input contract")
	}
	for _, input := range []string{"", "missing-newline", "two\nlines\n", "nul\x00\n", "invalid\xff\n", strings.Repeat("a", 1025) + "\n"} {
		if _, err := readRecoveryPassword(strings.NewReader(input)); err == nil {
			t.Fatal("recovery accepted malformed or extra input")
		}
	}
}
