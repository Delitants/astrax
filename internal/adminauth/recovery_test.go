// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

package adminauth

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func recoveryConfig(t *testing.T, config string) []byte {
	t.Helper()
	data := []byte(`{"admin_auth_initialized":true}`)
	if err := os.WriteFile(config, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

func recordRecoveryCapableStartup(t *testing.T, config string) {
	t.Helper()
	lease, err := LockRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineResetPreservesOtherAccountsAndConfiguration(t *testing.T) {
	m, admin := accountAdmin(t)
	accountCreate(t, m, admin, "operator", RoleOperator)
	accountCreate(t, m, admin, "backup", RoleAdministrator)
	config := m.configPath
	configBytes := recoveryConfig(t, config)
	recordRecoveryCapableStartup(t, config)
	old, err := loadCurrentState(config)
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	if err := ResetAdministratorPassword(config, "admin", accountNewPassword); err != nil {
		t.Fatal(err)
	}
	state, err := loadCurrentState(config)
	if err != nil || state.Users[0].User != old.Users[0].User || state.Users[0].PasswordSalt == old.Users[0].PasswordSalt ||
		state.Users[0].PasswordHash == old.Users[0].PasswordHash || !slices.Equal(state.Users[1:], old.Users[1:]) {
		t.Fatal("offline reset did not change only the requested administrator verifier")
	}
	if got, err := os.ReadFile(config); err != nil || !bytes.Equal(got, configBytes) {
		t.Fatalf("main configuration changed: %v", err)
	}
	if data, err := os.ReadFile(StatePath(config)); err != nil || bytes.Contains(data, []byte(accountNewPassword)) {
		t.Fatalf("reset password was not safely persisted: %v", err)
	}
	newManager, err := Open(config, true)
	if err != nil {
		t.Fatal(err)
	}
	defer newManager.Close()
	if _, err := newManager.LoginUser("old-password", "admin", testPassword); err == nil {
		t.Fatal("old administrator password is still valid")
	}
	accountLogin(t, newManager, "admin", accountNewPassword)
	accountLogin(t, newManager, "operator", testPassword)
	accountLogin(t, newManager, "backup", testPassword)
	if newManager.SessionValid(admin.Token) {
		t.Fatal("a pre-restart session was accepted")
	}
}

func TestOfflineResetRefusesRunningServiceAndInvalidTargets(t *testing.T) {
	m, admin := accountAdmin(t)
	accountCreate(t, m, admin, "viewer", RoleViewer)
	accountCreate(t, m, admin, "disabled-admin", RoleAdministrator)
	disabled := false
	if _, err := m.UpdateUser(admin.Token, "disabled-admin", UserUpdate{Enabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	config := m.configPath
	recoveryConfig(t, config)
	before, err := loadCurrentState(config)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := LockRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Close() })
	if err := ResetAdministratorPassword(config, "admin", accountNewPassword); !errors.Is(err, ErrRecoveryBusy) {
		t.Fatalf("expected runtime lock refusal, got %v", err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	m.Close()
	for _, tc := range []struct{ username, password string }{
		{"viewer", accountNewPassword}, {"disabled-admin", accountNewPassword},
		{"no-such-user", accountNewPassword}, {"admin", "weak"},
	} {
		if err := ResetAdministratorPassword(config, tc.username, tc.password); err == nil {
			t.Fatalf("invalid recovery was accepted for %s", tc.username)
		}
	}
	after, err := loadCurrentState(config)
	if err != nil || !sameState(before, after) {
		t.Fatal("refused resets changed the existing state")
	}
}

func TestOfflineResetDoesNotEnrollOrReplaceMissingState(t *testing.T) {
	clean := filepath.Join(t.TempDir(), "empty.json")
	recoveryConfig(t, clean)
	if err := ResetAdministratorPassword(clean, "admin", accountNewPassword); err == nil {
		t.Fatal("recovery must not create an identity")
	}
	for _, path := range []string{StatePath(clean), SetupSecretPath(clean)} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("recovery created %s: %v", path, err)
		}
	}
	config, manager, _ := newTestManager(t)
	manager.Close()
	recoveryConfig(t, config)
	recordRecoveryCapableStartup(t, config)
	before, err := os.ReadFile(SetupSecretPath(config))
	if err != nil {
		t.Fatal(err)
	}
	if err := ResetAdministratorPassword(config, "admin", accountNewPassword); err == nil {
		t.Fatal("pending setup must not allow password recovery")
	}
	if setup, err := os.ReadFile(SetupSecretPath(config)); err != nil || !bytes.Equal(setup, before) {
		t.Fatal("recovery changed the pending setup credential")
	}
}

func TestOfflineResetRefusesLegacyStateWithoutRuntimeLease(t *testing.T) {
	m, _ := accountAdmin(t)
	config := m.configPath
	recoveryConfig(t, config)
	m.Close()
	if err := ResetAdministratorPassword(config, "admin", accountNewPassword); err == nil {
		t.Fatal("recovery accepted an installation that has never established its runtime lease")
	}
}

func TestRuntimeLeaseRefusesWritableStateDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	if lease, err := LockRuntime(filepath.Join(dir, "config.json")); err == nil {
		_ = lease.Close()
		t.Fatal("recovery lease accepted a group-writable state directory")
	}
}
