// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

package adminauth

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ErrRecoveryBusy indicates that a running server or recovery owns the lease.
var ErrRecoveryBusy = errors.New("AstraX or another recovery is using this configuration; stop AstraX before resetting the password")

func runtimeLockPath(configPath string) string { return StatePath(configPath) + ".runtime.lock" }

// LockRuntime keeps an offline reset out until the server closes the lease.
func LockRuntime(configPath string) (*os.File, error) {
	return lockRecoveryLease(configPath, syscall.LOCK_SH, true)
}

func lockRecoveryLease(configPath string, operation int, create bool) (*os.File, error) {
	if configPath == "" {
		return nil, errInvalidState
	}
	directory, err := os.Lstat(filepath.Dir(configPath))
	if err != nil || !directory.IsDir() || directory.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("AstraX requires a configuration directory that is not writable by other users")
	}
	info, ok := directory.Sys().(*syscall.Stat_t)
	if !ok || info.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("the configuration directory must be owned by the AstraX service account")
	}
	f, err := lockSecureFile(runtimeLockPath(configPath), operation|syscall.LOCK_NB, create)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return nil, ErrRecoveryBusy
	}
	if !create && errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("no runtime lease exists; start and stop AstraX with a recovery-capable build first")
	}
	return f, err
}

// ResetAdministratorPassword recovers an existing enabled administrator as the
// on-disk state owner. It never enrolls an account or changes the main config.
func ResetAdministratorPassword(configPath, username, password string) error {
	username, ok := normalizeUsername(username)
	if !ok {
		return errors.New("an existing administrator username is required")
	}
	if !strongPassword(password) {
		return errors.New("password does not meet the AstraX password policy")
	}
	if !filepath.IsAbs(configPath) || filepath.Clean(configPath) != configPath {
		return errors.New("--config must be an absolute, clean path to the existing configuration")
	}
	if info, err := os.Lstat(configPath); err != nil || !info.Mode().IsRegular() {
		return errors.New("the existing configuration must be a regular file")
	}
	if info, err := os.Lstat(StatePath(configPath)); err != nil || validateSecureInfo(info) != nil {
		return errors.New("the existing authentication state must be an owner-only file; run recovery as the AstraX service account")
	}
	// A recovery must not create its own lease: older daemons would not hold it.
	lease, err := lockRecoveryLease(configPath, syscall.LOCK_EX, false)
	if err != nil {
		return err
	}
	defer lease.Close()

	lock, err := lockSecureFile(StatePath(configPath)+".lock", syscall.LOCK_EX|syscall.LOCK_NB, false)
	if err != nil {
		return fmt.Errorf("cannot exclusively read the existing authentication state: %w", err)
	}
	defer lock.Close()

	state, err := loadCurrentState(configPath)
	if err != nil {
		return fmt.Errorf("cannot read a valid existing authentication state: %w", err)
	}
	if state.Version != stateVersion || state.Phase != "enrolled" {
		return errors.New("recovery requires enrolled named accounts; it cannot perform initial setup or state migration")
	}
	if _, err := os.Lstat(SetupSecretPath(configPath)); !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot confirm enrollment is complete; recovery will not remove a setup secret")
	}
	index := state.userIndex(username)
	if index < 0 || !state.Users[index].Enabled || state.Users[index].Role != RoleAdministrator {
		return errors.New("the selected username must be an existing enabled administrator")
	}

	salt, err := randomSalt()
	if err != nil {
		return err
	}
	user := &state.Users[index]
	user.PasswordSalt, user.PasswordHash = encode(salt), encode(hashSecret(password, salt))
	if err := persistState(configPath, state); err != nil {
		return fmt.Errorf("password reset write could not be confirmed; do not retry blindly: %w", err)
	}
	readback, err := loadCurrentState(configPath)
	if err != nil || !sameState(state, readback) {
		return errors.New("password reset readback could not be confirmed; do not retry blindly")
	}
	return nil
}
