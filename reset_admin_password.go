// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"

	"astrax/internal/adminauth"
)

const recoveryUsage = `Usage: astrax reset-admin-password --config /absolute/config.json --username NAME --password-stdin

Stop AstraX first and run as its service account. Pipe one newline-terminated
password from a no-echo prompt. Do not pass passwords as arguments or type them
into this command's standard input directly.
`

func runResetAdminPassword(args []string, input io.Reader, output io.Writer) error {
	flags := flag.NewFlagSet("reset-admin-password", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "existing AstraX configuration path")
	username := flags.String("username", "", "existing enabled administrator")
	passwordStdin := flags.Bool("password-stdin", false, "read the new password from stdin")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err := io.WriteString(output, recoveryUsage)
		return err
	} else if err != nil || flags.NArg() != 0 || !*passwordStdin || *username == "" || !filepath.IsAbs(*configPath) || filepath.Clean(*configPath) != *configPath {
		return errors.New("invalid recovery arguments; use reset-admin-password --help")
	}
	if file, ok := input.(*os.File); ok {
		if info, err := file.Stat(); err != nil || info.Mode()&os.ModeCharDevice != 0 {
			return errors.New("direct terminal input is refused; pipe the password from a no-echo prompt")
		}
	}
	password, err := readRecoveryPassword(input)
	if err != nil {
		return err
	}
	if err := adminauth.ResetAdministratorPassword(*configPath, *username, password); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(output, "Administrator password reset. Start AstraX and sign in with the new password.")
	return nil
}

func readRecoveryPassword(input io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(input, adminauth.MaxPasswordBytes+2))
	defer clear(data)
	if err != nil || len(data) < 2 || len(data) > adminauth.MaxPasswordBytes+1 || data[len(data)-1] != '\n' ||
		!utf8.Valid(data) || bytes.ContainsAny(data[:len(data)-1], "\r\n\x00") {
		return "", errors.New("expected exactly one newline-terminated UTF-8 password on stdin")
	}
	return string(data[:len(data)-1]), nil
}
