//go:build !linux

package main

import (
	"errors"
	"os"
)

const (
	defaultSocket = "/run/relay42-control.sock"
	adminHashPath = "/etc/relay42/admin.hash"
)

func syncDirectory(*os.File) error { return nil }

func runHost([]string) error {
	return errors.New("Gastgeberbefehle benötigen Ubuntu Linux")
}
