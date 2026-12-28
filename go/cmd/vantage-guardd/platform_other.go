//go:build !linux

package main

import "os"

func shutdownSignals() []os.Signal { return []os.Signal{os.Interrupt} }

func currentEUID() int { return -1 }

func ensureRuntimeDir(dir string) error {
	return os.MkdirAll(dir, 0o755)
}
