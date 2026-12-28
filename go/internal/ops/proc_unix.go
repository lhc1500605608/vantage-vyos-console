//go:build !windows

package ops

import "os/exec"

func configureCommand(_ *exec.Cmd) {}
