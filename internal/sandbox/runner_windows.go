//go:build windows

package sandbox

import (
	"context"
	"os"
	"os/exec"
	"strconv"
)

func configureProcessGroup(_ *exec.Cmd) {}

func killProcessTree(proc *os.Process) error {
	if proc == nil {
		return os.ErrProcessDone
	}
	killCtx, cancel := context.WithTimeout(context.Background(), processKillTimeout)
	defer cancel()
	cmd := exec.CommandContext(killCtx, "taskkill", "/T", "/F", "/PID", strconv.Itoa(proc.Pid))
	if err := cmd.Run(); err == nil {
		return nil
	}
	return proc.Kill()
}
