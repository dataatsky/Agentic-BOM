//go:build unix

package mcpclient

import (
	"os/exec"
	"syscall"
)

// ConfigureProcessGroup isolates a spawned MCP child command into its own process group
// so cleanup terminates both the wrapper (e.g. npx/uvx/sh) and all descendant processes.
func ConfigureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// KillProcessGroup terminates the spawned MCP server and its entire process group.
func KillProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	// Negative PID kills the entire process group (parent + any child node/python/sh processes).
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	_ = cmd.Process.Kill()
}
