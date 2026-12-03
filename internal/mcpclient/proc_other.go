//go:build !unix

package mcpclient

import "os/exec"

// ConfigureProcessGroup is a no-op on non-Unix platforms.
func ConfigureProcessGroup(_ *exec.Cmd) {}

// KillProcessGroup terminates the spawned MCP server process.
func KillProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
