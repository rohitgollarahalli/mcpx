//go:build unix

package stdio

import (
	"os/exec"
	"syscall"
)

// setProcessGroup puts the child in its own process group so killGroup can
// reach its descendants too.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killGroup kills the child's whole process group, falling back to the child
// alone. Errors are ignored: the group is usually already gone.
func killGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	if syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) != nil {
		_ = cmd.Process.Kill()
	}
}
