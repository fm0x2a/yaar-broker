//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// A console child (ssh.exe) started by a GUI parent would open its own console window.
func hideWindow(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
}
