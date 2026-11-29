//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
)

// noFollow keeps the log file from being opened through a planted symlink.
const noFollow = syscall.O_NOFOLLOW

// detach puts the helper in its own session so it outlives the terminal.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

// alive reports whether a process with this pid exists.
func alive(pid int) bool { return pid > 1 && syscall.Kill(pid, 0) == nil }

func checkPrivateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s belongs to another user", dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is accessible to other users (mode %o); run: chmod 700 %s", dir, fi.Mode().Perm(), dir)
	}
	return nil
}

// underWSL reports a Linux running inside Windows, where the browser is on the Windows side.
func underWSL() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if os.Getenv("WSL_DISTRO_NAME") != "" {
		return true
	}
	b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return strings.Contains(strings.ToLower(string(b)), "microsoft")
}

func graphicalSession() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return false
	}
	return runtime.GOOS == "darwin" || underWSL() || os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DISPLAY") != ""
}

// browserCommand opens a URL in the user's browser. The URL is always a
// separate argument, never part of a shell command line.
func browserCommand(url string) *exec.Cmd {
	switch {
	case runtime.GOOS == "darwin":
		return exec.Command("open", url)
	case underWSL():
		if p, err := exec.LookPath("wslview"); err == nil {
			return exec.Command(p, url)
		}
		return exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url)
	}
	return exec.Command("xdg-open", url)
}
