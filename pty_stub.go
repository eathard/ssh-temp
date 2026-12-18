//go:build !windows

package main

import (
	"fmt"

	gliderssh "github.com/gliderlabs/ssh"
)

func runPTY(s gliderssh.Session, cmdLine, workDir string, _ func(), _ *auditLog) {
	fmt.Fprintln(s.Stderr(), "交互式终端需要 Windows ConPTY；当前为非 Windows 开发桩，exec 与 SFTP 仍可测试")
}
