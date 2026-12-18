//go:build windows

package main

import (
	"bufio"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
)

var (
	kernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleOutputCP    = kernel32.NewProc("SetConsoleOutputCP")
	procSetConsoleCP          = kernel32.NewProc("SetConsoleCP")
	procSetConsoleCtrlHandler = kernel32.NewProc("SetConsoleCtrlHandler")
)

var (
	stdinFallback     *bufio.Reader
	stdinFallbackOnce sync.Once
)

// fallbackReader 供 stdin 被重定向（管道/文件）时复用，避免重复创建 reader 预读丢字节。
func fallbackReader() *bufio.Reader {
	stdinFallbackOnce.Do(func() { stdinFallback = bufio.NewReader(os.Stdin) })
	return stdinFallback
}

func SetupConsole() {
	_, _, _ = procSetConsoleOutputCP.Call(65001)
	_, _, _ = procSetConsoleCP.Call(65001)
}

// RegisterCtrlHandler 捕获 CTRL_CLOSE / CTRL_C / CTRL_BREAK / LOGOFF / SHUTDOWN。
// Go 的 signal.Notify 收不到 CTRL_CLOSE_EVENT，只能走 Win32 HandlerRoutine。
func RegisterCtrlHandler(onQuit func()) {
	cb := syscall.NewCallback(func(ctrlType uintptr) uintptr {
		switch ctrlType {
		case 0, 1, 2, 5, 6:
			onQuit()
		}
		return 1
	})
	_, _, _ = procSetConsoleCtrlHandler.Call(cb, 1)
}

// ReadKeys 关掉控制台行输入，按 C / R / P 立即生效，无需回车。
// stdin 被重定向时没有控制台模式，降级为逐字节读取字节流。
func ReadKeys(onKey func(byte)) {
	h := windows.Stdin
	var old uint32
	if err := windows.GetConsoleMode(h, &old); err != nil {
		r := fallbackReader()
		for {
			b, err := r.ReadByte()
			if err != nil {
				return
			}
			onKey(b)
		}
	}
	_ = windows.SetConsoleMode(h, old&^0x0002) // ENABLE_LINE_INPUT
	defer windows.SetConsoleMode(h, old)

	buf := make([]byte, 1)
	for {
		var n uint32
		if err := windows.ReadFile(h, buf, &n, nil); err != nil || n == 0 {
			return
		}
		onKey(buf[0])
	}
}

// ReadPasswordLine 读取按 P 后输入的指定密码。控制台模式临时恢复行输入与回显，
// 读完再切回单键模式；stdin 被重定向时直接从共享 reader 读一行。
func ReadPasswordLine() (string, bool) {
	h := windows.Stdin
	var old uint32
	if err := windows.GetConsoleMode(h, &old); err != nil {
		line, err := fallbackReader().ReadString('\n')
		if err != nil && len(line) == 0 {
			return "", false
		}
		return strings.TrimRight(line, "\r\n"), true
	}

	_ = windows.SetConsoleMode(h, old|0x0002|0x0004) // LINE_INPUT + ECHO_INPUT
	defer windows.SetConsoleMode(h, old&^0x0002)     // 恢复单键模式

	buf := make([]byte, 1)
	var sb strings.Builder
	for {
		var n uint32
		if err := windows.ReadFile(h, buf, &n, nil); err != nil || n == 0 {
			return "", false
		}
		c := buf[0]
		if c == '\r' || c == '\n' {
			break
		}
		if c == 0x03 { // Ctrl+C
			return "", false
		}
		sb.WriteByte(c)
		if sb.Len() > 513 {
			return "", false
		}
	}
	return sb.String(), true
}

func CopyToClipboard(text string) error {
	cmd := exec.Command("clip.exe")
	cmd.Stdin = strings.NewReader(text)
	hideCmdWindow(cmd)
	return cmd.Run()
}

// OpenFileWithDefault 用系统默认关联程序打开文件（如记事本看日志）。
// 走 rundll32 的文件协议处理器，不弹黑窗、不依赖固定路径的 notepad。
func OpenFileWithDefault(path string) error {
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", path)
	hideCmdWindow(cmd)
	return cmd.Start()
}

func hideCmdWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}
