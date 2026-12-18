//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/UserExistsError/conpty"
	gliderssh "github.com/gliderlabs/ssh"
)

// ConPTY 只接受合理尺寸的窗口；异常尺寸（0、65535）不传给系统 API。
const maxPtyDimension = 1024

func runPTY(s gliderssh.Session, cmdLine, workDir string, release func(), audit *auditLog) {
	ptyReq, winch, _ := s.Pty()
	w, h := ptyReq.Window.Width, ptyReq.Window.Height
	if w <= 0 || w > maxPtyDimension {
		w = 80
	}
	if h <= 0 || h > maxPtyDimension {
		h = 24
	}

	cpty, err := conpty.Start(cmdLine,
		conpty.ConPtyDimensions(w, h),
		conpty.ConPtyWorkDir(workDir))
	if err != nil && cmdLine != "cmd.exe" {
		// powershell 启动失败时回退 cmd.exe
		cpty, err = conpty.Start("cmd.exe",
			conpty.ConPtyDimensions(w, h),
			conpty.ConPtyWorkDir(workDir))
	}
	if err != nil {
		fmt.Fprintln(s.Stderr(), "ConPTY 启动失败："+err.Error())
		return
	}

	ctx := s.Context()
	// Close 只能调用一次：重复关闭伪控制台会再次释放已关闭的句柄。
	var closeOnce sync.Once
	closeCPTY := func() {
		closeOnce.Do(func() {
			// ClosePseudoConsole 只关闭伪控制台，不保证结束附加的 cmd.exe；
			// 显式终止进程，避免客户机关闭工具后残留 cmd.exe/conhost.exe。
			if proc, err := os.FindProcess(cpty.Pid()); err == nil {
				_ = proc.Kill()
				_ = proc.Release()
			}
			_ = cpty.Close()
		})
	}
	defer closeCPTY()

	// 客户端断开时关闭伪控制台并强制关闭 channel，解阻塞可能卡在 SSH
	// 流控窗口里的写入；否则 runPTY 不返回，会话槽会被永久占用。
	go func() {
		<-ctx.Done()
		closeCPTY()
		_ = s.Close()
	}()

	if winch != nil {
		go func() {
			for {
				select {
				case win, ok := <-winch:
					if !ok {
						return
					}
					if win.Width > 0 && win.Height > 0 &&
						win.Width <= maxPtyDimension && win.Height <= maxPtyDimension {
						_ = cpty.Resize(win.Width, win.Height)
					}
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// 客户端关闭本 session 的输入侧但整条 SSH 连接仍然存活时（连接复用、
	// 客户端关闭一个终端标签），ctx.Done 不会触发；此时若 cmd 没有输出，
	// 下面的 io.Copy(s, cpty) 会一直阻塞在读端，shell 槽被永久占用。
	// stdin 读端返回 EOF 是这种情况下唯一可靠的收尾信号。
	stdinDone := make(chan struct{})
	go func() {
		// TeeReader 把客户端敲入的字节同步送给审计日志提取命令。
		var in io.Reader = s
		if audit != nil {
			in = io.TeeReader(s, auditInput{l: audit})
		}
		_, _ = io.Copy(cpty, in)
		close(stdinDone)
	}()
	copyDone := make(chan struct{})
	go func() {
		// MultiWriter 在回传客户端的同时留存终端输出。
		var out io.Writer = s
		if audit != nil {
			out = io.MultiWriter(s, auditOutput{l: audit})
		}
		_, _ = io.Copy(out, cpty)
		close(copyDone)
	}()

	// 工程师在终端里敲 exit 时 shell 进程会退出，但 ConPTY 的输出管道不保证
	// 返回 EOF，只等 copyDone 会让会话一直挂着：客户端收不到结束、shell 槽
	// 不释放，表现就是「掉线之后再也连不上」。Wait 直接盯进程句柄，是唯一
	// 可靠的收尾信号；退出码也顺带回传给客户端。
	exited := make(chan uint32, 1)
	go func() {
		code, err := cpty.Wait(ctx)
		if err != nil {
			return // ctx 已取消，交给 ctx.Done 分支收尾
		}
		exited <- code
	}()

	select {
	case <-copyDone:
	case code := <-exited:
		// 留一点时间把 exit 之前的最后一批输出写完，再主动结束 SSH session。
		// 槽必须在 Exit 之前释放：客户端一收到 exit-status 就可能立刻重连，
		// 此时若还占着槽，重连会被误拒，表现就是「掉线后连不回来」。
		time.Sleep(200 * time.Millisecond)
		release()
		_ = s.Exit(int(code))
		select {
		case <-copyDone:
		case <-time.After(2 * time.Second):
		}
	case <-stdinDone:
		// 留一点时间把最后一批输出写完，然后主动收尾释放会话槽。
		time.Sleep(200 * time.Millisecond)
		closeCPTY()
		select {
		case <-copyDone:
		case <-time.After(2 * time.Second):
		}
	case <-ctx.Done():
	}
}
