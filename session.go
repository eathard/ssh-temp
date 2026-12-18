package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
)

func (a *App) handleSession(s gliderssh.Session) {
	remote := s.RemoteAddr().String()

	epoch, ok := a.limiter.acquire("shell")
	if !ok {
		fmt.Fprintln(s.Stderr(), "已有 1 个终端/执行会话，同类型第二个会话被拒绝")
		a.logger.Event("拒绝第二个终端/执行会话 (来自 %s)", remote)
		return
	}
	a.lastActiv.Store(time.Now().Unix())
	audit := a.auditFor(remote)
	// 审计已开启却拿不到日志实例，说明这条会话不会记录。记一行让现场
	// 能立刻判断是审计没接入还是没收到命令，不必翻代码。
	if audit == nil && a.cfg.Audit {
		a.logger.Event("审计未接入本会话 (来自 %s)", remote)
	}

	raw := s.RawCommand()
	if raw != "" {
		a.logger.Event("执行会话已连接 (来自 %s): %s", remote, raw)
		code := a.runExec(s, raw, audit)
		// 客户端收到 exit-status 时槽必须已释放；若等 handler 返回后再由
		// defer 释放，紧接着的下一条串行命令会撞上竞态被误拒。
		a.limiter.release("shell", epoch)
		a.lastActiv.Store(time.Now().Unix())
		// 库在 handler 返回后会再调 Exit(0)，Exit 内部会忽略重复调用。
		_ = s.Exit(code)
		a.logger.Event("执行结束，退出码 %d", code)
		return
	}

	// 客户端收到 exit-status 时槽必须已释放；若等 runPTY 返回后再由 defer
	// 释放，紧接着的重连会撞上竞态被误拒。release 传进 runPTY，在它主动
	// 发送退出码之前调用；runPTY 正常返回后这里再兜底一次。
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			a.limiter.release("shell", epoch)
			a.lastActiv.Store(time.Now().Unix())
		})
	}
	defer release()
	cmdLine := a.shellCommandLine()
	// 审计日志的命令行前缀标明当前会话用的 shell：PowerShell 用 PS、cmd 用 cmd，
	// 让现场一眼看出命令是在哪种 shell 下执行的。
	if audit != nil {
		if strings.HasPrefix(cmdLine, "cmd") {
			audit.setShellPrefix("cmd")
		} else {
			audit.setShellPrefix("PS")
		}
	}
	a.logger.Event("终端会话已连接 (来自 %s)", remote)
	runPTY(s, cmdLine, a.cfg.ExeDir, release, audit)
	a.logger.Event("终端会话结束")
}

func (a *App) runExec(s gliderssh.Session, raw string, audit *auditLog) int {
	started := time.Now()
	// 先把子进程输出收进内存，再按 stdout / stderr 分别写回 SSH channel，
	// 最后发 EOF；否则 Exit() 关闭 channel 时客户端可能收不到最后一批数据。
	var stdout, stderr bytes.Buffer
	code := 0

	trimmed := strings.TrimSpace(raw)
	if trimmed == "scp" || strings.HasPrefix(trimmed, "scp ") {
		fmt.Fprintln(&stderr, "不支持 legacy scp（scp -O）的 exec 通道；请使用 sftp，或 OpenSSH 默认的 scp（走 SFTP 子系统）")
		code = 1
	} else {
		// 客户端断开时取消命令：否则长命令会继续占用会话槽直到自己结束。
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-s.Context().Done():
				cancel()
			case <-ctx.Done():
			}
		}()

		cmd := exec.CommandContext(ctx, "cmd.exe", "/c", raw)
		cmd.Dir = a.cfg.ExeDir
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		hideCmdWindow(cmd)

		if err := cmd.Run(); err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				fmt.Fprintln(&stderr, "执行失败："+err.Error())
				code = 1
			}
		}
	}

	if stdout.Len() > 0 {
		if n, err := s.Write(stdout.Bytes()); err != nil || n != stdout.Len() {
			a.logger.Event("exec stdout 回传异常：%d/%d %v", n, stdout.Len(), err)
		}
	}
	if stderr.Len() > 0 {
		if n, err := s.Stderr().Write(stderr.Bytes()); err != nil || n != stderr.Len() {
			a.logger.Event("exec stderr 回传异常：%d/%d %v", n, stderr.Len(), err)
		}
	}
	// 先发 EOF 通知客户端 stdout/stderr 已写完，再留一点时间让客户端消费完
	// CHANNEL_DATA，否则 Exit() 关闭 channel 时最后一批输出可能丢失。
	_ = s.CloseWrite()
	time.Sleep(25 * time.Millisecond)

	if audit != nil {
		audit.recordExec(raw, stdout.Bytes(), stderr.Bytes(), code, started)
	}
	return code
}

func (a *App) shellCommandLine() string {
	switch a.cfg.Shell {
	case "cmd":
		return "cmd.exe"
	case "powershell":
		return "powershell.exe -NoLogo -NoProfile"
	default:
		// auto：powershell 优先，不存在则回退 cmd。
		if _, err := exec.LookPath("powershell.exe"); err == nil {
			return "powershell.exe -NoLogo -NoProfile"
		}
		return "cmd.exe"
	}
}
