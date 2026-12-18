package main

import (
	"crypto/ed25519"
	"net"
	"sync"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// 编译期内置的固定 host key 种子：不落盘，且客户端不会因程序重启
// 出现 known_hosts 冲突或 PuTTY/WinSCP 的"主机密钥已更改"提示。
var hostKeySeed = [32]byte{
	0x53, 0x73, 0x68, 0x2d, 0x54, 0x65, 0x6d, 0x70,
	0x46, 0x69, 0x78, 0x65, 0x64, 0x48, 0x6f, 0x73,
	0x74, 0x4b, 0x65, 0x79, 0x53, 0x65, 0x65, 0x64,
	0x31, 0x32, 0x30, 0x31, 0x31, 0x31, 0x32, 0x41,
}

func fixedHostSigner() (gliderssh.Signer, error) {
	priv := ed25519.NewKeyFromSeed(hostKeySeed[:])
	return gossh.NewSignerFromKey(priv)
}

// sessionLimiter 按会话类型互斥：交互/执行类与 SFTP 类各允许 1 个。
// epoch 用于区分「密码更新前占用槽的旧会话」与「更新后建立的新会话」：
// 旧会话被强制断链后其收尾动作仍会异步跑到，若直接减计数会误删新会话的槽。
type sessionLimiter struct {
	mu                sync.Mutex
	shell, sftp       int
	maxShell, maxSftp int
	epoch             uint64
}

func newSessionLimiter(maxShell, maxSftp int) *sessionLimiter {
	return &sessionLimiter{maxShell: maxShell, maxSftp: maxSftp}
}

// acquire 返回本次占用所属的 epoch，释放时必须原样带回。
func (l *sessionLimiter) acquire(kind string) (uint64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch kind {
	case "shell":
		if l.shell >= l.maxShell {
			return 0, false
		}
		l.shell++
	case "sftp":
		if l.sftp >= l.maxSftp {
			return 0, false
		}
		l.sftp++
	default:
		return 0, false
	}
	return l.epoch, true
}

func (l *sessionLimiter) release(kind string, epoch uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if epoch != l.epoch {
		return // 旧会话断链后的迟到收尾，不再影响当前会话
	}
	switch kind {
	case "shell":
		if l.shell > 0 {
			l.shell--
		}
	case "sftp":
		if l.sftp > 0 {
			l.sftp--
		}
	}
}

// reset 立即清空全部会话槽并开启新纪元，使被切断的旧会话不再占用资源。
func (l *sessionLimiter) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.epoch++
	l.shell, l.sftp = 0, 0
}

func (l *sessionLimiter) total() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.shell + l.sftp
}

// trackedConn 在底层 TCP 连接关闭时自动从活跃表移除。Close 可能被 SSH 层、
// 客户端断开、密码更新三处重复调用，用 once 保证只做一次记账与关闭。
type trackedConn struct {
	net.Conn
	once    sync.Once
	err     error
	onClose func()
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		c.onClose()
	})
	return c.err
}

func (a *App) trackConn(c net.Conn) net.Conn {
	// 弱网下 NAT/防火墙可能因连接空闲超时踢掉 TCP 会话，导致工程师挂机
	// 调试时静默掉线。启用内核 TCP keepalive，周期探测保活，防止被踢。
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	remote := c.RemoteAddr().String()
	tc := &trackedConn{Conn: c}
	tc.onClose = func() {
		a.connMu.Lock()
		delete(a.conns, tc)
		a.connMu.Unlock()
		// 连接结束即把该连接的审计日志收尾落盘。
		a.closeAudit(remote)
		// 明确提示连接已断开，避免工程师误以为会话还在、输入没反应。
		a.logger.Event("连接已断开 (来自 %s)", remote)
	}
	a.connMu.Lock()
	if a.conns == nil {
		a.conns = make(map[*trackedConn]struct{})
	}
	a.conns[tc] = struct{}{}
	a.connMu.Unlock()
	return tc
}

// dropConnections 关闭更新密码前建立的全部连接（含尚未完成认证的），
// 返回切断条数。清空活跃表之后再逐条 Close，期间进来的新连接不会被误杀。
func (a *App) dropConnections() int {
	a.connMu.Lock()
	list := make([]*trackedConn, 0, len(a.conns))
	for c := range a.conns {
		list = append(list, c)
	}
	a.conns = make(map[*trackedConn]struct{})
	a.connMu.Unlock()
	for _, c := range list {
		_ = c.Close()
	}
	return len(list)
}

// userOK 未指定 -user 时不限制用户名（默认行为），指定后只接受该用户名。
func (a *App) userOK(user string) bool {
	return a.cfg.User == "" || user == a.cfg.User
}

func (a *App) newServer() (*gliderssh.Server, error) {
	signer, err := fixedHostSigner()
	if err != nil {
		return nil, err
	}

	srv := &gliderssh.Server{
		Handler: a.handleSession,
		// 记录每一条 TCP 连接，密码更新时可一次性全部切断。
		ConnCallback: func(ctx gliderssh.Context, c net.Conn) net.Conn {
			return a.trackConn(c)
		},
		SubsystemHandlers: map[string]gliderssh.SubsystemHandler{
			"sftp": a.handleSFTP,
		},
		PasswordHandler: func(ctx gliderssh.Context, pwd string) bool {
			ok := pwd == a.currentPassword() && a.userOK(ctx.User())
			if ok {
				a.logger.Event("认证成功 (来自 %s, 用户 %s)", ctx.RemoteAddr(), ctx.User())
			} else {
				a.logger.Event("认证失败 (来自 %s, 用户 %s)", ctx.RemoteAddr(), ctx.User())
			}
			return ok
		},
		HostSigners: []gliderssh.Signer{signer},
		Version:     "ssh-temp_1.2",
	}
	return srv, nil
}
