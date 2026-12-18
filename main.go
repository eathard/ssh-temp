package main

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
)

const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"

// Config 是全部命令行参数的定型结果。
type Config struct {
	Port         int
	PortExplicit bool
	IdleMinutes  int
	Shell        string
	Root         string
	LogName      string
	Password     string
	User         string
	Audit        bool
	ExeDir       string
	ExePath      string
}

// App 保存本次进程的全部状态，进程结束即消失。
type App struct {
	cfg Config

	mu            sync.RWMutex
	password      string
	passwordFixed bool // true 表示当前密码由运维指定，false 表示随机生成

	// 当前生效的连接地址。端口顺延或密码轮换后重新打印，界面与日志
	// 始终只认最新的一块信息，避免工程师重连时拿错端口或旧密码。
	infoMu        sync.Mutex
	connectTarget string
	connectPort   int

	logger    *Logger
	limiter   *sessionLimiter
	srv       *gliderssh.Server
	ln        net.Listener
	port      int
	done      chan string
	quitOnce  sync.Once
	lastActiv atomic.Int64

	// 活跃 TCP 连接表。更新密码时整表关闭，旧连接立刻断开。
	connMu sync.Mutex
	conns  map[*trackedConn]struct{}

	// 审计模式：按客户端连接各持有一份审计日志，连接关闭即落盘。
	// audits 以客户端地址索引，auditByPath 以文件名索引，同秒同 IP 复用实例。
	auditMu     sync.Mutex
	audits      map[string]*auditLog
	auditByPath map[string]*auditLog
}

func newPassword() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand 不可用时退化为时间种子，保证工具仍能启动。
		for i := range b {
			b[i] = byte(time.Now().UnixNano()>>uint(i%8*8)) ^ byte(i*31)
		}
	}
	out := make([]byte, len(b))
	for i, v := range b {
		out[i] = passwordAlphabet[int(v)%len(passwordAlphabet)]
	}
	return string(out)
}

func (a *App) currentPassword() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.password
}

func (a *App) passwordInfo() (string, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.password, a.passwordFixed
}

// validatePassword 只排除会破坏终端显示与认证的控制字符，长度上限防止误粘贴大段文本。
func validatePassword(p string) error {
	if len(p) > 512 {
		return fmt.Errorf("长度不得超过 512 字节（当前 %d）", len(p))
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return fmt.Errorf("不得包含换行、Tab、NUL 等控制字符")
		}
	}
	return nil
}

// validateUser 只排除会破坏终端显示与 ssh 命令行的字符：控制字符、空白与 @。
// 留空表示不限制用户名。
func validateUser(u string) error {
	if len(u) > 256 {
		return fmt.Errorf("长度不得超过 256 字节（当前 %d）", len(u))
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("不得包含换行、Tab、NUL 等控制字符")
		}
		if c == ' ' || c == '@' {
			return fmt.Errorf("不得包含空格与 @")
		}
	}
	return nil
}

// loginUser 返回连接信息里展示的用户名。未指定 -user 时沿用默认展示的 temp，
// 此时服务端不限制用户名，工程师用任何用户名都能连。
func (a *App) loginUser() string {
	if a.cfg.User != "" {
		return a.cfg.User
	}
	return "temp"
}

// setPassword 更新当前生效密码：先让新密码生效，再立刻切断用旧密码建立的
// 全部连接、清空会话槽，然后整块重新打印连接信息，等待工程师用新密码连接。
func (a *App) setPassword(pwd string, fixed bool, event string) {
	a.mu.Lock()
	a.password, a.passwordFixed = pwd, fixed
	a.mu.Unlock()

	// 关闭 TCP 连接是同步动作，调用返回时旧连接已不可再用；会话内残留的
	// ConPTY / 子进程 / 文件句柄由各 handler 的连接断开分支自行收尾。
	dropped := a.dropConnections()
	// 立即释放槽位并开启新纪元，旧会话迟到的 release 不会再占用新会话资源。
	a.limiter.reset()
	a.lastActiv.Store(time.Now().Unix())

	a.logger.Password(pwd)
	a.logger.Event(event)
	a.logger.Event("已切断 %d 个旧连接，终端与文件传输会话槽已全部释放，等待工程师用新密码连接", dropped)
	a.printConnectBlock("连接信息已更新，请以此为准（旧密码已失效、旧连接已切断）")
	a.logConnectInfo()
}

func (a *App) rotatePassword() {
	a.setPassword(newPassword(), false, "密码已重新生成（随机）")
}

func (a *App) quit(reason string) {
	a.quitOnce.Do(func() {
		select {
		case a.done <- reason:
		default:
		}
	})
}

func main() {
	cfg := parseConfig()
	SetupConsole()

	app := &App{
		cfg:     cfg,
		logger:  newLogger(cfg.ExeDir, cfg.LogName),
		limiter: newSessionLimiter(1, 1),
		done:    make(chan string, 1),
	}
	if cfg.Password != "" {
		app.password, app.passwordFixed = cfg.Password, true
	} else {
		app.password = newPassword()
	}
	app.lastActiv.Store(time.Now().Unix())

	_, egress := localIPv4()
	app.connectTarget = egress
	if app.connectTarget == "" {
		app.connectTarget = "127.0.0.1"
	}

	ln, port, err := listen(cfg.Port, cfg.PortExplicit)
	if err != nil {
		fmt.Println("启动失败：", err)
		fmt.Println("按回车键退出……")
		fmt.Scanln()
		return
	}
	app.ln, app.port = ln, port
	app.connectPort = port

	srv, err := app.newServer()
	if err != nil {
		fmt.Println("服务端装配失败：", err)
		return
	}
	app.srv = srv

	// 关闭窗口 / Ctrl+C / Ctrl+Break 都走这里，Go 的 signal.Notify 收不到 CTRL_CLOSE_EVENT。
	RegisterCtrlHandler(func() { app.quit("客户关闭窗口或按下 Ctrl+C") })

	// 普通权限下会失败，静默跳过，依赖客户点系统弹窗。
	if err := AddFirewallRule(port); err != nil {
		app.logger.Event("未添加防火墙规则（普通权限）：%v", err)
	} else {
		app.logger.Event("已添加防火墙放行规则")
	}

	app.printBanner()
	app.logger.Password(app.currentPassword())
	if app.passwordFixed {
		app.logger.Event("本次使用指定登录密码")
	} else {
		app.logger.Event("本次随机生成 16 位登录密码")
	}
	app.logger.Event(fmt.Sprintf("启动完成，监听端口 %d", port))
	app.logConnectInfo()

	go ReadKeys(func(k byte) {
		switch k {
		case 'c', 'C':
			if err := CopyToClipboard(app.currentPassword()); err != nil {
				fmt.Println("复制失败：", err)
			} else {
				fmt.Println("密码已复制到剪贴板")
			}
		case 'l', 'L':
			// 优先打开最新审计日志（2026*.log），未开启审计时回退主日志。
			auditPath := latestAuditLog(app.cfg.ExeDir)
			var logPath string
			var label string
			if auditPath != "" {
				logPath = auditPath
				label = "审计日志"
			} else if app.cfg.LogName != "" {
				logPath = filepath.Join(app.cfg.ExeDir, app.cfg.LogName)
				label = "主日志"
			} else {
				fmt.Println("无日志可打开（审计未开启且主日志已禁用）")
				return
			}
			if err := OpenFileWithDefault(logPath); err != nil {
				fmt.Println("打开"+label+"失败：", err)
			} else {
				fmt.Println("已用系统默认程序打开"+label+"：", logPath)
			}
		case 'r', 'R':
			app.rotatePassword()
		case 'p', 'P':
			fmt.Print("请输入要指定的登录密码（回车确认，直接回车取消）：")
			pwd, ok := ReadPasswordLine()
			fmt.Println()
			if !ok || strings.TrimSpace(pwd) == "" {
				fmt.Println("已取消，密码未改变")
				return
			}
			if err := validatePassword(pwd); err != nil {
				fmt.Println("密码无效：", err)
				return
			}
			app.setPassword(pwd, true, "已改为指定登录密码")
		}
	})

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, gliderssh.ErrServerClosed) {
			app.logger.Event("服务异常：%v", err)
			app.quit("服务异常")
		}
	}()

	if cfg.IdleMinutes > 0 {
		go app.idleWatcher()
	}

	reason := <-app.done

	// Windows 的 CTRL_CLOSE_EVENT 只给约 5 秒，超时直接结束进程。
	timer := time.AfterFunc(5*time.Second, func() { os.Exit(0) })
	app.cleanup(reason)
	timer.Stop()
}

func (a *App) cleanup(reason string) {
	a.logger.Event("退出：" + reason)
	if a.srv != nil {
		_ = a.srv.Close()
	}
	if a.ln != nil {
		_ = a.ln.Close()
	}
	// 审计日志先收尾落盘，再去动防火墙：关窗口时系统只给约 5 秒，netsh 枚举
	// 全部规则可能很慢，放在它后面的话最后一段命令块会丢。
	a.closeAllAudits()
	RemoveFirewallRule(a.port)
	RemoveRulesByExe(a.cfg.ExePath)
	if a.cfg.LogName != "" {
		fmt.Println("清理完成；日志保留于", filepath.Join(a.cfg.ExeDir, a.cfg.LogName))
		fmt.Println("若曾点过防火墙弹窗，请到 Windows 安全中心 → 允许应用通过防火墙 → 更改设置，取消勾选本程序")
	} else {
		fmt.Println("清理完成")
	}
	a.logger.Close()
}

func (a *App) idleWatcher() {
	limit := time.Duration(a.cfg.IdleMinutes) * time.Minute
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for range tick.C {
		if a.limiter.total() > 0 {
			a.lastActiv.Store(time.Now().Unix())
			continue
		}
		if time.Since(time.Unix(a.lastActiv.Load(), 0)) >= limit {
			a.quit(fmt.Sprintf("空闲超过 %d 分钟", a.cfg.IdleMinutes))
			return
		}
	}
}

func parseConfig() Config {
	port := flag.Int("port", 2222, "监听端口，1-65535")
	idle := flag.Int("idle", 120, "空闲超时（分钟），0=永不超时")
	shell := flag.String("shell", "auto", "交互 shell: auto / powershell / cmd")
	root := flag.String("root", "", "SFTP 根目录，默认 exe 所在目录")
	logName := flag.String("log", "ssh-temp.log", "日志文件名，传空字符串禁用")
	password := flag.String("password", "", "指定登录密码，留空则随机生成 16 位")
	user := flag.String("user", "", "指定登录用户名，留空则不限制用户名（默认行为）")
	audit := flag.Bool("audit", false, "开启审计模式：按连接生成 日期_时间_客户端IP.log，一条命令一个块，只记时间、命令与结果")
	flag.Parse()

	explicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "port" {
			explicit = true
		}
	})

	exePath, err := os.Executable()
	if err != nil {
		exePath, _ = filepath.Abs(os.Args[0])
	}
	exeDir := filepath.Dir(exePath)

	if *port < 1 || *port > 65535 {
		fmt.Println("端口超出范围：", *port)
		os.Exit(1)
	}
	if *idle < 0 {
		fmt.Println("空闲超时不能为负数")
		os.Exit(1)
	}
	if *shell != "auto" && *shell != "powershell" && *shell != "cmd" {
		fmt.Println("-shell 只支持 auto / powershell / cmd")
		os.Exit(1)
	}
	if err := validatePassword(*password); err != nil {
		fmt.Println("-password 无效：", err)
		os.Exit(1)
	}
	if err := validateUser(*user); err != nil {
		fmt.Println("-user 无效：", err)
		os.Exit(1)
	}

	rootDir := exeDir
	if *root != "" {
		abs, err := filepath.Abs(*root)
		if err != nil {
			fmt.Println("-root 无效：", err)
			os.Exit(1)
		}
		rootDir = abs
	}

	return Config{
		Port:         *port,
		PortExplicit: explicit,
		IdleMinutes:  *idle,
		Shell:        *shell,
		Root:         rootDir,
		LogName:      *logName,
		Password:     *password,
		User:         *user,
		Audit:        *audit,
		ExeDir:       exeDir,
		ExePath:      exePath,
	}
}

func listen(base int, explicit bool) (net.Listener, int, error) {
	tries := 10
	if explicit {
		tries = 1
	}
	var lastErr error
	for i := 0; i < tries; i++ {
		p := base + i
		if p > 65535 {
			break
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", p))
		if err == nil {
			return ln, p, nil
		}
		lastErr = err
	}
	return nil, 0, fmt.Errorf("端口 %d 不可用：%v", base, lastErr)
}

func localIPv4() ([]string, string) {
	var addrs []string
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			ia, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range ia {
				ipnet, ok := addr.(*net.IPNet)
				if !ok {
					continue
				}
				ip4 := ipnet.IP.To4()
				if ip4 == nil || ip4.IsLoopback() {
					continue
				}
				addrs = append(addrs, ip4.String())
			}
		}
	}

	egress := ""
	if c, err := net.Dial("udp", "8.8.8.8:80"); err == nil {
		if u, ok := c.LocalAddr().(*net.UDPAddr); ok {
			egress = u.IP.String()
		}
		_ = c.Close()
	}
	if egress == "" && len(addrs) > 0 {
		egress = addrs[0]
	}
	return addrs, egress
}

func (a *App) printBanner() {
	addrs, egress := localIPv4()
	fmt.Println("==== 远程协助工具（请保持本窗口打开）====")
	if len(addrs) == 0 {
		fmt.Println("本机地址: 未检测到非回环 IPv4")
	} else {
		var parts []string
		for _, ip := range addrs {
			if ip == egress {
				parts = append(parts, ip+" (默认出口)")
			} else {
				parts = append(parts, ip+" (其它网卡)")
			}
		}
		fmt.Println("本机地址:", strings.Join(parts, " / "))
	}
	fmt.Println("工程师连接用 IP 以客户提供的公网 IP 为准")
	fmt.Println("监听端口:", a.port)
	if a.cfg.User != "" {
		fmt.Println("登录用户名: 仅接受", a.cfg.User)
	} else {
		fmt.Println("登录用户名: 不限制（用 -user 启动可指定）")
	}
	a.printConnectBlock("当前连接信息（请以此为准）")
	fmt.Println("支持：远程终端 + 文件传输(sftp)")
	fmt.Println("SFTP 可访问范围:", a.cfg.Root)
	if a.cfg.Audit {
		fmt.Println("审计模式: 已开启；命令与结果写入", a.cfg.ExeDir, "下的 日期_时间_客户端IP.log（有命令才生成文件）")
	} else {
		fmt.Println("审计模式: 未开启（需要记录命令与结果时，用 -audit 启动）")
	}
	fmt.Println("提示：若弹出 Windows 防火墙提示，请勾选并允许访问")
	fmt.Println()
	fmt.Println("等待工程师连接……")
}

// printConnectBlock 打印当前唯一生效的连接信息。端口顺延或密码轮换后
// 重新打印，工程师重连时照最新这一块执行即可，不会拿错端口或旧密码。
func (a *App) printConnectBlock(title string) {
	a.infoMu.Lock()
	defer a.infoMu.Unlock()
	target, port := a.connectTarget, a.connectPort
	pwd, fixed := a.passwordInfo()
	source := "随机生成 16 位"
	if fixed {
		source = "指定密码"
	}
	fmt.Println("---- " + title + " ----")
	fmt.Printf("连接密码: %s      [%s]\n", pwd, source)
	fmt.Printf("工程师请执行: ssh -p %d %s@%s\n", port, a.loginUser(), target)
	fmt.Println("          （客户在路由器后时，请把上面的地址换成客户公网 IP）")
	fmt.Println("          [按 C 复制 / 按 R 换随机密码 / 按 P 指定新密码 / 按 L 打开日志]")
	if a.cfg.LogName != "" {
		fmt.Println("（密码与连接命令同时已写入", a.cfg.LogName, "）")
	}
}

func (a *App) logConnectInfo() {
	a.infoMu.Lock()
	target, port := a.connectTarget, a.connectPort
	a.infoMu.Unlock()
	a.logger.Event("当前连接信息：ssh -p %d %s@%s", port, a.loginUser(), target)
}

// latestAuditLog 返回 exe 目录下修改时间最新的审计日志（文件名形如
// 20261113-234144_172.16.0.106.log），没有审计日志时返回空字符串。
func latestAuditLog(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var best string
	var bestTime time.Time
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !isAuditLogName(name) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(bestTime) {
			best = filepath.Join(dir, name)
			bestTime = info.ModTime()
		}
	}
	return best
}

// isAuditLogName 判断文件名是否符合审计日志格式：YYYYMMDD-HHMMSS_客户端IP.log。
// 按格式判断而不是写死年份，跨年后按 L 仍能找到最新的审计日志。
func isAuditLogName(name string) bool {
	if len(name) < 20 || name[8] != '-' || name[15] != '_' || !strings.HasSuffix(name, ".log") {
		return false
	}
	for i := 0; i < 8; i++ {
		if !isDigit(name[i]) {
			return false
		}
	}
	for i := 9; i < 15; i++ {
		if !isDigit(name[i]) {
			return false
		}
	}
	return true
}

// Logger 是唯一落盘物。写入失败自动降级为仅屏幕输出。
type Logger struct {
	mu       sync.Mutex
	path     string
	f        *os.File
	disabled bool
}

func newLogger(dir, name string) *Logger {
	l := &Logger{path: filepath.Join(dir, name)}
	if name == "" {
		l.disabled = true
		return l
	}

	empty := true
	if st, err := os.Stat(l.path); err == nil {
		empty = st.Size() == 0
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0666)
	if err != nil {
		l.disabled = true
		fmt.Println("[提示] 日志写入失败，已切换为仅屏幕输出：", err)
		return l
	}
	if empty {
		_, _ = f.Write([]byte{0xEF, 0xBB, 0xBF}) // UTF-8 BOM，老版记事本可读
	}
	l.f = f
	return l
}

func (l *Logger) Event(format string, args ...interface{}) {
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	fmt.Println(line)
	l.writeLine(line)
}

func (l *Logger) Password(pwd string) {
	l.writeLine(fmt.Sprintf("[%s] 连接密码: %s", time.Now().Format("15:04:05"), pwd))
}

func (l *Logger) writeLine(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.disabled || l.f == nil {
		return
	}
	if _, err := fmt.Fprintln(l.f, line); err != nil {
		l.disabled = true
		fmt.Println("[提示] 日志写入失败，已切换为仅屏幕输出：", err)
	}
}

func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
}
