package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const auditTimeLayout = "2006-01-02 15:04:05"

// auditRedraw 是 cleanTerminal 插入的内部标记：光标移回本行重绘输入行。
// 正常终端输出不会出现 0x01（cleanTerminal 会丢弃控制字符），可安全占用。
const auditRedraw = 0x01

// maxEscTail 是跨块暂存的未读完转义序列的长度上限。正常序列只有几个字节，
// 超过上限说明是收不到终结符的异常序列，直接丢弃，避免无限攒下去。
const maxEscTail = 4096

// auditLog 按「一条命令一个块」记录，观感与工程师在终端前台敲命令一致：
// 带时间戳的命令行，紧跟着这条命令的输出，再空一行进入下一条。
// 会话边界、客户端地址、文件名、控制序列、逐字符回显、提示符一律不写。
type auditLog struct {
	mu     sync.Mutex
	f      *os.File
	path   string
	closed bool
	opened bool // 文件只在第一条记录出现时才创建，避免留下空文件

	// 首次真正写入时提示文件路径，让现场能立刻确认日志在哪。
	onFirstWrite func(path string)

	// debug 用于把审计模块收到的输入/输出事件写进主日志，供现场定位
	// 「敲了命令却没生成」这类问题。正常路径不会打印（避免刷屏）。
	debug func(format string, args ...interface{})

	// 同秒同 IP 的多条连接共用同一个文件名，也共用同一个实例与句柄。
	refs int

	cmd            string   // 正在收集输出的命令；为空时输出不属于任何命令，直接丢弃
	lines          []string // 这条命令的输出行（仅 pending 确认前的暂存；真实输出即时落盘）
	ready          bool     // 已看到第一个提示符；之前的都是 shell 启动横幅与空行
	echoRest       string   // 命令回显被拆成多段时，还没匹配到的剩余部分
	pending        string   // 疑似被切断的回显后缀，等下一行确认后再决定留不留
	debugOutLogged bool     // 每条连接只记一次「收到输出块」，避免刷屏

	// quiet 表示当前命令块还没看到任何真实输出或提示符。粘贴多条命令时输入会
	// 先于全部输出到达，这时又回车就不能立刻收尾当前块，否则它的输出会记到
	// 后一条命令名下。
	quiet bool

	// next 是已回车、还没开始的命令，按回车顺序排列。输出里出现提示符或
	// 下一条命令的回显时才把队首变成当前块（finishLocked）。
	next []queuedCmd

	// echoSeen 表示当前命令的回显已经认全（或已经看到它的输出）。此后的
	// 回显片段只可能属于下一条命令。
	echoSeen bool

	// redrawBuf 累积当前重绘行的内容，只用来认出排队命令的回显，不写盘。
	redrawBuf []byte

	// bodyWritten 表示当前命令的输出体是否已经写过至少一行。长耗时命令
	// （如编译）的输出逐行流式落盘，写盘后就不再攒在内存里等命令结束；
	// 收尾时据此判断该补 (无输出) 还是只补块尾空行。
	bodyWritten bool

	// ConPTY 会把一行拆成多个数据块，也会用 \r 重绘整行。按行还原时
	// 跨块续接当前行；单独的 \r 是覆盖重绘，\r\n 才是普通换行。
	curLine   []byte
	pendingCR bool

	cmdBuf []byte // 输入流中尚未回车的命令行
	escSeq bool   // 正在跳过方向键等 ESC 序列

	// keyPending 累积跨 chunk 的 Windows 键盘事件。真实手动敲键时每个事件
	// 通常完整到达，但 SSH 流可能把一个事件拆成多段；先攒到出现 _ 结尾，
	// 再交给 parseKeyEvent 还原真实按键。
	keyPending []byte

	// escTail 是上一块输出结尾没读完的转义序列，接回下一块再解析。
	escTail []byte

	// inRedraw 表示正处于 PSReadLine 逐字符重绘的「重绘行」里：重绘标记后
	// 紧跟的可见字符是输入行的回显（如 echo KEYFIX_OKe），不是命令输出，
	// 必须丢弃直到下一个换行，否则会写进审计日志。
	inRedraw bool

	// shellPrefix 是命令行前缀，标明当前会话用哪个 shell：PowerShell 用
	// "PS"、cmd 用 "cmd"。交互终端在 runPTY 前按 cmdLine 设置，exec 通道
	// 固定为 "cmd"（走 cmd.exe /c）。
	shellPrefix string

	// cwd 是当前命令的执行目录，从提示符行提取（如 PS C:\...\dist> 里的
	// C:\...\dist）。每次提示符出现都更新，命令前缀据此带上执行目录。
	cwd string
}

// queuedCmd 是已回车、还在排队的命令；at 是回车时刻，写头行时用它做时间戳。
type queuedCmd struct {
	cmd string
	at  time.Time
}

// setShellPrefix 设置命令行前缀（PowerShell 用 "PS"，cmd 用 "cmd"）。
func (l *auditLog) setShellPrefix(prefix string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.shellPrefix = prefix
}

// handleInputCharLocked 处理一个真实的输入字符。回车提交命令、退格删字符、
// Ctrl+C 清空、其余追加到 cmdBuf。命令边界由输入事件决定，不依赖提示符样式。
func (l *auditLog) handleInputCharLocked(c rune) {
	if l.escSeq {
		if c >= 0x40 && c <= 0x7e {
			l.escSeq = false
		}
		return
	}
	switch {
	case c == '\r' || c == '\n':
		if cmd := auditCommandLine(string(l.cmdBuf)); cmd != "" {
			// 回车提交命令：主日志记一笔，现场能确认审计收到了这条命令。
			if l.debug != nil {
				l.debug("审计输入回车: %q", cmd)
			}
			l.submitCommandLocked(cmd, time.Now())
		} else if l.debug != nil {
			l.debug("审计输入回车: (空命令)")
		}
		l.cmdBuf = l.cmdBuf[:0]
	case c == 0x08 || c == 0x7f:
		// 退格删掉最后一个字符。按 rune 删，中文等多字节字符不会被删掉一半。
		if len(l.cmdBuf) > 0 {
			_, size := utf8.DecodeLastRune(l.cmdBuf)
			l.cmdBuf = l.cmdBuf[:len(l.cmdBuf)-size]
		}
	case c == 0x03:
		l.cmdBuf = l.cmdBuf[:0] // Ctrl+C 不是命令
	case c < 0x20:
		// 其它控制字符忽略
	default:
		// 开始敲下一条命令，说明上一条的输出已经全部回来。以输入事件
		// 作为命令边界，既不会把逐字符编辑回显算进上一条的结果，也不
		// 依赖终端提示符的具体样式。上一条还没看到任何输出或提示符、或者
		// 后面还排着没等到回显的命令时不能收尾：它们的输出还在路上。
		if l.cmd != "" && !l.quiet && len(l.next) == 0 {
			l.flushLocked()
		}
		l.cmdBuf = utf8.AppendRune(l.cmdBuf, c)
		if len(l.cmdBuf) > 4096 {
			l.cmdBuf = l.cmdBuf[:0]
		}
	}
}

// parseKeyEvent 解析 Windows 键盘事件序列。SSH 客户端在真实终端里手动敲键时，
// 发送的不是裸 ASCII，而是 \x1b[<vkey>;<scan>;<unicode>;<down>;<rpt>;<mod>_：
// 例如 \x1b[69;18;101;1;0;1_ 的 101 是 'e'，\x1b[13;28;13;1;0;1_ 的 13 是回车。
// 第 4 字段 down=1 是按键按下、down=0 是按键释放，两者码点相同：只处理
// 按下事件，否则每个字符会被记两遍（eecchhoo 这种翻倍）。
// 返回第 3 字段的 Unicode 码点与消耗的字节数；不是该格式（方向键 \x1b[A、
// \x1b[O 等）或按键释放时 ok=false，调用方跳过整条序列。
// 第 3 字段不限于 ASCII：中文输入法上屏的字符也在这一段，码点大于 255。
func parseKeyEvent(p []byte) (uc rune, consumed int, ok bool) {
	if len(p) < 4 || p[0] != 0x1b || p[1] != '[' {
		return 0, 0, false
	}
	for j := 2; j < len(p); j++ {
		if p[j] == '_' {
			parts := strings.Split(string(p[2:j]), ";")
			if len(parts) < 3 {
				return 0, 0, false
			}
			v, err := strconv.Atoi(parts[2])
			if err != nil || v < 0 || v > unicode.MaxRune || (v >= 0xD800 && v <= 0xDFFF) {
				return 0, 0, false
			}
			// 方向键等无 ASCII 码字段的按键（ASCII 为 0）直接忽略。
			if v == 0 {
				return 0, j + 1, false
			}
			// 按键释放事件（down=0）跳过，只保留按下事件（down=1）。
			if len(parts) >= 4 {
				if down, err := strconv.Atoi(parts[3]); err == nil && down == 0 {
					return 0, j + 1, false
				}
			}
			return rune(v), j + 1, true
		}
		if p[j] != ';' && !(p[j] >= '0' && p[j] <= '9') {
			return 0, 0, false // 方向键等，非键盘事件
		}
	}
	return 0, 0, false
}

func auditIP(remote string) string {
	host := remote
	if h, _, err := net.SplitHostPort(remote); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			// Windows 文件名不允许冒号，IPv6 直接替换会得到 ___1 这种
			// 看不出来源的名字：回环写成 localhost，其余保留可读的缩写。
			if ip.IsLoopback() {
				return "localhost"
			}
			return "ipv6_" + strings.ReplaceAll(ip.String(), ":", "-")
		}
		return ip.String()
	}
	return strings.NewReplacer(
		":", "_", "/", "_", "\\", "_", "*", "_", "?", "_",
		"\"", "_", "<", "_", ">", "_", "|", "_", "%", "_",
	).Replace(host)
}

// isDigit 判断字节是否是十进制数字。
func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func (a *App) auditPath(remote string) string {
	name := time.Now().Format("20060102-150405") + "_" + auditIP(remote) + ".log"
	return filepath.Join(a.cfg.ExeDir, name)
}

// auditCommandLine 把命令压成单行，方便一条命令占日志里的一行。
func auditCommandLine(raw string) string {
	return strings.TrimSpace(strings.NewReplacer(
		"\r", " ", "\n", " ", "\t", " ",
	).Replace(raw))
}

// newAuditLog 只登记路径，不创建文件。连上却没敲命令的连接不该留下一个
// 空 log：现场打开空文件会以为审计没生效。第一次有内容要写时才落盘。
func newAuditLog(path string, debug func(string, ...interface{})) *auditLog {
	return &auditLog{path: path, debug: debug}
}

func (l *auditLog) ensureOpenLocked() bool {
	if l.opened {
		return l.f != nil
	}
	l.opened = true
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0666)
	fresh := err == nil
	if os.IsExist(err) {
		f, err = os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY, 0666)
	}
	if err != nil {
		fmt.Println("[提示] 审计日志写入失败，本次连接不记录：", err)
		l.closed = true
		return false
	}
	if fresh {
		_, _ = f.Write([]byte{0xEF, 0xBB, 0xBF}) // UTF-8 BOM
	}
	l.f = f
	if l.onFirstWrite != nil {
		l.onFirstWrite(l.path)
	}
	return true
}

func (l *auditLog) writeLocked(b []byte) {
	if l.closed || len(b) == 0 {
		return
	}
	if !l.ensureOpenLocked() {
		return
	}
	if _, err := l.f.Write(b); err != nil {
		l.closed = true
		_ = l.f.Close()
		l.f = nil
		fmt.Println("[提示] 审计日志写入失败，已停止记录：", err)
	}
}

// head 写带时间戳的行，只用于命令行与退出码，输出正文不加时间戳。
func (l *auditLog) head(t time.Time, format string, args ...interface{}) {
	l.writeLocked([]byte(fmt.Sprintf("[%s] %s\n",
		t.Format(auditTimeLayout), fmt.Sprintf(format, args...))))
}

func (l *auditLog) writeBodyLocked(b []byte) {
	body := strings.TrimRight(string(b), "\r\n")
	if strings.TrimSpace(body) == "" {
		l.writeLocked([]byte("(无输出)\n"))
		return
	}
	l.writeLocked([]byte(body + "\n"))
}

// recordExec 一次写完一条 exec 命令：命令、输出、退出码。
func (l *auditLog) recordExec(raw string, stdout, stderr []byte, code int, started time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.flushLocked() // 同一连接上若还挂着交互终端的残块，先收尾
	l.closeQueuedLocked()
	l.head(started, "cmd> %s", auditCommandLine(raw))
	l.writeBodyLocked(append(append([]byte{}, stdout...), stderr...))
	l.head(time.Now(), "退出码: %d", code)
	l.writeLocked([]byte("\n"))
}

// flushLocked 收尾当前命令：把尚未落盘的半行、暂存片段补齐，再补块尾空行。
// 真实输出已在 collectLineLocked 里逐行流式落盘（长耗时命令的进度当场可见），
// 这里只在「整条命令没有任何输出」时补 (无输出)。
func (l *auditLog) flushLocked() {
	// 命令边界可能先于该行的换行符到达（逐字符敲下一命令时尤其常见），
	// 收尾前先把还没提交的半行按同样规则归进来，避免丢掉最后一行输出。
	if l.collectLineLocked(string(l.curLine)) {
		// 这半行是提示符行：提示符规则已经收尾或切块，不能再往下收。
		return
	}
	l.curLine = l.curLine[:0]
	l.pendingCR = false
	// 没有下一行可以确认时，暂存的疑似片段按真实输出落盘。
	if l.pending != "" {
		l.writeRealLineLocked(l.pending)
		l.pending = ""
	}
	if l.cmd == "" {
		l.lines = nil
		return
	}
	if !l.bodyWritten {
		l.writeLocked([]byte("(无输出)\n"))
	}
	l.writeLocked([]byte("\n"))
	l.cmd = ""
	l.lines = nil
	l.echoRest = ""
	l.pending = ""
	l.curLine = l.curLine[:0]
	l.pendingCR = false
	l.inRedraw = false
	l.bodyWritten = false
}

// promptEnd 返回 shell 提示符末尾（'>' 之后）的下标；不是提示符行则返回 -1。
// ConPTY 常把「提示符 + 刚敲入的命令回显」拼在同一行，据此可以把两者
// 跟真正的命令输出区分开。
func promptEnd(s string) int {
	isDrive := len(s) >= 3 && s[1] == ':' &&
		((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z'))
	if !isDrive && !strings.HasPrefix(s, "PS ") {
		return -1
	}
	// 取第一个 '>'：命令自己带的 >（重定向）不算提示符。
	if i := strings.IndexByte(s, '>'); i >= 0 {
		return i + 1
	}
	return -1
}

// submitCommandLocked 处理一次回车。上一条命令已经看到输出或提示符时照旧立刻
// 收尾；还没看到就又回车（多行粘贴、连续快速回车）时不能收尾，否则它的输出会
// 记到后一条命令名下，这时把新命令排进 next，等输出里出现提示符或它的回显再切块。
func (l *auditLog) submitCommandLocked(cmd string, at time.Time) {
	if len(l.next) > 0 || (l.cmd != "" && l.quiet) {
		// 排队：头行等到它成为当前块时再写，当前块的收集状态不动。
		l.next = append(l.next, queuedCmd{cmd: cmd, at: at})
		return
	}
	l.flushLocked()
	l.cmd = cmd
	l.quiet = true
	l.echoSeen = false
	l.writeHeadLocked(cmd, at)
}

// writeHeadLocked 写新命令块的头行。块从回车那一刻开始计时，输出归属由
// finishLocked / flushLocked 决定。
func (l *auditLog) writeHeadLocked(cmd string, at time.Time) {
	// 命令是用户敲下回车后才提交的，shell 此时必然已经就绪。逐字符输入时
	// 大量重绘会把启动提示符行吞掉，若只靠提示符置 ready，第一条命令的
	// 输出会被当成启动横幅丢掉，写成「(无输出)」。
	l.ready = true
	// 命令前缀带上执行目录：PowerShell 会话用 PS>、cmd 会话用 cmd>，
	// 有目录时形如 PS C:\...\dist> 命令，目录未知时退化为 PS> 命令。
	prefix := l.shellPrefix
	if prefix == "" {
		prefix = "PS"
	}
	if l.cwd != "" {
		l.head(at, "%s %s> %s", prefix, l.cwd, cmd)
	} else {
		l.head(at, "%s> %s", prefix, cmd)
	}
}

// queuedIndexLocked 返回 t 是 next 里第几条命令的回显；不是则返回 -1。
func (l *auditLog) queuedIndexLocked(t string) int {
	for k, q := range l.next {
		if q.cmd == t {
			return k
		}
	}
	return -1
}

// finishLocked 收尾当前命令块。k >= 0 时把排队的第 k 条命令变成新的当前块
// （排在它前面、没等到回显的命令记 (无输出)）；k < 0 表示后面没有要接上的命令。
func (l *auditLog) finishLocked(k int) {
	// curLine 里是提示符或下一条命令的回显，不属于当前块，先清掉再收尾。
	l.curLine = l.curLine[:0]
	l.pendingCR = false
	l.flushLocked()
	if k < 0 {
		return
	}
	for j := 0; j < k && j < len(l.next); j++ {
		l.writeEmptyBlockLocked(l.next[j])
	}
	if k < len(l.next) {
		q := l.next[k]
		l.next = l.next[k+1:]
		l.cmd = q.cmd
		l.quiet = true
		l.echoSeen = false
		l.writeHeadLocked(q.cmd, q.at)
	}
}

// writeEmptyBlockLocked 写一个没看到执行的命令块：头行 + (无输出)。
func (l *auditLog) writeEmptyBlockLocked(q queuedCmd) {
	l.writeHeadLocked(q.cmd, q.at)
	l.writeLocked([]byte("(无输出)\n\n"))
}

// closeQueuedLocked 把还在排队的命令块全部收尾：没看到它们执行，记 (无输出)。
func (l *auditLog) closeQueuedLocked() {
	for _, q := range l.next {
		l.writeEmptyBlockLocked(q)
	}
	l.next = nil
}

// finishOnRedrawLocked 在重绘行结束时检查它是不是排队命令的回显。重绘行就是输入
// 行本身：内容与排队命令完全一致时，说明那条命令的回显到了（提示符后面没带出
// 命令文本时只有这一处能认出来），当前命令到此结束，切到那一条。
func (l *auditLog) finishOnRedrawLocked() {
	rd := strings.TrimSpace(string(l.redrawBuf))
	l.redrawBuf = l.redrawBuf[:0]
	if len(l.next) == 0 || rd == "" || rd == l.cmd {
		return
	}
	if i := promptEnd(rd); i >= 0 {
		rd = strings.TrimSpace(rd[i:])
	}
	if rd == l.next[0].cmd {
		l.quiet = false
		l.finishLocked(0)
	}
}

// extractCwd 从提示符行提取当前执行目录。提示符形如 PS C:\...\dist> 或
// C:\...\dist>，i 是 promptEnd 返回的 > 之后位置；PowerShell 需去掉 PS 前缀。
func extractCwd(promptLine string, i int) string {
	if i <= 0 || i > len(promptLine) {
		return ""
	}
	promptPart := strings.TrimSpace(promptLine[:i-1])
	if strings.HasPrefix(promptPart, "PS ") {
		return strings.TrimSpace(strings.TrimPrefix(promptPart, "PS "))
	}
	return promptPart
}

// writeRealLineLocked 把一行确认的真实输出立即落盘。长耗时命令（如编译）
// 的输出逐行写，现场随时能 tail 到进度，不必等命令结束才一次性出现；
// 也避免中途断电或强杀丢掉已产生的输出。首行照原样写，不再攒到结尾。
func (l *auditLog) writeRealLineLocked(s string) {
	l.writeLocked([]byte(s + "\n"))
	l.bodyWritten = true
	l.quiet = false
	l.echoSeen = true
}

// submitLineLocked 把还原出来的一行归到当前命令的输出里。
func (l *auditLog) submitLineLocked() {
	s := string(l.curLine)
	l.curLine = l.curLine[:0]
	l.collectLineLocked(s)
}

// collectLineLocked 把一行归到当前命令的输出里。提示符、启动横幅、命令
// 回显与逐字符重绘一律不写；命令边界由输入事件决定，这里不做收尾以免递归。
// 返回 true 表示这一行是提示符行，已经由提示符规则处理（收尾或切块）。
func (l *auditLog) collectLineLocked(s string) bool {
	s = strings.TrimRight(s, " \t")
	t := strings.TrimSpace(s)
	if t == "" {
		return false
	}
	if t == ">>" {
		// PSReadLine 多行输入的续行提示符：不是命令输出。
		return false
	}
	if i := promptEnd(t); i >= 0 {
		l.ready = true
		// 提示符行里含当前执行目录（PS C:\...\dist> 或 C:\...\dist>），提取出来
		// 作为下一条命令的执行目录前缀。
		l.cwd = extractCwd(t, i)
		tail := strings.TrimSpace(t[i:])
		// 当前命令自己的回显（cmd.exe 把提示符和已敲入的命令拼在同一行；输入先于
		// 输出到达时 PSReadLine 的输入回显也会落到当前块上）。它的回显还没认全时，
		// 提示符后面的文字先归它；认全之后，同样的文字只可能是下一条命令的回显。
		currentEcho := l.cmd != "" && tail != "" && !l.echoSeen && strings.HasPrefix(l.cmd, tail)
		queued := -1
		if tail != "" && !currentEcho {
			if k := l.queuedIndexLocked(tail); k >= 0 {
				queued = k
			} else if len(l.next) > 0 && strings.HasPrefix(l.next[0].cmd, tail) {
				queued = 0 // 排队命令回显的开头：提示符后面只到了前半截
			}
		}
		switch {
		case currentEcho:
			// 命令被拆成两段输入时，这里只看到前半截，后面的回显片段要靠 echoRest 认出。
			l.echoRest = strings.TrimPrefix(l.cmd, tail)
			if l.echoRest == "" {
				l.echoSeen = true
			}
		case queued >= 0:
			// 提示符后面跟的是排队命令的回显：当前命令到此结束，切到那一条。
			l.quiet = false
			l.finishLocked(queued)
		case l.cmd != "" && l.quiet:
			// 当前命令还没看到任何输出：这条提示符可能只是它自己的输入回显
			// （输入先于输出到达），等看到输出或下一条命令的回显再判。
		default:
			// 提示符出现：当前命令到此结束；有排队命令就切到下一条。
			l.quiet = false
			if len(l.next) > 0 {
				l.finishLocked(0)
			} else {
				l.finishLocked(-1)
			}
		}
		return true
	}
	if !l.ready || t == "^C" {
		return false
	}
	if l.cmd != "" && t == l.cmd {
		l.echoRest = ""
		l.echoSeen = true
		return false
	}
	if k := l.queuedIndexLocked(t); k >= 0 && (l.cmd == "" || l.echoSeen) {
		// 排队命令的回显行（不带提示符）：当前命令到此结束，切到那一条。
		l.quiet = false
		l.finishLocked(k)
		return true
	}
	if l.cmd == "" {
		return false
	}
	if strings.HasPrefix(l.cmd, t) {
		// 回显被拆成多段时的第一段：记下剩余部分，后面几段照样算回显。
		l.echoRest = strings.TrimPrefix(l.cmd, t)
		if l.echoRest == "" {
			l.echoSeen = true
		}
		return false
	}
	if l.echoRest != "" {
		if strings.HasPrefix(l.echoRest, t) {
			l.echoRest = strings.TrimPrefix(l.echoRest, t)
			if l.echoRest == "" {
				l.echoSeen = true
			}
			return false
		}
		l.echoRest = "" // 回显已经结束，后面是命令输出
	}
	if strings.HasPrefix(t, l.cmd+" ") {
		// PowerShell 的错误输出首行形如「命令 : 无法将"命令"项识别为...」，
		// 也以「命令 + 空格」开头，但它紧跟一个冒号分隔符。命令回显则是命令
		// 本身的照抄，不含冒号。据此区分：以冒号开头的算命令错误输出，保留。
		if !strings.HasPrefix(strings.TrimSpace(t[len(l.cmd)+1:]), ":") {
			return false
		}
	}
	if isEchoFragment(t, l.cmd) || isEchoRepeatPrefix(t, l.cmd) || isEchoRepeatFragment(t, l.cmd) {
		return false
	}
	// 命令被拆成几段送进来时，输入侧的收尾偶尔会把后半截回显单独切成
	// 一行。它和紧随其后的真实输出都像是命令的后缀，单看一行分不出来：
	// 先暂存，等下一行确认。下一行以它结尾就说明它只是被截断的回显。
	if l.pending != "" {
		prev := l.pending
		l.pending = ""
		if !strings.HasSuffix(t, prev) {
			l.writeRealLineLocked(prev)
		}
	}
	if isCmdSuffixFragment(t, l.cmd) {
		l.pending = t
		// 输出已经到了（先暂存等下一行确认），当前命令不再算「还没看到输出」。
		l.quiet = false
		l.echoSeen = true
		return false
	}
	// 确认是真实输出：立即落盘，长耗时命令（如编译）的进度当场可见。
	l.writeRealLineLocked(s)
	return false
}

// isEchoRepeatPrefix 认出「命令前面多出一段重复前缀」的重绘残留，
// 例如命令 echo xxx 被拼成 eecho xxx、命令 exit 被拼成 eexit。
func isEchoRepeatPrefix(t, cmd string) bool {
	if cmd == "" || len(t) <= len(cmd) || len(t) > len(cmd)+3 ||
		!strings.HasSuffix(t, cmd) {
		return false
	}
	extra := strings.TrimSuffix(t, cmd)
	return extra != "" && strings.HasPrefix(cmd, extra)
}

// isEchoRepeatFragment 认出「命令开头一段被重复了一遍」的渲染残留，例如命令
// echo L3_3_1 被拼成 eecho L：PSReadLine 第二次渲染偶尔不带光标定位序列，新
// 内容直接接在已渲染的字符后面。形态是「命令的前缀 + 命令的前缀」，后半截
// 可以只是命令的前半截，所以比 isEchoRepeatPrefix 更宽。
func isEchoRepeatFragment(t, cmd string) bool {
	if cmd == "" || strings.HasPrefix(cmd, t) {
		return false
	}
	for x := 1; x < len(cmd) && x < len(t); x++ {
		if !strings.HasPrefix(cmd, t[:x]) {
			return false
		}
		if strings.HasPrefix(cmd, t[x:]) {
			return true
		}
	}
	return false
}

// isCmdSuffixFragment 判断一行是不是「命令行后半截」的疑似回显片段。
func isCmdSuffixFragment(t, cmd string) bool {
	return t != cmd && len(t) < len(cmd) &&
		strings.HasSuffix(cmd, t) && !strings.ContainsAny(t, " \t")
}

// isEchoFragment 认出逐字符重绘把同一批字符拼错位的片段，例如命令 exit
// 的 eexit、命令 whoami 的 wwo。它们只由命令自身的字符组成、以命令首
// 字符开头、比命令短；命令的严格前缀已由上面的规则过滤，所以不会误伤
// 「输出恰好是命令前缀」的情况。带空格或路径分隔符的输出一律不算碎片。
func isEchoFragment(t, cmd string) bool {
	if cmd == "" || len(t) > len(cmd)+2 || t[0] != cmd[0] {
		return false
	}
	if strings.ContainsAny(t, " \t\\/:;,.\"") {
		return false
	}
	allowed := make(map[rune]bool, len(cmd))
	for _, r := range cmd {
		allowed[r] = true
	}
	for _, r := range t {
		if !allowed[r] {
			return false
		}
	}
	return true
}

// looksLikeEcho 判断当前累积的半行是不是输入行的回显重绘。重绘标记到达
// 时据此决定丢掉旧内容，还是把它当作上一条命令尚未换行的真实输出留住。
func looksLikeEcho(s, cmd, cmdBuf string) bool {
	t := strings.TrimSpace(s)
	if t == "" || promptEnd(t) >= 0 {
		return true
	}
	if cmd != "" && (t == cmd || strings.HasPrefix(cmd, t)) {
		return true
	}
	if cmdBuf != "" && (t == cmdBuf || strings.HasPrefix(cmdBuf, t)) {
		return true
	}
	return false
}

// cursorRedraw 判断光标定位序列是不是「移回本行重绘当前输入行」。
// 参数是 \x1b[行;列H 里的「行;列」；列大于 1 说明光标落在本行中间，
// 属于 PSReadLine / cmd 逐字符渲染的重绘，列等于 1 才是跳到下一行行首。
func cursorRedraw(params string) bool {
	parts := strings.Split(params, ";")
	if len(parts) < 2 {
		return false
	}
	col, err := strconv.Atoi(parts[1])
	return err == nil && col > 1
}

// consumeOutput 接在交互终端的输出流上，把 ConPTY 的碎片还原成完整行。
func (l *auditLog) consumeOutput(p []byte) {
	if dumpPath := os.Getenv("SSH_TEMP_AUDIT_DUMP"); dumpPath != "" {
		if f, err := os.OpenFile(dumpPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0666); err == nil {
			fmt.Fprintf(f, "=== chunk=%d ===\n%q\n", len(p), string(p))
			_ = f.Close()
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// 上一块结尾停在转义序列中间时，先把那一截接回来，否则残段会被当成可见文本。
	if len(l.escTail) > 0 {
		p = append(l.escTail, p...)
		l.escTail = nil
	}
	clean, tail := cleanTerminal(p)
	if len(tail) > 0 && len(tail) <= maxEscTail {
		l.escTail = append([]byte(nil), tail...)
	}
	// 每块输出只记一次是否到达，便于区分「命令没提交」与「没输出」。
	if l.debug != nil && len(clean) > 0 && !l.debugOutLogged {
		l.debugOutLogged = true
		l.debug("审计收到输出块 %d 字节", len(clean))
	}
	for _, c := range clean {
		if c == auditRedraw {
			// 本行被重绘：旧内容若是回显中间态就丢掉；若看起来是真实输出
			// 的半行（ConPTY 输出经常不带换行，靠输入事件收尾），先收进来，
			// 避免把命令结果清空成「(无输出)」。
			if looksLikeEcho(string(l.curLine), l.cmd, string(l.cmdBuf)) {
				// 仍走一次收集规则：提示符行要借这里把 ready 置位，
				// 命令回显则由规则本身过滤掉，不会写进日志。
				l.collectLineLocked(string(l.curLine))
				l.curLine = l.curLine[:0]
			} else {
				l.submitLineLocked()
			}
			l.pendingCR = false
			// 重绘后紧跟的可见字符是「重绘行内容」（即输入行的回显），
			// 不是命令输出。丢弃它们直到下一个换行，避免把 echo KEYFIX_OKe
			// 这类重绘行残留写进日志。
			l.redrawBuf = l.redrawBuf[:0]
			l.inRedraw = true
			continue
		}
		if l.inRedraw {
			if c == '\r' || c == '\n' {
				l.inRedraw = false
				l.curLine = l.curLine[:0]
				l.finishOnRedrawLocked()
				if c == '\n' {
					l.submitLineLocked()
				} else {
					l.pendingCR = true
				}
			} else if len(l.redrawBuf) < 8192 {
				l.redrawBuf = append(l.redrawBuf, c)
			}
			// 其余字符属于重绘行内容，丢弃
			continue
		}
		if l.pendingCR {
			l.pendingCR = false
			if c == '\n' {
				l.submitLineLocked() // CRLF：普通换行
				continue
			}
			l.curLine = l.curLine[:0] // 单独 \r 后跟文本：整行重绘，丢弃旧内容
		}
		switch c {
		case '\r':
			l.pendingCR = true
		case '\n':
			l.submitLineLocked()
		default:
			l.curLine = append(l.curLine, c)
			if len(l.curLine) > 8192 {
				l.curLine = l.curLine[:0]
			}
			// 命令执行完后 shell 会回到提示符（PS C:\...> 或 C:\...>），提示符
			// 一出现就代表这条命令已结束、结果已完整。此刻立即写盘，不必等
			// 下一条命令开始，避免 ping 这类命令的输出迟迟不落盘。同时提取
			// 提示符里的执行目录，供下一条命令的前缀使用（首次连接后的第一
			// 个提示符也在此时提取，此时还没有命令要写，flushLocked 会提前返回）。
			// 只在出现 '>' 或空格后才做一次提示符判断，降低逐字符开销。
			// 当前块还没看到任何输出时先不收尾：输入先于输出到达的情况下，这
			// 一行可能只是刚提交的命令自己的输入回显，等这一行结束（换行或
			// 重绘）再由提示符规则判定。
			if (c == '>' || c == ' ') && promptEnd(string(l.curLine)) >= 0 {
				if l.cmd == "" || !l.quiet {
					l.flushLocked()
				}
			}
		}
	}
}

// cleanTerminal 去掉 CSI / OSC 等终端控制序列，保留 \r \n \t 与可读文本。
// 块尾停在序列中间时，把没读完的那一截作为 tail 返回，由调用方接回下一块，
// 否则残段（如 2m、被拆开的重绘定位）会被当成可见文本写进日志。
func cleanTerminal(p []byte) (out []byte, tail []byte) {
	out = make([]byte, 0, len(p))
	for i := 0; i < len(p); {
		c := p[i]
		if c != 0x1b {
			if c == '\r' || c == '\n' || c == '\t' || c >= 0x20 {
				out = append(out, c)
			}
			i++
			continue
		}
		// j 扫到这条 ESC 序列的结尾；扫到块尾还没结束就把剩余字节交给下一块。
		j := i + 1
		if j == len(p) {
			return out, p[i:]
		}
		switch p[j] {
		case '[':
			j++
			start := j
			for j < len(p) && p[j] >= 0x20 && p[j] <= 0x3f {
				j++
			}
			params := string(p[start:j])
			if j == len(p) {
				return out, p[i:]
			}
			if p[j] >= 0x40 && p[j] <= 0x7e {
				final := p[j]
				j++
				switch {
				case final == 'J':
					// 清屏：上一行到此结束。
					out = append(out, '\n')
				case final == 'H' || final == 'f':
					// \x1b[行;1H 是跳到下一行行首，等价于换行，必须还原，
					// 否则命令输出会黏成一行。\x1b[行;61H 则是 PSReadLine
					// 逐字符渲染时把光标移回本行重绘整条输入行，它不是
					// 换行，只打一个标记交给 consumeOutput 按上下文处理。
					if cursorRedraw(params) {
						out = append(out, auditRedraw)
					} else {
						out = append(out, '\n')
					}
				}
			}
		case ']':
			j++
			terminated := false
			for j < len(p) {
				if p[j] == 0x07 {
					j++
					terminated = true
					break
				}
				if p[j] == 0x1b && j+1 < len(p) && p[j+1] == '\\' {
					j += 2
					terminated = true
					break
				}
				j++
			}
			if !terminated {
				return out, p[i:]
			}
		default:
			j++
		}
		i = j
	}
	return out, nil
}

// auditInput 接在交互终端的输入流上，只在回车时提交一条命令。
type auditInput struct{ l *auditLog }

func (w auditInput) Write(p []byte) (int, error) {
	if w.l != nil {
		w.l.consumeInput(p)
	}
	return len(p), nil
}

func (l *auditLog) consumeInput(p []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// 先把跨 chunk 的键盘事件尾巴接上，避免拆开的 \x1b[69... 被误吞。
	if len(l.keyPending) > 0 {
		l.keyPending = append(l.keyPending, p...)
		p = l.keyPending
		l.keyPending = nil
	}
	for i := 0; i < len(p); {
		// 手动敲键时 SSH 客户端发的是 Windows 键盘事件 \x1b[69;18;101;1;0;1_，
		// 需要解析出第 3 字段的真实按键，否则命令与回车都丢在 ESC 序列里。
		if p[i] == 0x1b && i+1 == len(p) {
			// 块尾恰好是 ESC：可能是被拆开的键盘事件开头，攒起来等下一块。
			l.keyPending = append(l.keyPending[:0], p[i:]...)
			return
		}
		if p[i] == 0x1b && p[i+1] == '[' {
			// 键盘事件在 \x1b[ 之后只可能是数字与分号。出现别的字节（~、字母）
			// 说明它是方向键、颜色码等普通 CSI 序列，交给下面的 ESC 跳过即可。
			j := i + 2
			for j < len(p) && (isDigit(p[j]) || p[j] == ';') {
				j++
			}
			if j == len(p) {
				// 到块尾都还是数字/分号：可能是被拆开的键盘事件前半段，攒起来等下一块。
				l.keyPending = append(l.keyPending[:0], p[i:]...)
				return
			}
			if p[j] == '_' {
				// 完整的键盘事件：按下事件交给命令收集，释放事件与无字符按键整条跳过。
				uc, consumed, ok := parseKeyEvent(p[i:])
				if ok || consumed > 0 {
					l.escSeq = false
					if ok {
						l.handleInputCharLocked(uc)
					}
					i += consumed
					continue
				}
				// 字段不合法：落到下面按普通 ESC 序列跳过。
			}
		}
		c := p[i]
		if l.escSeq && c == 0x1b {
			// 上一条序列没等到终结字节就又来了一个 ESC：上一条作废，从这个 ESC 重新解析，
			// 免得把紧跟其后的键盘事件一起吞掉。
			l.escSeq = false
			continue
		}
		i++
		if c == 0x1b {
			l.escSeq = true
			continue
		}
		if l.escSeq {
			// 跳过 ANSI 方向键/功能键等普通 ESC 序列。
			if c >= 0x40 && c <= 0x7e && c != '[' {
				l.escSeq = false
			}
			continue
		}
		l.handleInputCharLocked(rune(c))
	}
}

type auditOutput struct{ l *auditLog }

func (w auditOutput) Write(p []byte) (int, error) {
	if w.l != nil {
		w.l.consumeOutput(p)
	}
	return len(p), nil
}

func (l *auditLog) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.flushLocked()
	l.closeQueuedLocked()
	l.closed = true
	if l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
}

// auditFor 返回该客户端连接对应的审计日志，首次调用时创建文件。
func (a *App) auditFor(remote string) *auditLog {
	if !a.cfg.Audit {
		return nil
	}
	a.auditMu.Lock()
	defer a.auditMu.Unlock()
	if l, ok := a.audits[remote]; ok {
		return l
	}
	if a.audits == nil {
		a.audits = make(map[string]*auditLog)
	}
	if a.auditByPath == nil {
		a.auditByPath = make(map[string]*auditLog)
	}

	path := a.auditPath(remote)
	var l *auditLog
	if shared, ok := a.auditByPath[path]; ok {
		l = shared
		l.refs++
	} else {
		l = newAuditLog(path, a.logger.Event)
		l.refs = 1
		l.onFirstWrite = func(p string) {
			fmt.Println("审计日志:", p)
			a.logger.Event("审计日志已创建: %s", filepath.Base(p))
		}
		a.auditByPath[path] = l
	}
	a.audits[remote] = l
	// 记录审计实例已为该连接建立，便于现场判断「审计没接入」还是「没提交命令」。
	if l.debug != nil {
		l.debug("审计实例已建立 (远程 %s, 文件 %s)", remote, filepath.Base(l.path))
	}
	return l
}

func (a *App) closeAudit(remote string) {
	a.auditMu.Lock()
	l, ok := a.audits[remote]
	delete(a.audits, remote)
	finish := false
	if ok && l != nil {
		l.refs--
		if l.refs <= 0 {
			delete(a.auditByPath, l.path)
			finish = true
		}
	}
	a.auditMu.Unlock()
	if finish {
		l.close()
	}
}

func (a *App) closeAllAudits() {
	a.auditMu.Lock()
	list := make([]*auditLog, 0, len(a.auditByPath))
	for k, l := range a.auditByPath {
		list = append(list, l)
		delete(a.auditByPath, k)
	}
	a.audits = make(map[string]*auditLog)
	a.auditMu.Unlock()
	for _, l := range list {
		if l != nil {
			l.close()
		}
	}
}

var _ io.Writer = auditInput{}
var _ io.Writer = auditOutput{}
