# -*- coding: utf-8 -*-
"""审计模式验证驱动。

审计日志只应包含「时间 + 命令 + 结果」，观感与终端前台一致。
本驱动重点核对两件事：
  1. 每条命令恰好一个块，命令、输出、退出码齐全；
  2. 日志里没有任何元数据、逐字符回显碎片、终端控制序列、SFTP 流水。
覆盖 cmd 与默认 shell、整行粘贴与逐字符敲入、exec / 交互终端 / SFTP，
以及密码更新断链与既有回归。
"""
import datetime
import os
import re
import signal
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
D = os.path.join(ROOT, 'dist')
E = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(D, 'ssh-temp.exe')
AUDITCHECK = os.path.join(D, 'auditcheck.exe')
PWD_CUT = os.path.join(D, 'pwdcut.exe')
SMOKE = os.path.join(D, 'smoke.exe')
RECHECK = os.path.join(D, 'recheck.exe')
PORT_OFF, PORT_CMD, PORT_AUTO = 2441, 2442, 2443
LOG_OFF = os.path.join(D, 'audit-off.log')
CONSOLE = os.path.join(E, 'audit-console.txt')
READY = os.path.join(E, 'audit-ready.txt')
CUTOUT = os.path.join(E, 'audit-pwdcut.txt')
REPORT = os.path.join(E, 'audit-report.txt')
NAME_RE = re.compile(r'^\d{8}-\d{6}_[0-9A-Za-z._-]+\.log$')
HEAD_RE = re.compile(r'^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] > (.*)$')

# 旧版写进审计日志的噪音，新版一个都不许出现。
JUNK = [
    '==== 审计开始', '==== 审计结束', '会话类型:', '会话结束', '客户端地址',
    '日志文件:', '共用本文件', '标准输出', '标准错误', '终端输出',
    '字节)', '----', '输入(未回车)', '输入: Ctrl+C', '文件下载', '文件上传',
    '文件操作:', '审计日志已创建', '退出码:',   # '退出码:' 只在 exec 块里合法，单独判断
]

lines = []
P = F = 0


def out(s=''):
    print(s, flush=True)
    lines.append(s)


def check(name, ok, detail=''):
    global P, F
    if ok:
        P += 1
        out('PASS  %-46s %s' % (name, detail))
    else:
        F += 1
        out('FAIL  %-46s %s' % (name, detail))


def read(path):
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            return f.read()
    except OSError:
        return ''


def audit_files():
    try:
        return {n for n in os.listdir(D) if NAME_RE.match(n)}
    except OSError:
        return set()


def contents(names):
    return {n: read(os.path.join(D, n)) for n in names}


def wait_text(path, needle, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        if needle in read(path):
            return True
        time.sleep(0.1)
    return False


def run(cmd, timeout=180):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8',
                           errors='replace', timeout=timeout, cwd=D)
        return r.returncode, (r.stdout or '') + (r.stderr or '')
    except subprocess.TimeoutExpired:
        return -1, 'TIMEOUT'


def stop(proc, fh):
    if proc is not None and proc.poll() is None:
        try:
            proc.send_signal(signal.CTRL_BREAK_EVENT)
            proc.wait(timeout=8)
        except Exception:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
    if fh is not None:
        fh.close()


def start(port, logname, audit, shell='cmd'):
    path = os.path.join(D, logname)
    try:
        os.remove(path)
    except OSError:
        pass
    fh = open(CONSOLE, 'a', encoding='utf-8', errors='replace')
    args = [EXE, '-port', str(port), '-idle', '0', '-log', logname, '-shell', shell]
    if audit:
        args.append('-audit')
    proc = subprocess.Popen(args, cwd=D, stdout=fh, stderr=subprocess.STDOUT,
                            stdin=subprocess.PIPE,
                            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    ok = wait_text(path, '启动完成，监听端口 %d' % port, 15)
    return proc, fh, path, ok


def blocks(body):
    """把日志解析成 [时间, 命令, 结果行] 的块。"""
    res = []
    cur = None
    for line in body.replace('\ufeff', '').splitlines():
        m = HEAD_RE.match(line)
        if m:
            if cur:
                res.append(cur)
            cur = {'time': m.group(1), 'cmd': m.group(2), 'lines': []}
        elif cur is not None and line.strip():
            cur['lines'].append(line)
    if cur:
        res.append(cur)
    return res


def assert_clean(tag, body, expect_cmds, expect_outputs, expect_exit_codes=None):
    """核对一份审计日志：命令/输出齐全，且不含任何噪音。"""
    bs = blocks(body)
    check('%s 命令条数正确' % tag, len(bs) == expect_cmds,
          '%d 条: %s' % (len(bs), [b['cmd'] for b in bs][:6]))
    check('%s 每条命令都有时间' % tag,
          all(re.match(r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$', b['time']) for b in bs))
    check('%s 每条命令都有结果' % tag,
          all(b['lines'] for b in bs),
          str([len(b['lines']) for b in bs]))
    for needle in expect_outputs:
        check('%s 输出含 %s' % (tag, needle), needle in body)
    if expect_exit_codes is not None:
        codes = re.findall(r'^\[[\d\-: ]+\] 退出码: (\d+)$', body, re.M)
        check('%s 退出码齐全' % tag, codes == expect_exit_codes, str(codes))

    junk = [k for k in JUNK if k != '退出码:' and k in body]
    check('%s 无元数据/碎片/会话流水' % tag, not junk, str(junk))
    check('%s 无终端控制序列' % tag, '\x1b[' not in body)
    # 逐字符回显碎片的特征：只有一两个字符的独立行。
    tiny = [l for l in body.replace('\ufeff', '').splitlines()
            if 0 < len(l.strip()) <= 2 and not l.startswith('[')
            and l.strip().isascii()]
    check('%s 无逐字符回显碎片' % tag, not tiny, str(tiny[:6]))
    # 命令头之外不应再出现带时间戳的行（退出码行除外）。
    extra = [l for l in body.splitlines()
             if l.startswith('[') and not HEAD_RE.match(l)
             and not re.match(r'^\[[\d\-: ]+\] 退出码: \d+$', l)]
    check('%s 时间戳只挂在命令行' % tag, not extra, str(extra[:4]))
    return bs


out('ssh-temp 审计日志内容验证  %s' % datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
out('')
for p in (CONSOLE, READY, CUTOUT):
    try:
        os.remove(p)
    except OSError:
        pass
baseline = audit_files()
created = set()
procs = []

try:
    # ---- 阶段 A：默认不开启审计 ----
    rc, txt = run([EXE, '-h'], timeout=15)
    check('-audit 参数存在且默认关闭', '-audit' in txt and '开启审计模式' in txt
          and '-audit=true' not in txt)
    pr, fh, logA, okA = start(PORT_OFF, 'audit-off.log', False)
    procs.append((pr, fh))
    check('阶段 A 服务启动', okA)
    if okA:
        rc, txt = run([AUDITCHECK, '-addr', '127.0.0.1:%d' % PORT_OFF,
                       '-log', logA, '-mode', 'exec'], timeout=60)
        check('未开启审计时 exec 正常', 'PASS' in txt, txt.strip()[:120])
        check('未开启审计时零审计文件', audit_files() == baseline,
              str(sorted(audit_files() - baseline)))
    stop(pr, fh)

    # ---- 阶段 B：cmd 与默认 shell 各跑一轮 ----
    for shell, port in (('cmd', PORT_CMD), ('auto', PORT_AUTO)):
        logname = 'audit-%s.log' % shell
        pr, fh, logB, okB = start(port, logname, True, shell)
        procs.append((pr, fh))
        check('%s 服务启动' % shell, okB)
        if not okB:
            out(read(CONSOLE))
            continue
        check('%s 界面提示审计模式已开启' % shell, '审计模式: 已开启' in read(CONSOLE))

        stage = {}
        modes = (('exec', []), ('pty', []), ('pty-typed', ['-typed']), ('sftp', []))
        for tag, extra in modes:
            before = audit_files()
            mode = 'pty' if tag == 'pty-typed' else tag
            rc, txt = run([AUDITCHECK, '-addr', '127.0.0.1:%d' % port,
                           '-log', logB, '-mode', mode] + extra, timeout=90)
            check('%s/%s 会话执行成功' % (shell, tag), 'PASS' in txt and rc == 0,
                  txt.strip()[:120])
            time.sleep(1.2)
            new = audit_files() - before
            created |= new
            stage[tag] = '\n'.join(contents(new).values())
            if tag == 'sftp':
                check('%s 纯文件传输不生成审计文件' % shell, not new, str(sorted(new)))
            else:
                check('%s/%s 生成审计文件' % (shell, tag), bool(new), str(sorted(new)))

        x = stage.get('exec', '')
        assert_clean('%s/exec' % shell, x, 2, ['AUDIT_EXEC_OK'], ['0', '7'])
        check('%s/exec 命令原文正确' % shell,
              [b['cmd'] for b in blocks(x)] == ['echo AUDIT_EXEC_OK', 'exit 7'],
              str([b['cmd'] for b in blocks(x)]))

        t = stage.get('pty', '')
        assert_clean('%s/pty' % shell, t, 4,
                     ['AUDIT_PTY_OK', 'AUDIT_PTY_SECOND', 'AUDIT_PTY_LAST'])

        tt = stage.get('pty-typed', '')
        assert_clean('%s/逐字符' % shell, tt, 4,
                     ['AUDIT_TYPE_1', 'AUDIT_TYPE_2', 'AUDIT_TYPE_3', '中文'])
        check('%s/逐字符命令完整无拆分' % shell,
              [b['cmd'] for b in blocks(tt)][:3] ==
              ['echo AUDIT_TYPE_1', 'echo AUDIT_TYPE_2 中文', 'echo AUDIT_TYPE_3'],
              str([b['cmd'] for b in blocks(tt)][:3]))

        if shell == 'cmd':
            # 密码更新断链：旧连接被切断后审计文件应完整收尾。
            cutfh = open(CUTOUT, 'w', encoding='utf-8', errors='replace')
            cut = subprocess.Popen([PWD_CUT, '-addr', '127.0.0.1:%d' % port,
                                    '-log', logB, '-ready', READY, '-rounds', '1'],
                                   cwd=D, stdout=cutfh, stderr=subprocess.STDOUT)
            try:
                if wait_text(READY, 'READY 1', 30):
                    pr.stdin.write(b'R')
                    pr.stdin.flush()
                try:
                    cut.wait(timeout=90)
                except subprocess.TimeoutExpired:
                    cut.kill()
                ct = read(CUTOUT)
                m = re.search(r'RESULT: (\d+) PASS / (\d+) FAIL', ct)
                check('审计模式下密码更新断链仍正常', bool(m) and m.group(2) == '0',
                      m.group(0) if m else 'no result')
            finally:
                if cut.poll() is None:
                    cut.kill()
                cutfh.close()

            rc, txt = run([RECHECK, '-addr', '127.0.0.1:%d' % port, '-log', logB,
                           '-rounds', '3'], timeout=180)
            m = re.search(r'RESULT: (\d+) PASS / (\d+) FAIL', txt)
            check('PTY exit 后重连回归', bool(m) and m.group(2) == '0',
                  m.group(0) if m else 'no result')
            rc, txt = run([SMOKE, '-addr', '127.0.0.1:%d' % port, '-log', logB], timeout=180)
            sm = re.search(r'(\d+) PASS / (\d+) FAIL', txt)
            check('冒烟 18 项回归', bool(sm) and int(sm.group(1)) >= 18 and sm.group(2) == '0',
                  sm.group(0) if sm else 'no result')
            if not sm or sm.group(2) != '0':
                out(txt[-2000:])

        stop(pr, fh)

    created |= (audit_files() - baseline)
    all_names = sorted(created)
    check('审计文件命名格式 日期_时间_客户端IP.log',
          bool(all_names) and all(NAME_RE.match(n) for n in all_names), str(all_names[:4]))
    check('文件名含客户端 IP',
          bool(all_names) and all('127.0.0.1' in n for n in all_names), str(all_names[:4]))
    all_body = '\n'.join(contents(created).values())
    check('所有审计文件均已落盘且无结束标记', bool(all_body.strip())
          and '==== 审计结束' not in all_body)
    check('服务退出后日志内容不为空', all(read(os.path.join(D, n)).strip() for n in created))
finally:
    for pr, fh in procs:
        stop(pr, fh)
    created |= (audit_files() - baseline)
    for n in created:
        try:
            os.remove(os.path.join(D, n))
        except OSError:
            pass
    for p in (LOG_OFF, os.path.join(D, 'audit-cmd.log'), os.path.join(D, 'audit-auto.log'),
              os.path.join(D, 'audit_test.txt'), READY, CUTOUT, CONSOLE):
        try:
            os.remove(p)
        except OSError:
            pass

out('')
out('==== RESULT: %d PASS / %d FAIL ====' % (P, F))
with open(REPORT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
sys.exit(1 if F else 0)
