# -*- coding: utf-8 -*-
"""审计日志 PTY 重绘回归：多节奏输入 × 双 shell × 多轮。

每个命令块断言「正文必须精确等于预期输出」，多一行碎片即判 FAIL。
同时验证 IPv6 回环文件名可读、exec 正常、空连接与未开 -audit 零文件。
所有日志全文打印出来，现场可核。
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
SSH = r'C:\Windows\System32\OpenSSH\ssh.exe'
ASK_SRC = os.path.join(E, 'askpass.go')
ASK_EXE = os.path.join(D, '_askpass_stress.exe')
REPORT = os.path.join(E, 'audit-pty-stress-report.txt')
PORT = 2466
PWD = '123456'
NAME_RE = re.compile(r'^\d{8}-\d{6}_[0-9A-Za-z._-]+\.log$')
HEAD_RE = re.compile(r'^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] (?:PS|cmd)(?: .*?)?> (.*)$')

lines = []
P = F = 0
kept = set()


def out(s=''):
    print(s, flush=True)
    lines.append(s)


def check(name, ok, detail=''):
    global P, F
    if ok:
        P += 1
        out('PASS  %-52s %s' % (name, detail))
    else:
        F += 1
        out('FAIL  %-52s %s' % (name, detail))


def read(p):
    try:
        with open(p, 'rb') as f:
            return f.read().decode('utf-8', 'replace')
    except OSError:
        return ''


def audits():
    try:
        return {n for n in os.listdir(D) if NAME_RE.match(n)}
    except OSError:
        return set()


def go_tool():
    return os.path.join(os.path.dirname(ROOT), '.tools', 'go', 'bin', 'go.exe')


def env():
    e = os.environ.copy()
    e.update({'SSH_ASKPASS': ASK_EXE, 'SSH_ASKPASS_REQUIRE': 'force',
              'DISPLAY': ':0', 'AUDIT_PWD': PWD})
    return e


def ssh_base(host, pty=True):
    a = [SSH]
    if pty:
        a.append('-tt')
    a += ['-o', 'StrictHostKeyChecking=no',
          '-o', 'UserKnownHostsFile=/dev/null',
          '-o', 'PreferredAuthentications=password',
          '-p', str(PORT), 'temp@' + host]
    return a


def start(tag, audit=True, shell=None):
    log = os.path.join(D, 'stress-%s-main.log' % tag)
    con = os.path.join(D, 'stress-%s-console.txt' % tag)
    for p in (log, con):
        try:
            os.remove(p)
        except OSError:
            pass
    fh = open(con, 'w', encoding='utf-8', errors='replace')
    args = [EXE, '-port', str(PORT), '-idle', '0', '-password=' + PWD,
            '-log', os.path.basename(log)]
    if audit:
        args.append('-audit')
    if shell:
        args += ['-shell', shell]
    pr = subprocess.Popen(args, cwd=D, stdout=fh, stderr=subprocess.STDOUT,
                          stdin=subprocess.PIPE,
                          creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    for _ in range(100):
        if '启动完成' in read(log):
            break
        time.sleep(0.2)
    return pr, fh, con


def stop(pr, fh):
    if pr is not None and pr.poll() is None:
        try:
            pr.send_signal(signal.CTRL_BREAK_EVENT)
            pr.wait(timeout=8)
        except Exception:
            try:
                pr.terminate()
                pr.wait(timeout=5)
            except Exception:
                pr.kill()
    if fh is not None:
        fh.close()


def feed(p, text, rhythm):
    """按指定节奏把一行命令送进 stdin。"""
    if rhythm == 'whole':
        p.stdin.write((text + '\r').encode())
        p.stdin.flush()
    elif rhythm == 'chars':
        for ch in text:
            p.stdin.write(ch.encode())
            p.stdin.flush()
            time.sleep(0.025)
        p.stdin.write(b'\r')
        p.stdin.flush()
    elif rhythm == 'halves':
        k = len(text) // 2
        p.stdin.write(text[:k].encode())
        p.stdin.flush()
        time.sleep(0.12)
        p.stdin.write((text[k:] + '\r').encode())
        p.stdin.flush()
    elif rhythm == 'fast':
        p.stdin.write((text + '\r').encode())
        p.stdin.flush()


def interactive(host, rhythm, round_no, shell_tag, settle=3.0, gap=0.9):
    marks = ['M%s_%s_%d_1' % (shell_tag, rhythm, round_no),
             'M%s_%s_%d_2' % (shell_tag, rhythm, round_no),
             'M%s_%s_%d_3' % (shell_tag, rhythm, round_no)]
    p = subprocess.Popen(ssh_base(host), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env=env())
    time.sleep(settle)
    for m in marks:
        feed(p, 'echo ' + m, rhythm)
        time.sleep(gap)
    p.stdin.write(b'exit\r')
    p.stdin.flush()
    try:
        p.communicate(timeout=25)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
    return ['echo ' + m for m in marks], marks


def paste(host, n, shell_tag, settle=3.0, gap=2.0):
    """一次性把 n 条命令按多行文本送进 stdin（模拟粘贴）。"""
    marks = ['P%s_%d_%d' % (shell_tag, n, i + 1) for i in range(n)]
    p = subprocess.Popen(ssh_base(host), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env=env())
    time.sleep(settle)
    p.stdin.write(''.join('echo ' + m + '\r\n' for m in marks).encode())
    p.stdin.flush()
    time.sleep(gap)
    p.stdin.write(b'exit\r')
    p.stdin.flush()
    try:
        p.communicate(timeout=25)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
    return ['echo ' + m for m in marks], marks


def burst(host, shell_tag, settle=3.0, gap=2.0):
    """两条命令连续回车，中间不留间隔。"""
    marks = ['B%s_1' % shell_tag, 'B%s_2' % shell_tag]
    p = subprocess.Popen(ssh_base(host), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env=env())
    time.sleep(settle)
    p.stdin.write(('echo ' + marks[0] + '\r' + 'echo ' + marks[1] + '\r').encode())
    p.stdin.flush()
    time.sleep(gap)
    p.stdin.write(b'exit\r')
    p.stdin.flush()
    try:
        p.communicate(timeout=25)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
    return ['echo ' + m for m in marks], marks


def parse_blocks(txt):
    """按空行分块，返回 [(命令, [正文行...]), ...]。"""
    blocks = []
    for chunk in re.split(r'\n\s*\n', txt.strip('\n')):
        rows = [r for r in chunk.splitlines() if r.strip() != '']
        if not rows:
            continue
        m = HEAD_RE.match(rows[0])
        if not m:
            blocks.append(('<无命令头>', rows))
            continue
        body = []
        for r in rows[1:]:
            if r.startswith('[') and '退出码:' in r:
                continue
            body.append(r)
        blocks.append((m.group(1), body))
    return blocks


def show_log(path):
    out('    ---- %s (%d 字节) 全文 ----' % (os.path.basename(path), os.path.getsize(path)))
    for line in read(path).replace('\ufeff', '').splitlines():
        out('    | ' + line)
    out('    ---- 结束 ----')


def verify(tag, before, expected_cmds, expected_bodies, keep=False):
    fresh = sorted(audits() - before)
    check('%s 生成且仅生成 1 份审计日志' % tag, len(fresh) == 1, str(fresh))
    if not fresh:
        return
    path = os.path.join(D, fresh[0])
    txt = read(path).replace('\ufeff', '')
    blocks = parse_blocks(txt)
    cmds = [b[0] for b in blocks]
    check('%s 命令头与顺序正确' % tag, cmds == expected_cmds + ['exit'],
          str(cmds))
    ok = True
    details = []
    for i, (cmd, body) in enumerate(blocks):
        want = expected_bodies[i] if i < len(expected_bodies) else ['(无输出)']
        if body != want:
            ok = False
            details.append('%s: 期望 %s 实得 %s' % (cmd, want, body))
    check('%s 每块正文精确匹配（无碎片/无丢输出）' % tag, ok,
          '' if ok else ' ; '.join(details))
    show_log(path)
    if keep:
        kept.add(fresh[0])
    else:
        for n in fresh:
            try:
                os.remove(os.path.join(D, n))
            except OSError:
                pass


out('ssh-temp 审计 PTY 重绘压力回归  %s' %
    datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
out('exe 时间戳: %s' %
    datetime.datetime.fromtimestamp(os.path.getmtime(EXE)).strftime('%Y-%m-%d %H:%M:%S'))
out('')

r = subprocess.run([go_tool(), 'build', '-o', ASK_EXE, ASK_SRC],
                   capture_output=True, text=True, encoding='utf-8',
                   errors='replace', timeout=120)
check('编译 SSH_ASKPASS 辅助程序', r.returncode == 0, r.stdout.strip()[:100])
if r.returncode != 0:
    sys.exit(1)

baseline = audits()
out('起始审计文件数: %d' % len(baseline))
out('')

rhythms = ('whole', 'chars', 'halves', 'fast')
shells = ((None, 'ps'), ('cmd', 'cmd'))

for shell, stag in shells:
    out('=== shell: %s ===' % (shell or '默认 PowerShell'))
    pr, fh, con = start('s' + stag, audit=True, shell=shell)
    console = read(con)
    check('%s 界面提示审计已开启' % stag, '审计模式: 已开启' in console)
    for rd in (1, 2):
        for rhythm in rhythms:
            tag = '%s/%s/round%d' % (stag, rhythm, rd)
            before = audits()
            cmds, marks = interactive('127.0.0.1', rhythm, rd, stag,
                                     gap=0.15 if rhythm == 'fast' else 0.9)
            time.sleep(1.0)
            verify(tag, before, cmds, [[m] for m in marks],
                   keep=(rd == 1 and rhythm == 'whole'))
            out('')
    # 多行粘贴与连续快速回车
    for n in (2, 3):
        before = audits()
        cmds, marks = paste('127.0.0.1', n, stag)
        time.sleep(1.0)
        verify('%s/paste%d' % (stag, n), before, cmds, [[m] for m in marks])
        out('')
    before = audits()
    cmds, marks = burst('127.0.0.1', stag)
    time.sleep(1.0)
    verify('%s/burst' % stag, before, cmds, [[m] for m in marks])
    out('')
    # IPv6 回环文件名
    before = audits()
    cmds, marks = interactive('localhost', 'chars', 9, stag)
    time.sleep(1.0)
    fresh = sorted(audits() - before)
    check('%s localhost 生成 1 份日志' % stag, len(fresh) == 1, str(fresh))
    if fresh:
        check('%s IPv6 回环文件名可读（localhost）' % stag,
              '_localhost.log' in fresh[0], fresh[0])
        show_log(os.path.join(D, fresh[0]))
        kept.add(fresh[0])
        for n in fresh:
            if n not in kept:
                try:
                    os.remove(os.path.join(D, n))
                except OSError:
                    pass
    # exec 一次性命令
    before = audits()
    cmd = ssh_base('127.0.0.1', pty=False) + ['echo EXEC_%s_OK' % stag]
    rr = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8',
                        errors='replace', timeout=60, env=env())
    time.sleep(1.0)
    fresh = sorted(audits() - before)
    check('%s exec 命令成功并生成日志' % stag,
          rr.returncode == 0 and 'EXEC_%s_OK' % stag in (rr.stdout or ''),
          (rr.stdout or '').strip()[:80])
    if fresh:
        txt = read(os.path.join(D, fresh[0])).replace('\ufeff', '')
        check('%s exec 日志含命令/结果/退出码' % stag,
              '> echo EXEC_%s_OK' % stag in txt and '退出码: 0' in txt)
        show_log(os.path.join(D, fresh[0]))
        for n in fresh:
            if n not in kept:
                try:
                    os.remove(os.path.join(D, n))
                except OSError:
                    pass
    stop(pr, fh)
    out('')

# 空连接零文件
pr, fh, con = start('idle', audit=True)
before = audits()
p = subprocess.Popen(ssh_base('127.0.0.1'), stdin=subprocess.PIPE,
                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env())
time.sleep(3.5)
p.kill()
try:
    p.communicate(timeout=5)
except subprocess.TimeoutExpired:
    pass
time.sleep(1.0)
check('带 -audit 但空连接不生成文件', len(audits() - before) == 0)
stop(pr, fh)

# 未开 -audit 零文件
pr, fh, con = start('noaudit', audit=False)
check('未开启时界面明确提示', '审计模式: 未开启' in read(con))
before = audits()
cmds, marks = interactive('127.0.0.1', 'chars', 7, 'na')
time.sleep(1.0)
check('未开启 -audit 敲命令零审计文件', len(audits() - before) == 0)
stop(pr, fh)

out('')
out('==== RESULT: %d PASS / %d FAIL ====' % (P, F))
out('保留的审计日志样本: %s' % sorted(kept))

# 清理临时 main/console
for f in os.listdir(D):
    if f.startswith('stress-') and (f.endswith('.log') or f.endswith('.txt')):
        try:
            os.remove(os.path.join(D, f))
        except OSError:
            pass
try:
    os.remove(ASK_EXE)
except OSError:
    pass
with open(REPORT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
