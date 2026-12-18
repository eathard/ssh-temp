# -*- coding: utf-8 -*-
"""审计日志现场回归：用真实 Windows OpenSSH 客户端按人类敲键盘的节奏逐条
提交命令，确认「时间 + 命令 + 结果」确实落盘；连上未提交命令、未开启
-audit 两种情况下不产生任何审计文件（避免留下误导性的空 log）。
"""
import datetime
import os
import re
import shutil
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
ASK_EXE = os.path.join(D, '_askpass.exe')
REPORT = os.path.join(E, 'audit-interactive-report.txt')
PORT = 2462
RULE = 'ssh-temp-diag-2462'
WIN = '172.16.0.106'
NAME_RE = re.compile(r'^\d{8}-\d{6}_[0-9A-Za-z._-]+\.log$')
HEAD_RE = re.compile(r'^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] > (.*)$', re.M)
JUNK = ('==== 审计开始', '==== 审计结束', '会话类型', '客户端地址', '标准输出',
        '终端输出', '字节)', '----', '文件下载', '文件上传', '退出码: -1')

lines = []
P = F = 0
created = set()


def out(s=''):
    print(s, flush=True)
    lines.append(s)


def check(name, ok, detail=''):
    global P, F
    if ok:
        P += 1
        out('PASS  %-48s %s' % (name, detail))
    else:
        F += 1
        out('FAIL  %-48s %s' % (name, detail))


def read(path):
    try:
        with open(path, 'rb') as f:
            return f.read().decode('utf-8', 'replace')
    except OSError:
        return ''


def audit_files():
    try:
        return {n for n in os.listdir(D) if NAME_RE.match(n)}
    except OSError:
        return set()


def password_from_log(log):
    for line in reversed(read(log).replace('\ufeff', '').splitlines()):
        if '连接密码:' in line:
            return line.split('连接密码:', 1)[1].strip()
    return ''


def win_ps(cmd, timeout=60):
    try:
        r = subprocess.run(['ssh', '-T', '-o', 'BatchMode=yes',
                            '-o', 'StrictHostKeyChecking=no', '127.0.0.1', cmd],
                           capture_output=True, text=True, encoding='utf-8',
                           errors='replace', timeout=timeout)
        return r.returncode, (r.stdout or '') + (r.stderr or '')
    except subprocess.TimeoutExpired:
        return -1, 'TIMEOUT'


def go_tool():
    p = shutil.which('go')
    if p:
        return p
    return os.path.join(os.path.dirname(ROOT), '.tools', 'go', 'bin', 'go.exe')


def build_askpass():
    r = subprocess.run([go_tool(), 'build', '-o', ASK_EXE, ASK_SRC],
                       capture_output=True, text=True, encoding='utf-8',
                       errors='replace', timeout=120)
    return r.returncode == 0, (r.stdout or '') + (r.stderr or '')


def start(tag, audit=True):
    log = os.path.join(D, 'ai-%s.log' % tag)
    con = os.path.join(D, 'ai-%s-console.txt' % tag)
    for p in (log, con):
        try:
            os.remove(p)
        except OSError:
            pass
    fh = open(con, 'w', encoding='utf-8', errors='replace')
    args = [EXE, '-port', str(PORT), '-idle', '0',
            '-log', os.path.basename(log)]
    if audit:
        args.append('-audit')
    pr = subprocess.Popen(args, cwd=D, stdout=fh, stderr=subprocess.STDOUT,
                          stdin=subprocess.PIPE,
                          creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    for _ in range(80):
        if '启动完成' in read(log):
            break
        time.sleep(0.2)
    return pr, fh, log, con, password_from_log(log)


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


def ssh_env(pwd):
    env = os.environ.copy()
    env.update({'SSH_ASKPASS': ASK_EXE, 'SSH_ASKPASS_REQUIRE': 'force',
                'DISPLAY': ':0', 'AUDIT_PWD': pwd})
    return env


def ssh_base():
    return [SSH, '-tt', '-o', 'StrictHostKeyChecking=no',
            '-o', 'UserKnownHostsFile=/dev/null',
            '-o', 'PreferredAuthentications=password',
            '-p', str(PORT), 'temp@' + WIN]


def interactive(pwd, commands, settle=3.0, gap=1.8):
    """按人类节奏逐条敲命令；返回 (returncode, 客户端输出)。"""
    p = subprocess.Popen(ssh_base(), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env=ssh_env(pwd))
    time.sleep(settle)  # 等 shell 启动、提示符回来
    for c in commands:
        p.stdin.write((c + '\r').encode())
        p.stdin.flush()
        time.sleep(gap)
    p.stdin.write(b'exit\r')
    p.stdin.flush()
    try:
        out_bytes, _ = p.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        p.kill()
        out_bytes, _ = p.communicate()
    return p.returncode, (out_bytes or b'').decode('utf-8', 'replace')


def idle_connect(pwd, hold=3.0):
    """连上后什么都不敲，直接断开客户端（没有任何命令提交）。"""
    p = subprocess.Popen(ssh_base(), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env=ssh_env(pwd))
    time.sleep(hold)
    p.kill()
    try:
        p.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    time.sleep(1.0)


def exec_command(pwd, command):
    cmd = [SSH, '-o', 'StrictHostKeyChecking=no',
           '-o', 'UserKnownHostsFile=/dev/null',
           '-o', 'PreferredAuthentications=password',
           '-p', str(PORT), 'temp@' + WIN, command]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           encoding='utf-8', errors='replace', timeout=60,
                           env=ssh_env(pwd))
        return r.returncode, (r.stdout or '') + (r.stderr or '')
    except subprocess.TimeoutExpired:
        return -1, 'TIMEOUT'


out('ssh-temp 审计日志 · 真实客户端交互式回归  %s' %
    datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
out('客户端: Windows OpenSSH ssh.exe（逐条输入，按人类敲键盘节奏）')
out('')

ok, txt = build_askpass()
check('编译 SSH_ASKPASS 辅助程序', ok and os.path.exists(ASK_EXE), txt.strip()[:120])
rc, txt = win_ps('Remove-NetFirewallRule -DisplayName %s -ErrorAction SilentlyContinue; '
                 'New-NetFirewallRule -DisplayName %s -Direction Inbound -Protocol TCP '
                 '-LocalPort %d -Action Allow | Select-Object -ExpandProperty Name' %
                 (RULE, RULE, PORT))
check('临时放行 %d 入站' % PORT, rc == 0, txt.strip()[:120])

baseline = audit_files()
session = None
try:
    # 场景 1：连上但没敲任何命令 —— 不应产生空审计文件
    session = start('idle', audit=True)
    pr, fh, log, con, pwd = session
    check('服务启动（审计开启）', bool(pwd), pwd)
    before = audit_files()
    idle_connect(pwd)
    fresh = audit_files() - before
    created |= fresh
    check('未提交命令的连接不生成空审计文件', not fresh, str(sorted(fresh)))
    check('界面提示审计已开启', '审计模式: 已开启' in read(con))
    stop(pr, fh)
    session = None
    time.sleep(0.5)

    # 场景 2：真实交互终端逐条敲命令
    session = start('typed', audit=True)
    pr, fh, log, con, pwd = session
    before = audit_files()
    rc, client_out = interactive(pwd, ['echo AI_INTERACTIVE_OK', 'whoami'])
    time.sleep(1.2)
    names = sorted(audit_files() - before)
    created |= set(names)
    check('交互式会话生成审计文件', len(names) == 1, str(names))
    body = '\n'.join(read(os.path.join(D, n)).replace('\ufeff', '') for n in names)
    heads = HEAD_RE.findall(body)
    check('命令头带完整时间戳且原文正确',
          len(heads) == 3 and heads[0][1] == 'echo AI_INTERACTIVE_OK'
          and heads[1][1] == 'whoami' and heads[2][1] == 'exit',
          str(heads))
    check('每条命令紧跟真实执行结果',
          '\nAI_INTERACTIVE_OK\n' in body.replace('\r', '') and 'zz' in body,
          'body=%d bytes' % len(body))
    check('无元数据/碎片/控制序列',
          not [k for k in JUNK if k in body] and '\x1b[' not in body)
    check('首次写入时界面打印完整审计路径',
          '审计日志:' in read(con) and any(n in read(con) for n in names))
    check('主日志同步记录审计文件创建',
          any('审计日志已创建: ' + n in read(log) for n in names))
    stop(pr, fh)
    session = None
    time.sleep(0.5)

    # 场景 3：exec 单条命令仍完整记录
    session = start('exec', audit=True)
    pr, fh, log, con, pwd = session
    before = audit_files()
    rc, txt = exec_command(pwd, 'echo AI_EXEC_OK')
    check('真实 ssh 执行命令成功', 'AI_EXEC_OK' in txt, txt.strip()[:120])
    time.sleep(1.0)
    names = sorted(audit_files() - before)
    created |= set(names)
    body = '\n'.join(read(os.path.join(D, n)).replace('\ufeff', '') for n in names)
    check('exec 命令/结果/退出码齐全',
          bool(names) and '> echo AI_EXEC_OK' in body
          and '\nAI_EXEC_OK\n' in body.replace('\r', '')
          and re.search(r'^\[[\d\-: ]+\] 退出码: 0$', body, re.M) is not None,
          str(names))
    stop(pr, fh)
    session = None
    time.sleep(0.5)

    # 场景 4：未开启 -audit 时零审计文件
    session = start('off', audit=False)
    pr, fh, log, con, pwd = session
    before = audit_files()
    interactive(pwd, ['echo AI_NO_AUDIT'], settle=2.5, gap=1.0)
    fresh = audit_files() - before
    created |= fresh
    check('未开启 -audit 时零审计文件', not fresh, str(sorted(fresh)))
    check('界面明确提示审计未开启', '审计模式: 未开启' in read(con))
    stop(pr, fh)
    session = None
finally:
    if session is not None:
        stop(session[0], session[1])
    created |= (audit_files() - baseline)
    for n in created:
        try:
            os.remove(os.path.join(D, n))
        except OSError:
            pass
    for tag in ('idle', 'typed', 'exec', 'off'):
        for suffix in ('.log', '-console.txt'):
            p = os.path.join(D, 'ai-%s%s' % (tag, suffix))
            try:
                os.remove(p)
            except OSError:
                pass
    try:
        os.remove(ASK_EXE)
    except OSError:
        pass
    rc, txt = win_ps('Remove-NetFirewallRule -DisplayName %s -ErrorAction SilentlyContinue; '
                     'Write-Output REMOVED' % RULE)
    check('删除临时入站规则', 'REMOVED' in txt, txt.strip()[:120])

out('')
out('==== RESULT: %d PASS / %d FAIL ====' % (P, F))
with open(REPORT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
sys.exit(1 if F else 0)
