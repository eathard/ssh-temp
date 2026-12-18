# -*- coding: utf-8 -*-
"""审计模式跨主机回归：Ubuntu 真实 OpenSSH 客户端执行命令后，审计日志里
只有「时间 + 命令 + 结果」，文件名中的客户端 IP 为 Ubuntu 主机地址；
纯 scp/SFTP 文件传输不产生审计文件。临时入站规则用后删除。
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
PORT = 2445
WIN = '172.16.0.106'
CLIENT_IP = '172.16.0.103'
UBUNTU = 'mypc@' + CLIENT_IP
RULE = 'ssh-temp-audit-2445'
LOG = os.path.join(D, 'audit-cross.log')
CONSOLE = os.path.join(E, 'audit-cross-console.txt')
REPORT = os.path.join(E, 'audit-cross-report.txt')
UPLOAD = 'audit_cross.txt'
NAME_RE = re.compile(r'^\d{8}-\d{6}_[0-9A-Za-z._-]+\.log$')
HEAD_RE = re.compile(r'^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] > (.*)$', re.M)
SSH_OPT = '-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null'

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


def wait_text(path, needle, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        if needle in read(path):
            return True
        time.sleep(0.1)
    return False


def password_from_log():
    for line in reversed(read(LOG).replace('\ufeff', '').splitlines()):
        if '连接密码:' in line:
            return line.split('连接密码:', 1)[1].strip()
    return ''


def run(cmd, timeout=120):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8',
                           errors='replace', timeout=timeout, cwd=D)
        return r.returncode, (r.stdout or '') + (r.stderr or '')
    except subprocess.TimeoutExpired:
        return -1, 'TIMEOUT'


def remote(cmd, timeout=120):
    return run(['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no',
                UBUNTU, cmd], timeout)


def win_ps(cmd, timeout=60):
    return run(['ssh', '-o', 'StrictHostKeyChecking=no', '-o', 'BatchMode=yes',
                '127.0.0.1', cmd], timeout)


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


out('ssh-temp 审计日志内容 · 跨主机回归  %s' % datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
out('Ubuntu %s -> Windows %s:%d' % (UBUNTU, WIN, PORT))
out('')

rc, txt = win_ps('New-NetFirewallRule -DisplayName %s -Direction Inbound -Protocol TCP '
                 '-LocalPort %d -Action Allow | Select-Object -ExpandProperty Name' % (RULE, PORT))
check('临时放行 %d 入站' % PORT, rc == 0, txt.strip()[:120])

for p in (LOG, CONSOLE):
    try:
        os.remove(p)
    except OSError:
        pass
baseline = audit_files()
created = set()
proc = None
fh = None

try:
    fh = open(CONSOLE, 'w', encoding='utf-8', errors='replace')
    proc = subprocess.Popen(
        [EXE, '-port', str(PORT), '-idle', '0', '-log', 'audit-cross.log',
         '-shell', 'cmd', '-audit'],
        cwd=D, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.PIPE,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    check('服务启动并监听 %d' % PORT, wait_text(LOG, '启动完成，监听端口 %d' % PORT, 15))
    pwd = password_from_log()
    check('读取当前密码', bool(pwd), pwd)

    remote('echo AUDIT_CROSS_UPLOAD > /tmp/%s' % UPLOAD)
    rc, txt = remote("sshpass -p '%s' ssh %s -p %d temp@%s 'echo AUDIT_CROSS_OK'" %
                     (pwd, SSH_OPT, PORT, WIN))
    check('真实 ssh 执行命令成功', 'AUDIT_CROSS_OK' in txt, txt.strip()[:160])
    time.sleep(1.2)
    exec_names = audit_files() - baseline
    created |= exec_names
    check('exec 生成审计文件', bool(exec_names), str(sorted(exec_names)))

    before = audit_files()
    rc, txt = remote("sshpass -p '%s' scp %s -P %d /tmp/%s temp@%s:%s 2>&1; echo SCP_RC=$?" %
                     (pwd, SSH_OPT, PORT, UPLOAD, WIN, UPLOAD))
    check('真实 scp 传文件成功', 'SCP_RC=0' in txt and os.path.exists(os.path.join(D, UPLOAD)),
          txt.strip()[:160])
    time.sleep(1.2)
    sftp_names = audit_files() - before
    created |= sftp_names
    check('纯文件传输不生成审计文件', not sftp_names, str(sorted(sftp_names)))

    check('审计文件名含真实客户端 IP',
          bool(exec_names) and all(CLIENT_IP in n for n in exec_names), str(sorted(exec_names)))
    check('审计文件命名格式正确',
          bool(created) and all(NAME_RE.match(n) for n in created), str(sorted(created)))

    body = '\n'.join(read(os.path.join(D, n)) for n in exec_names).replace('\ufeff', '')
    heads = HEAD_RE.findall(body)
    check('日志只有一行命令头且原文正确',
          len(heads) == 1 and heads[0][1] == 'echo AUDIT_CROSS_OK', str(heads))
    check('命令头带完整时间戳',
          bool(heads) and re.match(r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$', heads[0][0])
          if heads else False, heads[0][0] if heads else '')
    check('紧跟命令输出', '\nAUDIT_CROSS_OK\n' in body.replace('\r', ''))
    check('记录退出码', re.search(r'^\[[\d\-: ]+\] 退出码: 0$', body, re.M) is not None)
    junk = [k for k in ('==== 审计开始', '==== 审计结束', '会话类型', '客户端地址',
                        '标准输出', '终端输出', '字节)', '----', '文件下载', '文件上传')
            if k in body]
    check('无元数据/碎片/文件传输流水', not junk, str(junk))
    check('无终端控制序列', '\x1b[' not in body)
    check('日志已落盘且无结束标记', bool(body.strip()) and '==== 审计结束' not in body)
finally:
    stop(proc, fh)
    created |= (audit_files() - baseline)
    remote('rm -f /tmp/%s' % UPLOAD)
    for n in created:
        try:
            os.remove(os.path.join(D, n))
        except OSError:
            pass
    for p in (LOG, CONSOLE, os.path.join(D, UPLOAD)):
        try:
            os.remove(p)
        except OSError:
            pass
    rc, txt = win_ps('Remove-NetFirewallRule -DisplayName %s; Write-Output REMOVED' % RULE)
    check('删除临时入站规则', 'REMOVED' in txt, txt.strip()[:120])

out('')
out('==== RESULT: %d PASS / %d FAIL ====' % (P, F))
with open(REPORT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
sys.exit(1 if F else 0)
