# -*- coding: utf-8 -*-
"""跨主机回归：Ubuntu 真实 OpenSSH 客户端在密码更新后被切断。

流程：Ubuntu 上用 sshpass 建立一条保持连接的 ControlMaster -> 本机按 R
更新密码 -> 确认该 master 已断开 -> 用新密码执行远程命令、scp 传文件，
并确认旧密码被拒绝。临时入站防火墙规则在结束时删除。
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
EXE = os.path.join(D, 'ssh-temp-new.exe')
PORT = 2433
WIN = '172.16.0.106'
UBUNTU = 'mypc@172.16.0.103'
RULE = 'ssh-temp-pwdcut-2433'
SOCK = '/tmp/pwdcut-cm-2433.sock'
LOG = os.path.join(D, 'pwdcut-cross.log')
CONSOLE = os.path.join(E, 'pwdcut-cross-console.txt')
REPORT = os.path.join(E, 'pwdcut-cross-report.txt')
UPLOAD = 'pwdcut_cross.txt'

lines = []
P = F = 0


def out(s=''):
    print(s, flush=True)
    lines.append(s)


def check(name, ok, detail=''):
    global P, F
    if ok:
        P += 1
        out('PASS  %-40s %s' % (name, detail))
    else:
        F += 1
        out('FAIL  %-40s %s' % (name, detail))


def read(path):
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            return f.read()
    except OSError:
        return ''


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


def run(cmd, timeout=90):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8',
                           errors='replace', timeout=timeout, cwd=D)
        return r.returncode, (r.stdout or '') + (r.stderr or '')
    except subprocess.TimeoutExpired:
        return -1, 'TIMEOUT'


def remote(cmd, timeout=90):
    return run(['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no',
                UBUNTU, cmd], timeout)


def win_ps(cmd, timeout=60):
    return run(['ssh', '-o', 'StrictHostKeyChecking=no', '-o', 'BatchMode=yes',
                '127.0.0.1', cmd], timeout)


def stop(proc, fh):
    if proc.poll() is None:
        try:
            proc.send_signal(signal.CTRL_BREAK_EVENT)
            proc.wait(timeout=8)
        except Exception:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
    fh.close()


SSH_OPT = ('-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null '
           '-o ServerAliveInterval=1 -o ServerAliveCountMax=1')

out('ssh-temp 密码更新断链 · 跨主机回归  %s' % datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
out('Ubuntu %s -> Windows %s:%d' % (UBUNTU, WIN, PORT))
out('')

rc, txt = win_ps('New-NetFirewallRule -DisplayName %s -Direction Inbound -Protocol TCP '
                 '-LocalPort %d -Action Allow | Select-Object -ExpandProperty Name' % (RULE, PORT))
check('临时放行 %d 入站' % PORT, 'ssh-temp' in txt or 'rule' in txt.lower() or rc == 0, txt.strip()[:120])

for p in (LOG, CONSOLE):
    try:
        os.remove(p)
    except OSError:
        pass

fh = open(CONSOLE, 'w', encoding='utf-8', errors='replace')
proc = subprocess.Popen(
    [EXE, '-port', str(PORT), '-idle', '0', '-log', 'pwdcut-cross.log', '-shell', 'cmd'],
    cwd=D, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.PIPE,
    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)

try:
    check('服务启动并监听 %d' % PORT, wait_text(LOG, '启动完成，监听端口 %d' % PORT, 15))
    pwd0 = password_from_log()
    check('读取初始密码', bool(pwd0), pwd0)

    remote('rm -f %s /tmp/%s' % (SOCK, UPLOAD))
    rc, txt = remote(
        "sshpass -p '%s' ssh %s -M -S %s -f -N -p %d temp@%s; "
        "sleep 1; ssh -S %s -O check temp@%s" %
        (pwd0, SSH_OPT, SOCK, PORT, WIN, SOCK, WIN))
    check('Ubuntu 建立保持连接', 'Master running' in txt, txt.strip()[:160])

    proc.stdin.write(b'R')
    proc.stdin.flush()
    check('按 R 后界面提示切断', wait_text(CONSOLE, '已切断', 10))
    time.sleep(3)

    rc, txt = remote('ssh -S %s -O check temp@%s 2>&1; echo CHECK_RC=$?' % (SOCK, WIN))
    check('旧连接已被服务端切断', 'Master running' not in txt, txt.strip()[:160])

    pwd1 = password_from_log()
    check('新密码已生效', bool(pwd1) and pwd1 != pwd0, '%s -> %s' % (pwd0, pwd1))

    rc, txt = remote("sshpass -p '%s' ssh %s -p %d temp@%s 'echo CROSS_OK'" %
                     (pwd1, SSH_OPT, PORT, WIN))
    check('新密码可执行远程命令', 'CROSS_OK' in txt, txt.strip()[:160])

    rc, txt = remote("echo CROSS_UPLOAD > /tmp/%s; "
                     "sshpass -p '%s' scp %s -P %d /tmp/%s temp@%s:%s 2>&1; echo SCP_RC=$?" %
                     (UPLOAD, pwd1, SSH_OPT, PORT, UPLOAD, WIN, UPLOAD))
    check('新密码可走 SFTP 传文件', 'SCP_RC=0' in txt and os.path.exists(os.path.join(D, UPLOAD)),
          txt.strip()[:160])

    rc, txt = remote("sshpass -p '%s' ssh %s -p %d temp@%s 'echo SHOULD_FAIL' 2>&1; echo OLD_RC=$?" %
                     (pwd0, SSH_OPT, PORT, WIN))
    check('旧密码被真实客户端拒绝',
          'Permission denied' in txt or 'OLD_RC=255' in txt, txt.strip()[:160])

    cuts = re.findall(r'已切断 (\d+) 个旧连接', read(LOG))
    check('服务端记录切断旧连接', bool(cuts), str(cuts))
finally:
    stop(proc, fh)
    remote('rm -f %s /tmp/%s' % (SOCK, UPLOAD))
    try:
        os.remove(os.path.join(D, UPLOAD))
    except OSError:
        pass
    rc, txt = win_ps('Remove-NetFirewallRule -DisplayName %s; Write-Output REMOVED' % RULE)
    check('删除临时入站规则', 'REMOVED' in txt, txt.strip()[:120])

out('')
out('==== RESULT: %d PASS / %d FAIL ====' % (P, F))
with open(REPORT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
sys.exit(1 if F else 0)
