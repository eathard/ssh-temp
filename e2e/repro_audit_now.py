# -*- coding: utf-8 -*-
"""现场复现：用真实 Windows OpenSSH ssh.exe 按人类节奏敲命令，
把生成的审计日志全文原样打印出来，且刻意不删除产物。

覆盖三种现实情形：
  A. 带 -audit 且确实敲了命令      -> 应生成日志
  B. 带 -audit 但连上没敲命令      -> 不生成日志（延迟创建）
  C. 不带 -audit 却敲了命令        -> 不生成日志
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
ASK_EXE = os.path.join(D, '_askpass_repro.exe')
PORT = 2463
RULE = 'ssh-temp-repro-2463'
HOST = '172.16.0.106'
NAME_RE = re.compile(r'^\d{8}-\d{6}_[0-9A-Za-z._-]+\.log$')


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


def go_tool():
    return os.path.join(os.path.dirname(ROOT), '.tools', 'go', 'bin', 'go.exe')


def win_ps(cmd, timeout=60):
    try:
        r = subprocess.run(['ssh', '-T', '-o', 'BatchMode=yes',
                            '-o', 'StrictHostKeyChecking=no', '127.0.0.1', cmd],
                           capture_output=True, text=True, encoding='utf-8',
                           errors='replace', timeout=timeout)
        return r.returncode, (r.stdout or '') + (r.stderr or '')
    except subprocess.TimeoutExpired:
        return -1, 'TIMEOUT'


def start(tag, audit):
    log = os.path.join(D, 'repro-%s-main.log' % tag)
    con = os.path.join(D, 'repro-%s-console.txt' % tag)
    for p in (log, con):
        try:
            os.remove(p)
        except OSError:
            pass
    fh = open(con, 'w', encoding='utf-8', errors='replace')
    args = [EXE, '-port', str(PORT), '-idle', '0', '-password=123456',
            '-log', os.path.basename(log)]
    if audit:
        args.append('-audit')
    pr = subprocess.Popen(args, cwd=D, stdout=fh, stderr=subprocess.STDOUT,
                          stdin=subprocess.PIPE,
                          creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    for _ in range(100):
        if '启动完成' in read(log):
            break
        time.sleep(0.2)
    return pr, fh, log, con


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


def ssh_env():
    env = os.environ.copy()
    env.update({'SSH_ASKPASS': ASK_EXE, 'SSH_ASKPASS_REQUIRE': 'force',
                'DISPLAY': ':0', 'AUDIT_PWD': '123456'})
    return env


def ssh_base():
    return [SSH, '-tt', '-o', 'StrictHostKeyChecking=no',
            '-o', 'UserKnownHostsFile=/dev/null',
            '-o', 'PreferredAuthentications=password',
            '-p', str(PORT), 'temp@' + HOST]


def interactive(commands, settle=3.0, gap=1.8):
    p = subprocess.Popen(ssh_base(), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env=ssh_env())
    time.sleep(settle)
    for c in commands:
        p.stdin.write((c + '\r').encode())
        p.stdin.flush()
        time.sleep(gap)
    p.stdin.write(b'exit\r')
    p.stdin.flush()
    try:
        out_bytes, _ = p.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        p.kill()
        out_bytes, _ = p.communicate()
    return p.returncode, (out_bytes or b'').decode('utf-8', 'replace')


def idle_connect(hold=4.0):
    p = subprocess.Popen(ssh_base(), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env=ssh_env())
    time.sleep(hold)
    p.kill()
    try:
        p.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    time.sleep(1.0)


def dump(tag, before):
    fresh = sorted(audit_files() - before)
    print('    [%s] 新生成的审计文件: %s' % (tag, fresh if fresh else '无'))
    for n in fresh:
        p = os.path.join(D, n)
        txt = read(p).replace('\ufeff', '')
        print('    ---- %s (%d 字节) 全文开始 ----' % (n, os.path.getsize(p)))
        for line in txt.splitlines():
            print('    | ' + line)
        print('    ---- %s 全文结束 ----' % n)
    return set(fresh)


print('复现时间:', datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
print('exe:', EXE, '时间戳',
      datetime.datetime.fromtimestamp(os.path.getmtime(EXE)).strftime('%Y-%m-%d %H:%M:%S'))
print('客户端:', SSH, '目标:', HOST, '端口:', PORT)
print()

r = subprocess.run([go_tool(), 'build', '-o', ASK_EXE, ASK_SRC],
                   capture_output=True, text=True, encoding='utf-8', errors='replace',
                   timeout=120)
print('编译 SSH_ASKPASS:', 'OK' if r.returncode == 0 else r.stdout + r.stderr)
if r.returncode != 0:
    sys.exit(1)

rc, txt = win_ps('Remove-NetFirewallRule -DisplayName %s -ErrorAction SilentlyContinue; '
                 'New-NetFirewallRule -DisplayName %s -Direction Inbound -Protocol TCP '
                 '-LocalPort %d -Action Allow | Select-Object -ExpandProperty Name' %
                 (RULE, RULE, PORT))
print('临时放行 %d 入站:' % PORT, 'OK' if rc == 0 else txt.strip()[:200])
if rc != 0:
    HOST = '127.0.0.1'
    print('  防火墙放行失败，改用 127.0.0.1 回环')
print()

baseline = audit_files()
print('起始已有审计文件:', sorted(baseline) if baseline else '无')
print()

# A: 带 -audit + 真敲命令
print('=== A. 带 -audit 启动，真实 ssh.exe 逐条敲命令 ===')
pr, fh, log, con = start('a', True)
console = read(con)
print('    启动界面审计状态行:',
      [l.strip() for l in console.splitlines() if '审计模式' in l])
rc, client_out = interactive(['echo REPRO_AUDIT_OK', 'whoami', 'hostname'])
print('    ssh 客户端退出码:', rc)
time.sleep(1.5)
new_a = dump('A', baseline)
print('    主日志尾部:')
for l in read(log).replace('\ufeff', '').splitlines()[-6:]:
    print('    | ' + l)
stop(pr, fh)
print()

# B: 带 -audit 但连上不敲
print('=== B. 带 -audit 启动，连上但不提交任何命令 ===')
pr, fh, log, con = start('b', True)
print('    启动界面审计状态行:',
      [l.strip() for l in read(con).splitlines() if '审计模式' in l])
idle_connect()
new_b = dump('B', baseline | new_a)
stop(pr, fh)
print()

# C: 不带 -audit + 敲命令
print('=== C. 不带 -audit 启动（用户最容易踩的情况），同样敲命令 ===')
pr, fh, log, con = start('c', False)
print('    启动界面审计状态行:',
      [l.strip() for l in read(con).splitlines() if '审计模式' in l])
rc, client_out = interactive(['echo NO_AUDIT_FLAG'])
print('    ssh 客户端退出码:', rc)
time.sleep(1.5)
new_c = dump('C', baseline | new_a | new_b)
stop(pr, fh)
print()

print('=== 结论 ===')
print('A(带 -audit 且敲命令) 文件数:', len(new_a))
print('B(带 -audit 但空连接) 文件数:', len(new_b))
print('C(不带 -audit 敲命令) 文件数:', len(new_c))
print('A 产生的文件保留在', D, '未删除，可直接打开查看')

rc, txt = win_ps('Remove-NetFirewallRule -DisplayName %s -ErrorAction SilentlyContinue; '
                 'Write-Output REMOVED' % RULE)
print('清理临时入站规则:', txt.strip()[:120])
try:
    os.remove(ASK_EXE)
except OSError:
    pass
