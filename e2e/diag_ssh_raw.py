# -*- coding: utf-8 -*-
"""用真实 SSH 会话抓取进入审计模块的 ConPTY 原始字节，定位回显碎片来源。
诊断版 exe 由 `go build -tags` 之外的临时 dump 代码编译而来，不替换交付物。
"""
import os
import re
import signal
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
D = os.path.join(ROOT, 'dist')
E = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(D, 'diag-audit.exe')
SSH = r'C:\Windows\System32\OpenSSH\ssh.exe'
ASK_SRC = os.path.join(E, 'askpass.go')
ASK_EXE = os.path.join(D, '_askpass_diag.exe')
DUMP = os.path.join(E, 'ssh-raw-dump.txt')
MAIN = os.path.join(D, 'diag-main.log')
CON = os.path.join(D, 'diag-console.txt')
PORT = 2465
HOST = '127.0.0.1'
PWD = '123456'
NAME_RE = re.compile(r'^\d{8}-\d{6}_[0-9A-Za-z._-]+\.log$')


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
              'DISPLAY': ':0', 'AUDIT_PWD': PWD,
              'SSH_TEMP_AUDIT_DUMP': DUMP})
    return e


def ssh_base():
    return [SSH, '-tt', '-o', 'StrictHostKeyChecking=no',
            '-o', 'UserKnownHostsFile=/dev/null',
            '-o', 'PreferredAuthentications=password',
            '-p', str(PORT), 'temp@' + HOST]


def interactive(commands, settle=3.0, gap=1.5):
    p = subprocess.Popen(ssh_base(), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env=env())
    time.sleep(settle)
    for c in commands:
        p.stdin.write((c + '\r').encode())
        p.stdin.flush()
        time.sleep(gap)
    p.stdin.write(b'exit\r')
    p.stdin.flush()
    try:
        p.communicate(timeout=25)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
    return p.returncode


for p in (DUMP, MAIN, CON):
    try:
        os.remove(p)
    except OSError:
        pass

r = subprocess.run([go_tool(), 'build', '-o', ASK_EXE, ASK_SRC],
                   capture_output=True, text=True, encoding='utf-8',
                   errors='replace', timeout=120)
print('askpass:', 'OK' if r.returncode == 0 else r.stdout + r.stderr, flush=True)

fh = open(CON, 'w', encoding='utf-8', errors='replace')
srv_env = os.environ.copy()
srv_env['SSH_TEMP_AUDIT_DUMP'] = DUMP
pr = subprocess.Popen([EXE, '-audit', '-port', str(PORT), '-idle', '0',
                       '-password=' + PWD, '-log', os.path.basename(MAIN)],
                      cwd=D, stdout=fh, stderr=subprocess.STDOUT,
                      stdin=subprocess.PIPE, env=srv_env,
                      creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
for _ in range(100):
    if '启动完成' in read(MAIN):
        break
    time.sleep(0.2)

baseline = audits()
print('基准审计文件:', sorted(baseline), flush=True)
for i in range(3):
    print('--- 第 %d 轮交互 ---' % (i + 1), flush=True)
    before = audits()
    interactive(['echo RAW_OK_%d' % i, 'whoami', 'hostname'])
    time.sleep(1.0)
    fresh = sorted(audits() - before)
    print('    新增:', fresh, flush=True)
    for n in fresh:
        print('    ---- %s ----' % n, flush=True)
        for line in read(os.path.join(D, n)).replace('\ufeff', '').splitlines():
            print('    | ' + line, flush=True)
        print('    ---- 结束 ----', flush=True)

if pr.poll() is None:
    try:
        pr.send_signal(signal.CTRL_BREAK_EVENT)
        pr.wait(timeout=8)
    except Exception:
        pr.kill()
fh.close()

print('\n=== 原始 dump 大小 ===', os.path.getsize(DUMP) if os.path.exists(DUMP) else 0, flush=True)
print('=== dump 中含 CSI 光标定位/单独 CR 的 chunk ===', flush=True)
for block in read(DUMP).split('=== chunk=')[1:]:
    if any(x in block for x in ('\\x1b[',)) and any(c in block for c in ('w', 'e', 'o', 'x')):
        print('  chunk=' + block[:600].replace('\n', ' | '), flush=True)

try:
    os.remove(ASK_EXE)
except OSError:
    pass
