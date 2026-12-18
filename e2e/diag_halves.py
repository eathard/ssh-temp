# -*- coding: utf-8 -*-
"""抓 cmd.exe 下「命令分两段输入」时的 ConPTY 原始字节，定位第二段回显
为什么会独立成行写进审计日志。临时诊断用。
"""
import os
import signal
import subprocess
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
D = os.path.join(ROOT, 'dist')
E = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(D, 'diag-audit.exe')
SSH = r'C:\Windows\System32\OpenSSH\ssh.exe'
ASK_SRC = os.path.join(E, 'askpass.go')
ASK_EXE = os.path.join(D, '_askpass_halves.exe')
DUMP = os.path.join(E, 'halves-raw-dump.txt')
MAIN = os.path.join(D, 'halves-main.log')
CON = os.path.join(D, 'halves-console.txt')
PORT = 2468
PWD = '123456'


def read(p):
    try:
        with open(p, 'rb') as f:
            return f.read().decode('utf-8', 'replace')
    except OSError:
        return ''


def go_tool():
    return os.path.join(os.path.dirname(ROOT), '.tools', 'go', 'bin', 'go.exe')


for p in (DUMP, MAIN, CON):
    try:
        os.remove(p)
    except OSError:
        pass

subprocess.run([go_tool(), 'build', '-o', ASK_EXE, ASK_SRC],
               capture_output=True, timeout=120)
env = os.environ.copy()
env.update({'SSH_ASKPASS': ASK_EXE, 'SSH_ASKPASS_REQUIRE': 'force',
            'DISPLAY': ':0', 'AUDIT_PWD': PWD,
            'SSH_TEMP_AUDIT_DUMP': DUMP})
fh = open(CON, 'w', encoding='utf-8', errors='replace')
srv = os.environ.copy()
srv['SSH_TEMP_AUDIT_DUMP'] = DUMP
pr = subprocess.Popen([EXE, '-audit', '-shell', 'cmd', '-port', str(PORT),
                       '-idle', '0', '-password=' + PWD,
                       '-log', os.path.basename(MAIN)],
                      cwd=D, stdout=fh, stderr=subprocess.STDOUT,
                      stdin=subprocess.PIPE, env=srv,
                      creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
for _ in range(100):
    if '启动完成' in read(MAIN):
        break
    time.sleep(0.2)

base = [SSH, '-tt', '-o', 'StrictHostKeyChecking=no',
        '-o', 'UserKnownHostsFile=/dev/null',
        '-o', 'PreferredAuthentications=password',
        '-p', str(PORT), 'temp@127.0.0.1']
p = subprocess.Popen(base, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.STDOUT, env=env)
time.sleep(3.0)
for n in (1, 2):
    text = 'echo HALVES_OK_%d' % n
    k = len(text) // 2
    print('>>> 第一段 %r' % text[:k], flush=True)
    p.stdin.write(text[:k].encode())
    p.stdin.flush()
    time.sleep(0.12)
    print('>>> 第二段 %r' % text[k:], flush=True)
    p.stdin.write((text[k:] + '\r').encode())
    p.stdin.flush()
    time.sleep(1.2)
p.stdin.write(b'exit\r')
p.stdin.flush()
try:
    client, _ = p.communicate(timeout=25)
except subprocess.TimeoutExpired:
    p.kill()
    client, _ = p.communicate()
print('=== 客户端输出尾部 ===', flush=True)
print((client or b'').decode('utf-8', 'replace')[-800:], flush=True)

if pr.poll() is None:
    try:
        pr.send_signal(signal.CTRL_BREAK_EVENT)
        pr.wait(timeout=8)
    except Exception:
        pr.kill()
fh.close()
print('=== 原始 dump 全文 ===', flush=True)
print(read(DUMP), flush=True)
try:
    os.remove(ASK_EXE)
except OSError:
    pass
