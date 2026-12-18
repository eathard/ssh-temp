# -*- coding: utf-8 -*-
"""对照实验：逐字符输入第一条命令得到 (无输出) 时，客户端到底有没有
收到命令结果。客户端有结果而日志没有 -> 产品解析丢输出；客户端也没有
-> shell 尚未就绪，属于测试节奏问题，不是审计 bug。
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
EXE = os.path.join(D, 'ssh-temp.exe')
SSH = r'C:\Windows\System32\OpenSSH\ssh.exe'
ASK_SRC = os.path.join(E, 'askpass.go')
ASK_EXE = os.path.join(D, '_askpass_chars.exe')
PORT = 2467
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
              'DISPLAY': ':0', 'AUDIT_PWD': PWD})
    return e


r = subprocess.run([go_tool(), 'build', '-o', ASK_EXE, ASK_SRC],
                   capture_output=True, text=True, encoding='utf-8',
                   errors='replace', timeout=120)
print('askpass:', 'OK' if r.returncode == 0 else r.stdout + r.stderr, flush=True)

main = os.path.join(D, 'diagchars-main.log')
con = os.path.join(D, 'diagchars-console.txt')
for p in (main, con):
    try:
        os.remove(p)
    except OSError:
        pass
fh = open(con, 'w', encoding='utf-8', errors='replace')
pr = subprocess.Popen([EXE, '-audit', '-port', str(PORT), '-idle', '0',
                       '-password=' + PWD, '-log', os.path.basename(main)],
                      cwd=D, stdout=fh, stderr=subprocess.STDOUT,
                      stdin=subprocess.PIPE,
                      creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
for _ in range(100):
    if '启动完成' in read(main):
        break
    time.sleep(0.2)

before = audits()
base = [SSH, '-tt', '-o', 'StrictHostKeyChecking=no',
        '-o', 'UserKnownHostsFile=/dev/null',
        '-o', 'PreferredAuthentications=password',
        '-p', str(PORT), 'temp@127.0.0.1']
p = subprocess.Popen(base, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.STDOUT, env=env())
time.sleep(3.0)
for text in ('echo CHARS_FIRST_OK', 'echo CHARS_SECOND_OK'):
    for ch in text:
        p.stdin.write(ch.encode())
        p.stdin.flush()
        time.sleep(0.025)
    p.stdin.write(b'\r')
    p.stdin.flush()
    time.sleep(1.2)
p.stdin.write(b'exit\r')
p.stdin.flush()
try:
    client, _ = p.communicate(timeout=25)
except subprocess.TimeoutExpired:
    p.kill()
    client, _ = p.communicate()
client = (client or b'').decode('utf-8', 'replace')
print('\n=== 客户端实际收到的内容（关键看 CHARS_FIRST_OK 是否出现）===', flush=True)
print(client[-1500:], flush=True)
print('=== 客户端含 CHARS_FIRST_OK:', 'CHARS_FIRST_OK' in client, flush=True)

time.sleep(1.2)
fresh = sorted(audits() - before)
print('\n=== 新增审计文件:', fresh, flush=True)
for n in fresh:
    print('---- %s 全文 ----' % n, flush=True)
    for line in read(os.path.join(D, n)).replace('\ufeff', '').splitlines():
        print('| ' + line, flush=True)
    print('---- 结束 ----', flush=True)

if pr.poll() is None:
    try:
        pr.send_signal(signal.CTRL_BREAK_EVENT)
        pr.wait(timeout=8)
    except Exception:
        pr.kill()
fh.close()
for n in fresh:
    try:
        os.remove(os.path.join(D, n))
    except OSError:
        pass
for f in ('diagchars-main.log', 'diagchars-console.txt'):
    try:
        os.remove(os.path.join(D, f))
    except OSError:
        pass
try:
    os.remove(ASK_EXE)
except OSError:
    pass
