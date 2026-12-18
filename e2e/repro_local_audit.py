# -*- coding: utf-8 -*-
"""针对用户当前正在运行的 ssh-temp.exe 实例（命令行带 -audit）做现场验证：
用真实 Windows OpenSSH 客户端，分别从 127.0.0.1 / localhost / 本机 IP
按人类节奏逐条敲命令，观察是否生成审计日志，并打印新增日志全文。

不启动新实例、不改变用户进程，只做连接与只读命令。
"""
import datetime
import os
import re
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
D = os.path.join(ROOT, 'dist')
E = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(D, 'ssh-temp.exe')
SSH = r'C:\Windows\System32\OpenSSH\ssh.exe'
ASK_SRC = os.path.join(E, 'askpass.go')
ASK_EXE = os.path.join(D, '_askpass_local.exe')
MAIN_LOG = os.path.join(D, 'ssh-temp.log')
PORT = 2222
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


def password_from_log():
    for line in reversed(read(MAIN_LOG).replace('\ufeff', '').splitlines()):
        if '连接密码:' in line:
            return line.split('连接密码:', 1)[1].strip()
    return ''


def go_tool():
    return os.path.join(os.path.dirname(ROOT), '.tools', 'go', 'bin', 'go.exe')


def ssh_env(pwd):
    env = os.environ.copy()
    env.update({'SSH_ASKPASS': ASK_EXE, 'SSH_ASKPASS_REQUIRE': 'force',
                'DISPLAY': ':0', 'AUDIT_PWD': pwd})
    return env


def interactive(host, pwd, commands, settle=3.0, gap=1.8):
    base = [SSH, '-tt', '-o', 'StrictHostKeyChecking=no',
            '-o', 'UserKnownHostsFile=/dev/null',
            '-o', 'PreferredAuthentications=password',
            '-p', str(PORT), 'temp@' + host]
    p = subprocess.Popen(base, stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env=ssh_env(pwd))
    time.sleep(settle)
    for c in commands:
        p.stdin.write((c + '\r').encode())
        p.stdin.flush()
        time.sleep(gap)
    p.stdin.write(b'exit\r')
    p.stdin.flush()
    try:
        out_bytes, _ = p.communicate(timeout=25)
    except subprocess.TimeoutExpired:
        p.kill()
        out_bytes, _ = p.communicate()
    return p.returncode, (out_bytes or b'').decode('utf-8', 'replace')


def exec_one(host, pwd, command):
    cmd = [SSH, '-o', 'StrictHostKeyChecking=no',
           '-o', 'UserKnownHostsFile=/dev/null',
           '-o', 'PreferredAuthentications=password',
           '-p', str(PORT), 'temp@' + host, command]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           encoding='utf-8', errors='replace', timeout=60,
                           env=ssh_env(pwd))
        return r.returncode, (r.stdout or '') + (r.stderr or '')
    except subprocess.TimeoutExpired:
        return -1, 'TIMEOUT'


def dump(before, tag):
    fresh = sorted(audit_files() - before)
    print('    [%s] 新增审计文件: %s' % (tag, fresh if fresh else '无'), flush=True)
    for n in fresh:
        p = os.path.join(D, n)
        print('    ---- %s (%d 字节) 全文 ----' % (n, os.path.getsize(p)))
        for line in read(p).replace('\ufeff', '').splitlines():
            print('    | ' + line)
        print('    ---- 结束 ----')
    return set(fresh)


print('验证时间:', datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'), flush=True)
print('目标: 用户正在运行的实例 PID 181144, 端口', PORT, flush=True)
pwd = password_from_log()
print('从主日志读到的当前密码:', pwd, flush=True)
main_before = read(MAIN_LOG)
print('起始审计文件:', sorted(audit_files()), flush=True)
print(flush=True)

r = subprocess.run([go_tool(), 'build', '-o', ASK_EXE, ASK_SRC],
                   capture_output=True, text=True, encoding='utf-8',
                   errors='replace', timeout=120)
print('编译 SSH_ASKPASS:', 'OK' if r.returncode == 0 else r.stdout + r.stderr, flush=True)
if r.returncode != 0:
    sys.exit(1)

seen = set()
before_all = audit_files()
for host in ('127.0.0.1', 'localhost', '172.16.0.106'):
    print('=== 本地客户端 ssh -tt -p %d temp@%s 逐条敲命令 ===' % (PORT, host), flush=True)
    before = audit_files()
    rc, client_out = interactive(host, pwd,
                                 ['echo LOCAL_AUDIT_%s' % host.replace('.', '_').replace(':', '_'),
                                  'whoami'])
    print('    客户端退出码:', rc, flush=True)
    if 'Permission denied' in client_out or 'Connection refused' in client_out:
        print('    客户端提示:', client_out.strip()[:200], flush=True)
    time.sleep(1.5)
    seen |= dump(before, host)
    print(flush=True)

print('=== exec 方式（本地 127.0.0.1，一次性命令）===', flush=True)
before = audit_files()
rc, txt = exec_one('127.0.0.1', pwd, 'echo LOCAL_EXEC_OK')
print('    exec 退出码:', rc, '输出:', txt.strip()[:120], flush=True)
time.sleep(1.5)
seen |= dump(before, 'exec')
print(flush=True)

print('=== 主日志新增行 ===', flush=True)
old_lines = main_before.replace('\ufeff', '').splitlines()
for line in read(MAIN_LOG).replace('\ufeff', '').splitlines():
    if line not in old_lines:
        print('    | ' + line, flush=True)
print(flush=True)
print('=== 汇总: 本次共新增审计文件 %d 个 -> %s ===' % (len(seen), sorted(seen)), flush=True)
print('日志文件目录:', D, flush=True)

try:
    os.remove(ASK_EXE)
except OSError:
    pass
