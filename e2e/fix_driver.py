# -*- coding: utf-8 -*-
"""「掉线回不来」修复验证驱动。

一条命令内启动并终止服务（沙箱会回收脱离命令的后台进程）。验证：
  1) PTY 里敲 exit 后会话自行结束、shell 槽释放、可立即重连（recheck.exe）
  2) 冒烟 18 项回归（smoke.exe）
  3) 界面/日志输出完整连接命令，端口与实际监听一致
  4) 按 R 换密码后重新打印当前连接信息、旧密码失效、新密码可用
  5) -idle 默认 120 分钟，且未引入任何 -connect 参数
"""
import datetime
import os
import re
import shlex
import signal
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
D = os.path.join(ROOT, 'dist')
E = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(D, 'ssh-temp-new.exe')
SMOKE = os.path.join(D, 'smoke.exe')
RECHECK = os.path.join(D, 'recheck.exe')
PWDCHECK = os.path.join(D, 'pwdcheck.exe')
PORT = 2422
ADDR = '127.0.0.1:%d' % PORT
LOG = os.path.join(D, 'fix-direct.log')
CONSOLE = os.path.join(E, 'fix-direct-console.txt')
REPORT = os.path.join(E, 'fix-report.txt')

lines = []
P = F = 0


def out(s=''):
    print(s, flush=True)
    lines.append(s)


def check(name, ok, detail=''):
    global P, F
    if ok:
        P += 1
        out('PASS  %-38s %s' % (name, detail))
    else:
        F += 1
        out('FAIL  %-38s %s' % (name, detail))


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
        time.sleep(0.2)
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


out('ssh-temp 掉线修复验证  %s' % datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
out('构建: ssh-temp-new.exe / recheck.exe   端口: %d' % PORT)
out('')

# 0. 参数表与默认 idle
rc, txt = run([EXE, '-h'], timeout=15)
check('-idle 默认 120 分钟', 'default 120' in txt)
check('未引入 -connect 等反向连接参数', '-connect' not in txt and '-remote' not in txt)

for p in (LOG, CONSOLE):
    try:
        os.remove(p)
    except OSError:
        pass

fh = open(CONSOLE, 'w', encoding='utf-8', errors='replace')
proc = subprocess.Popen(
    [EXE, '-port', str(PORT), '-idle', '0', '-log', 'fix-direct.log', '-shell', 'cmd'],
    cwd=D, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.PIPE,
    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)

try:
    ready = wait_text(LOG, '启动完成，监听端口 %d' % PORT, 15)
    check('服务启动并监听 %d' % PORT, ready)
    if not ready:
        out(read(CONSOLE))
        raise SystemExit(1)

    pwd = password_from_log()
    check('日志含当前生效密码', bool(pwd), pwd)

    con = read(CONSOLE)
    check('界面输出完整连接命令', ('工程师请执行: ssh -p %d temp@' % PORT) in con)
    check('连接命令端口与实际监听一致', ('监听端口: %d' % PORT) in con)
    check('日志同步记录连接命令', ('当前连接信息：ssh -p %d temp@' % PORT) in read(LOG))

    # 1. PTY exit -> 立即重连
    rc, txt = run([RECHECK, '-addr', ADDR, '-log', LOG, '-rounds', '5'], timeout=180)
    out(txt.strip())
    m = re.search(r'RESULT: (\d+) PASS / (\d+) FAIL', txt)
    check('PTY exit 后 5 轮均可立即重连', bool(m) and m.group(2) == '0' and rc == 0,
          m.group(0) if m else 'no result')

    # 2. 功能回归
    rc, txt = run([SMOKE, '-addr', ADDR, '-log', LOG], timeout=180)
    sm = re.search(r'(\d+) PASS / (\d+) FAIL', txt)
    check('冒烟 18 项回归', bool(sm) and int(sm.group(1)) >= 18 and sm.group(2) == '0',
          sm.group(0) if sm else 'no result')
    if not sm or sm.group(2) != '0':
        out(txt[-2000:])

    # 2b. Ubuntu 真实 OpenSSH 客户端跨主机回归（需先放行该端口入站）
    if os.environ.get('FIX_CROSS') == '1':
        rc, txt = run(['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no',
                       'mypc@172.16.0.103',
                       'bash ~/ssh-temp-e2e/ubuntu_test.sh 172.16.0.106 %d %s'
                       % (PORT, shlex.quote(pwd))], timeout=300)
        out(txt.strip())
        m = re.search(r'RESULT: (\d+) PASS / (\d+) FAIL', txt)
        check('Ubuntu 真实客户端 16 项回归',
              bool(m) and m.group(1) == '16' and m.group(2) == '0',
              m.group(0) if m else 'no result')
        check('exit 后会话自行关闭（无 timeout）', '未自行关闭' not in txt,
              '未出现「ConPTY 会话在 exit 后未自行关闭」')

    # 3. 密码轮换后连接信息刷新
    old = pwd
    proc.stdin.write(b'R')
    proc.stdin.flush()
    check('按 R 后重新打印当前连接信息', wait_text(CONSOLE, '连接信息已更新', 8))
    new = password_from_log()
    check('新随机密码已生效', bool(new) and new != old, '%s -> %s' % (old, new))
    _, t1 = run([PWDCHECK, '-addr', ADDR, '-password', new, '-want', 'ok'], timeout=30)
    check('新密码可登录', 'PASS' in t1 and 'FAIL' not in t1, t1.strip()[:120])
    _, t2 = run([PWDCHECK, '-addr', ADDR, '-password', old, '-want', 'fail'], timeout=30)
    check('旧密码已失效', 'PASS' in t2 and 'FAIL' not in t2, t2.strip()[:120])
    check('刷新后仍带完整连接命令', ('工程师请执行: ssh -p %d temp@' % PORT) in read(CONSOLE))
finally:
    stop(proc, fh)

out('')
out('==== RESULT: %d PASS / %d FAIL ====' % (P, F))
with open(REPORT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
sys.exit(1 if F else 0)
