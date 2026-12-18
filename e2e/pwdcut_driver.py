# -*- coding: utf-8 -*-
"""密码更新断链验证驱动。

一条命令内启动并终止服务（沙箱会回收脱离命令的后台进程）。
第 1 轮按 R 换随机密码，第 2 轮按 P 指定密码，两轮都由 pwdcut.exe
保持旧终端 + 旧 SFTP 会话，验证更新瞬间旧连接被切断、会话槽释放、
旧密码失效、槽位互斥未被迟到的旧会话收尾破坏。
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
PWD_CUT = os.path.join(D, 'pwdcut.exe')
SMOKE = os.path.join(D, 'smoke.exe')
RECHECK = os.path.join(D, 'recheck.exe')
PORT = 2432
ADDR = '127.0.0.1:%d' % PORT
LOG = os.path.join(D, 'pwdcut-direct.log')
CONSOLE = os.path.join(E, 'pwdcut-direct-console.txt')
CUTOUT = os.path.join(E, 'pwdcut-client.txt')
READY = os.path.join(E, 'pwdcut-ready.txt')
REPORT = os.path.join(E, 'pwdcut-report.txt')
NEW_FIXED = 'CutPwd_2026'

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


def run(cmd, timeout=180):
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


out('ssh-temp 密码更新断链验证  %s' % datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
out('构建: ssh-temp-new.exe / pwdcut.exe   端口: %d' % PORT)
out('')

for p in (LOG, CONSOLE, CUTOUT, READY):
    try:
        os.remove(p)
    except OSError:
        pass

fh = open(CONSOLE, 'w', encoding='utf-8', errors='replace')
proc = subprocess.Popen(
    [EXE, '-port', str(PORT), '-idle', '0', '-log', 'pwdcut-direct.log', '-shell', 'cmd'],
    cwd=D, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.PIPE,
    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
cut = None
cutfh = None

try:
    ready = wait_text(LOG, '启动完成，监听端口 %d' % PORT, 15)
    check('服务启动并监听 %d' % PORT, ready)
    if not ready:
        out(read(CONSOLE))
        raise SystemExit(1)

    cutfh = open(CUTOUT, 'w', encoding='utf-8', errors='replace')
    cut = subprocess.Popen([PWD_CUT, '-addr', ADDR, '-log', LOG,
                            '-ready', READY, '-rounds', '2'],
                           cwd=D, stdout=cutfh, stderr=subprocess.STDOUT)

    # 第 1 轮按 R，第 2 轮按 P 指定新密码；READY 由客户端每轮重写。
    for i, key in ((1, b'R'), (2, ('P' + NEW_FIXED + '\n').encode('utf-8'))):
        if not wait_text(READY, 'READY %d' % i, 40):
            check('R%d 客户端就绪' % i, False, 'READY 未出现')
            break
        proc.stdin.write(key)
        proc.stdin.flush()
        out('  已触发第 %d 轮密码更新: %r' % (i, key))

    try:
        cut.wait(timeout=150)
    except subprocess.TimeoutExpired:
        cut.kill()
        check('专项客户端在时限内结束', False, 'TIMEOUT')
    cutfh.close()
    cutfh = None

    txt = read(CUTOUT)
    out(txt.strip())
    m = re.search(r'RESULT: (\d+) PASS / (\d+) FAIL', txt)
    check('专项客户端两轮全部通过', bool(m) and m.group(2) == '0' and cut.returncode == 0,
          m.group(0) if m else 'no result')

    # 两轮各切断 2 条旧连接（终端 + 传输各一条 TCP）。
    cuts = re.findall(r'已切断 (\d+) 个旧连接', read(LOG))
    check('日志两次记录切断旧连接', len(cuts) >= 2, str(cuts))
    check('每轮切断终端与传输两条连接', len(cuts) >= 2 and all(int(n) >= 2 for n in cuts[:2]), str(cuts[:2]))
    check('界面明确提示旧连接已切断', '旧连接已切断' in read(CONSOLE))
    check('日志明确提示会话槽已释放', '会话槽已全部释放' in read(LOG))
    check('按 P 指定的密码生效', NEW_FIXED in read(CONSOLE) and NEW_FIXED in read(LOG))
    check('服务进程在断链后仍存活', proc.poll() is None)

    # handler 收尾意味着 ConPTY 子进程已终止、SFTP 请求循环与文件句柄已关闭。
    def ended(pattern):
        return len(re.findall(pattern, read(LOG)))
    until = time.time() + 6
    while time.time() < until and (ended(r'终端会话结束') < 2 or ended(r'文件传输会话结束') < 2):
        time.sleep(0.2)
    check('旧终端会话 handler 已收尾', ended(r'终端会话结束') >= 2,
          '终端会话结束 x%d' % ended(r'终端会话结束'))
    check('旧传输会话 handler 已收尾', ended(r'文件传输会话结束') >= 2,
          '文件传输会话结束 x%d' % ended(r'文件传输会话结束'))

    # 断链改动不应破坏既有行为。
    rc, t = run([RECHECK, '-addr', ADDR, '-log', LOG, '-rounds', '3'], timeout=180)
    m2 = re.search(r'RESULT: (\d+) PASS / (\d+) FAIL', t)
    check('PTY exit 后重连回归', bool(m2) and m2.group(2) == '0', m2.group(0) if m2 else 'no result')
    rc, t = run([SMOKE, '-addr', ADDR, '-log', LOG], timeout=180)
    sm = re.search(r'(\d+) PASS / (\d+) FAIL', t)
    check('冒烟 18 项回归', bool(sm) and int(sm.group(1)) >= 18 and sm.group(2) == '0',
          sm.group(0) if sm else 'no result')
    if not sm or sm.group(2) != '0':
        out(t[-2000:])
finally:
    if cut is not None and cut.poll() is None:
        cut.kill()
    if cutfh is not None:
        cutfh.close()
    stop(proc, fh)

out('')
out('==== RESULT: %d PASS / %d FAIL ====' % (P, F))
with open(REPORT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
sys.exit(1 if F else 0)
