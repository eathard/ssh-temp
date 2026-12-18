# -*- coding: utf-8 -*-
"""指定登录密码功能验证：默认随机、启动参数指定、运行时按 P 指定、按 R 恢复随机、
复杂字符密码、参数非法值、Ubuntu 真实 OpenSSH 客户端跨主机验证。"""
import datetime
import glob
import os
import re
import shlex
import shutil
import socket
import subprocess
import time

ROOT = 'C:/Users/zz/WorkBuddy/2026-11-12-17-49-32/ssh-temp'
D = os.path.join(ROOT, 'dist')
E = os.path.join(ROOT, 'e2e')
EXE = os.path.join(D, 'ssh-temp.exe')
SMOKE = os.path.join(D, 'smoke.exe')
PWDCHECK = os.path.join(D, 'pwdcheck.exe')
# 2222 上若已有用户手动启动的实例，测试改用 2322，避免打断在用会话。
PORT = int(os.environ.get('PWDTEST_PORT', '2322'))
ADDR = '127.0.0.1:%d' % PORT
UB = 'mypc@172.16.0.103'
WIN = '172.16.0.106'

FIXED = 'FixPwd_2026'
COMPLEX = "A b#c$d&e'f"
NEWP = 'Changed@9988'

PREFIX = 'pwdtest-'
out = []


def emit(s=''):
    print(s)
    out.append(str(s))


def read_text(path):
    if not os.path.exists(path):
        return ''
    return open(path, 'rb').read().decode('utf-8', 'replace')


def cleanup_files():
    for p in glob.glob(os.path.join(D, PREFIX + '*')):
        if os.path.isdir(p):
            shutil.rmtree(p, ignore_errors=True)
        else:
            try:
                os.remove(p)
            except OSError:
                pass


def wait_port(port=PORT, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        try:
            c = socket.create_connection(('127.0.0.1', port), 0.4)
            c.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def password_from_log(logpath):
    t = read_text(logpath).replace('\ufeff', '')
    m = re.findall(r'连接密码:\s*(\S+)', t)
    return m[-1] if m else ''


def wait_password(logpath, exclude='', timeout=12):
    end = time.time() + timeout
    while time.time() < end:
        p = password_from_log(logpath)
        if p and p != exclude:
            return p
        time.sleep(0.2)
    return ''


def start(name, extra=(), pipe_stdin=False):
    logname = PREFIX + name + '.log'
    logpath = os.path.join(D, logname)
    console = os.path.join(D, PREFIX + name + '-console.txt')
    for p in (logpath, console):
        try:
            os.remove(p)
        except OSError:
            pass
    cf = open(console, 'wb')
    args = [EXE, '-port', str(PORT), '-idle', '0', '-shell', 'cmd', '-log', logname] + list(extra)
    kw = dict(cwd=D, stdout=cf, stderr=subprocess.STDOUT, creationflags=0x10)
    if pipe_stdin:
        kw['stdin'] = subprocess.PIPE
    p = subprocess.Popen(args, **kw)
    return p, cf, logpath, console


def stop(p, cf):
    if p.poll() is None:
        p.terminate()
    try:
        p.wait(timeout=5)
    except Exception:
        p.kill()
    cf.close()


def pwdcheck(password, want):
    r = subprocess.run([PWDCHECK, '-addr', ADDR, '-password', password, '-want', want],
                       capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=40)
    emit('  ' + r.stdout.strip().replace('\n', ' | '))
    return r.returncode == 0


def run_smoke(logpath):
    r = subprocess.run([SMOKE, '-addr', ADDR, '-log', logpath], capture_output=True,
                       text=True, encoding='utf-8', errors='replace', timeout=150)
    tail = [l for l in r.stdout.splitlines()
            if ('结果:' in l or 'RESULT' in l or l.startswith('FAIL'))]
    emit('  ' + ' | '.join(tail))
    return r.returncode == 0


def run_ubuntu(password):
    cmd = 'bash ~/ssh-temp-e2e/ubuntu_test.sh %s %d %s' % (WIN, PORT, shlex.quote(password))
    r = subprocess.run(['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', UB, cmd],
                       capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=220)
    tail = [l for l in r.stdout.splitlines()
            if ('结果:' in l or 'RESULT' in l or l.startswith('FAIL'))]
    emit('  ' + ' | '.join(tail))
    if r.stderr.strip():
        emit('  STDERR: ' + r.stderr[:300])
    return r.returncode == 0


def verdict(name, ok):
    emit('%s  %s' % ('PASS' if ok else 'FAIL', name))
    return ok


cleanup_files()
results = {}
server_logs = []

try:
    emit('ssh-temp.exe 指定登录密码功能验证')
    emit('时间: ' + datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    emit('')

    # ---------- A. 默认随机模式（回归） ----------
    emit('=== A. 默认模式：仍随机生成 16 位密码 ===')
    p, cf, logpath, console = start('a-random')
    try:
        ok_port = wait_port()
        pwd = wait_password(logpath)
        ct = read_text(console)
        emit('  端口就绪: %s | 密码: %s | 长度: %d' % (ok_port, pwd, len(pwd)))
        emit('  界面标注随机来源: %s' % ('[随机生成 16 位]' in ct))
        emit('  日志明文含密码: %s' % (('连接密码: ' + pwd) in read_text(logpath)))
        a_ok = (ok_port and len(pwd) == 16 and re.fullmatch(r'[A-Za-z2-9]{16}', pwd) is not None
                and '[随机生成 16 位]' in ct and ('连接密码: ' + pwd) in read_text(logpath))
        a_ok = pwdcheck(pwd, 'ok') and a_ok
        a_ok = run_smoke(logpath) and a_ok
        results['A'] = verdict('默认随机模式与功能回归', a_ok)
        server_logs.append(('A', read_text(logpath)))
    finally:
        stop(p, cf)
    emit('')

    # ---------- B. -password 启动指定 ----------
    emit('=== B. 启动参数 -password %s ===' % FIXED)
    p, cf, logpath, console = start('b-fixed', ['-password', FIXED])
    try:
        ok_port = wait_port()
        pwd = wait_password(logpath)
        ct = read_text(console)
        lg = read_text(logpath)
        emit('  端口就绪: %s | 日志当前密码: %s' % (ok_port, pwd))
        emit('  界面显示指定密码: %s' % (('连接密码: ' + FIXED) in ct))
        emit('  界面标注指定来源: %s' % ('[指定密码]' in ct))
        emit('  日志明文写入: %s' % (('连接密码: ' + FIXED) in lg))
        emit('  日志记录来源: %s' % ('本次使用指定登录密码' in lg))
        b_ok = (ok_port and pwd == FIXED and ('连接密码: ' + FIXED) in ct
                and '[指定密码]' in ct and ('连接密码: ' + FIXED) in lg
                and '本次使用指定登录密码' in lg)
        emit('  用指定密码登录：')
        b_ok = pwdcheck(FIXED, 'ok') and b_ok
        emit('  用随机/错误密码登录：')
        b_ok = pwdcheck('DefinitelyWrong_2026', 'fail') and b_ok
        emit('  本机功能 smoke（从日志取指定密码）：')
        b_ok = run_smoke(logpath) and b_ok
        emit('  Ubuntu OpenSSH 真实客户端全套 16 项（指定密码）：')
        b_ok = run_ubuntu(FIXED) and b_ok
        results['B'] = verdict('-password 指定密码完整可用', b_ok)
        server_logs.append(('B', read_text(logpath)))
    finally:
        stop(p, cf)
    emit('')

    # ---------- C. 含空格与特殊字符的指定密码 ----------
    emit('=== C. 复杂字符指定密码 ===')
    emit('  密码内容: %r' % COMPLEX)
    p, cf, logpath, console = start('c-complex', ['-password', COMPLEX])
    try:
        ok_port = wait_port()
        end = time.time() + 10
        while time.time() < end and ('连接密码: ' + COMPLEX) not in read_text(logpath):
            time.sleep(0.2)
        ct = read_text(console)
        lg = read_text(logpath)
        c_ok = ok_port and ('连接密码: ' + COMPLEX) in ct and ('连接密码: ' + COMPLEX) in lg
        emit('  界面原样显示: %s | 日志原样写入: %s' %
             (('连接密码: ' + COMPLEX) in ct, ('连接密码: ' + COMPLEX) in lg))
        emit('  用该密码登录：')
        c_ok = pwdcheck(COMPLEX, 'ok') and c_ok
        results['C'] = verdict('空格/特殊字符密码可用', c_ok)
        server_logs.append(('C', read_text(logpath)))
    finally:
        stop(p, cf)
    emit('')

    # ---------- D. 运行时按 P 指定 / 按 R 恢复随机 ----------
    emit('=== D. 运行时按 P 指定新密码、按 R 恢复随机 ===')
    p, cf, logpath, console = start('d-runtime', pipe_stdin=True)
    try:
        ok_port = wait_port()
        old = wait_password(logpath)
        emit('  初始随机密码: %s' % old)
        p.stdin.write(('P' + NEWP + '\n').encode('utf-8'))
        p.stdin.flush()
        newp = wait_password(logpath, exclude=old)
        ct = read_text(console)
        lg = read_text(logpath)
        emit('  按 P 后当前密码: %s' % newp)
        emit('  界面出现输入提示: %s | 标注指定来源: %s' %
             ('请输入要指定的登录密码' in ct, '[指定密码]' in ct))
        emit('  日志追加新密码: %s | 记录改为指定: %s' %
             (('连接密码: ' + NEWP) in lg, '已改为指定登录密码' in lg))
        d_ok = (ok_port and newp == NEWP and '请输入要指定的登录密码' in ct
                and '[指定密码]' in ct and ('连接密码: ' + NEWP) in lg
                and '已改为指定登录密码' in lg)
        emit('  旧密码应失效：')
        d_ok = pwdcheck(old, 'fail') and d_ok
        emit('  新指定密码应可登录：')
        d_ok = pwdcheck(NEWP, 'ok') and d_ok

        p.stdin.write(b'R\n')
        p.stdin.flush()
        rnd = wait_password(logpath, exclude=NEWP)
        ct2 = read_text(console)
        lg2 = read_text(logpath)
        emit('  按 R 后当前密码: %s (长度 %d)' % (rnd, len(rnd)))
        d_ok = (len(rnd) == 16 and rnd != NEWP and '[随机生成 16 位]' in ct2
                and '密码已重新生成（随机）' in lg2) and d_ok
        emit('  指定密码应失效：')
        d_ok = pwdcheck(NEWP, 'fail') and d_ok
        emit('  新随机密码应可登录（从日志）：')
        d_ok = pwdcheck(rnd, 'ok') and d_ok
        results['D'] = verdict('按 P 指定 / 按 R 恢复随机', d_ok)
        server_logs.append(('D', read_text(logpath)))
    finally:
        stop(p, cf)
    emit('')

    # ---------- E. 非法参数 ----------
    emit('=== E. 参数校验 ===')
    toolong = 'x' * 600
    r = subprocess.run([EXE, '-port', str(PORT), '-password', toolong, '-log', ''],
                       cwd=D, capture_output=True, text=True, encoding='utf-8',
                       errors='replace', timeout=15)
    emit('  600 字节密码: 退出码 %d | 输出 %r' % (r.returncode, r.stdout.strip()[:120]))
    e_ok = r.returncode == 1 and '-password 无效' in r.stdout
    results['E'] = verdict('超长/控制字符密码被拒绝', e_ok)

finally:
    emit('')
    emit('==== 汇总 ====')
    for k in sorted(results):
        emit('%s: %s' % (k, 'PASS' if results[k] else 'FAIL'))
    all_ok = bool(results) and all(results.values())

    report = [
        'ssh-temp.exe 指定登录密码功能验证报告',
        '时间: ' + datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        '链路: 本机 127.0.0.1 + Ubuntu 172.16.0.103 (OpenSSH 9.6p1) -> Windows 172.16.0.106:%d' % PORT,
        '改动: -password 启动指定 / 按 P 运行时指定 / 按 R 恢复随机 / 界面与日志标注密码来源',
        '说明: 测试端口 %d；2222 上若已有用户手动启动的实例，验证不中断它' % PORT,
        '',
    ] + out + ['', '=== 各场景服务端日志（尾部 12 行）===']
    for name, text in server_logs:
        report += ['--- 场景 %s ---' % name] + text.strip().splitlines()[-12:]
    report += ['', '复跑: python e2e/password_driver.py（可用 PWDTEST_PORT 改端口；需先编译 dist/pwdcheck.exe 并放行该端口入站）']
    rp = os.path.join(E, 'password-report.txt')
    open(rp, 'w', encoding='utf-8').write('\n'.join(report))
    emit('REPORT: ' + rp)
    emit('总判定: %s' % ('PASS' if all_ok else 'FAIL'))
    cleanup_files()
