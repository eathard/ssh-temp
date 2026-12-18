# -*- coding: utf-8 -*-
"""ssh-temp 长连接测试驱动：本机长连接 + Ubuntu 跨主机长连接 + idle 边界 + 关闭收尾。

必须在一条命令内跑完（沙箱会回收后台进程），服务由本脚本启动和终止。
"""
import ctypes
import datetime
import glob
import os
import re
import socket
import subprocess
import threading
import time
from ctypes import wintypes

D = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'dist'))
E = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(D, 'ssh-temp.exe')
LONGRUN = os.path.join(D, 'longrun.exe')
UBUNTU = os.path.join(E, 'longrun_ubuntu.sh')
REPORT = os.path.join(E, 'longrun-report.txt')
SSH_BASE = ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no',
            'mypc@172.16.0.103']

# ---------- Windows 进程资源采样（纯 ctypes）----------
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
psapi = ctypes.WinDLL('psapi', use_last_error=True)


class PMC(ctypes.Structure):
    _fields_ = [
        ('cb', wintypes.DWORD), ('PageFaultCount', wintypes.DWORD),
        ('PeakWorkingSetSize', ctypes.c_size_t), ('WorkingSetSize', ctypes.c_size_t),
        ('QuotaPeakPagedPoolUsage', ctypes.c_size_t), ('QuotaPagedPoolUsage', ctypes.c_size_t),
        ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t), ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
        ('PagefileUsage', ctypes.c_size_t), ('PeakPagefileUsage', ctypes.c_size_t),
    ]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD),
        ('th32ThreadID', wintypes.DWORD), ('th32OwnerProcessID', wintypes.DWORD),
        ('tpBasePri', wintypes.LONG), ('tpDeltaPri', wintypes.LONG), ('dwFlags', wintypes.DWORD),
    ]


k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
k32.CloseHandle.argtypes = [wintypes.HANDLE]
k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
k32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]


def thread_count(pid):
    snap = k32.CreateToolhelp32Snapshot(0x4, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return -1
    n = 0
    try:
        e = THREADENTRY32()
        e.dwSize = ctypes.sizeof(e)
        if k32.Thread32First(snap, ctypes.byref(e)):
            while True:
                if e.th32OwnerProcessID == pid:
                    n += 1
                if not k32.Thread32Next(snap, ctypes.byref(e)):
                    break
    finally:
        k32.CloseHandle(snap)
    return n


def sample(pid):
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        return None
    try:
        hc = wintypes.DWORD()
        k32.GetProcessHandleCount(h, ctypes.byref(hc))
        pmc = PMC()
        pmc.cb = ctypes.sizeof(pmc)
        psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb)
        return {'handles': hc.value, 'threads': thread_count(pid),
                'ws_kb': pmc.WorkingSetSize // 1024, 'pagefile_kb': pmc.PagefileUsage // 1024}
    finally:
        k32.CloseHandle(h)


def child_processes():
    try:
        r = subprocess.run(['tasklist', '/FO', 'CSV', '/NH'], capture_output=True,
                           text=True, encoding='utf-8', errors='replace', timeout=20)
        low = r.stdout.lower()
        return {n: low.count('"' + n + '"') for n in ('cmd.exe', 'conhost.exe', 'ping.exe')}
    except Exception as ex:
        return {'error': str(ex)}


out = []


def emit(s=''):
    print(s)
    out.append(str(s))


def read_text(path):
    if not os.path.exists(path):
        return ''
    return open(path, 'rb').read().decode('utf-8', 'replace')


def wait_port(port, tries=80):
    for _ in range(tries):
        try:
            c = socket.create_connection(('127.0.0.1', port), 0.5)
            c.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def read_pwd(logpath, tries=40):
    for _ in range(tries):
        m = re.findall(r'连接密码:\s*(\S+)', read_text(logpath))
        if m:
            return m[-1]
        time.sleep(0.2)
    return ''


def start_server(tag, idle):
    logname = 'longrun-%s.log' % tag
    logpath = os.path.join(D, logname)
    console = os.path.join(D, 'longrun-%s-console.txt' % tag)
    for p in (logpath, console):
        try:
            os.remove(p)
        except OSError:
            pass
    cf = open(console, 'wb')
    p = subprocess.Popen([EXE, '-port', '2222', '-idle', str(idle), '-shell', 'cmd', '-log', logname],
                         cwd=D, stdout=cf, stderr=subprocess.STDOUT, creationflags=0x10)
    ready = wait_port(2222)
    pwd = read_pwd(logpath)
    return p, logpath, console, cf, pwd, ready


def stop_server(p, cf=None):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=5)
        except Exception:
            p.kill()
    if cf:
        cf.close()


def cleanup_dist():
    for pat in ('longrun-*', 'longrun_*'):
        for p in glob.glob(os.path.join(D, pat)):
            if os.path.isfile(p):
                try:
                    os.remove(p)
                except OSError:
                    pass


# ------------------------- 测试主体 -------------------------
cleanup_dist()
t_start = time.time()
samples = []
sample_stop = threading.Event()

main_result = cross_result = guard_result = None
srv_log = ''
main_console = ''
srv_alive_after_main = False
cross_err = ''

emit('ssh-temp.exe 长连接测试')
emit('时间: ' + datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
emit('链路: 本机 127.0.0.1 + Ubuntu 172.16.0.103 -> Windows 172.16.0.106:2222')
emit('')

# 阶段 1：服务 A（-idle 0）+ 本机长连接
p, logpath, console, cf, pwd, ready = start_server('main', 0)
emit('=== 阶段 1：本机长连接（idle=0）===')
emit('服务启动: ready=%s 密码=%s pid=%d' % (ready, pwd or 'NOT FOUND', p.pid))
if not ready or not pwd:
    emit('服务未就绪，终止测试')
    stop_server(p, cf)
    raise SystemExit(1)


def sampler():
    while not sample_stop.is_set():
        s = sample(p.pid)
        if s:
            s['t'] = round(time.time() - t_start, 1)
            s['children'] = child_processes()
            samples.append(s)
        sample_stop.wait(8)


th = threading.Thread(target=sampler, daemon=True)
th.start()
base_children = child_processes()
emit('BASELINE  ' + str(sample(p.pid)) + '  子进程 ' + str(base_children))

r1 = subprocess.run([LONGRUN, '-mode', 'main', '-addr', '127.0.0.1:2222',
                     '-log', logpath, '-hold', '75', '-tick', '5', '-churn', '100'],
                    capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=240)
main_result = r1
emit(r1.stdout.rstrip())
if r1.stderr.strip():
    emit('STDERR: ' + r1.stderr[:600])
emit('LOCAL EXIT: %d' % r1.returncode)

# 阶段 2：Ubuntu 跨主机长连接（共用服务 A）
emit('')
emit('=== 阶段 2：Ubuntu 跨主机长连接 ===')
with open(UBUNTU, 'rb') as f:
    script = f.read()
up = subprocess.run(SSH_BASE + ['mkdir -p ~/ssh-temp-e2e && cat > ~/ssh-temp-e2e/longrun_ubuntu.sh'],
                    input=script, capture_output=True, timeout=40)
emit('上传脚本 rc=%d' % up.returncode)
if up.returncode != 0:
    cross_err = up.stderr.decode('utf-8', 'replace')[:400]
r2 = subprocess.run(SSH_BASE + ['bash ~/ssh-temp-e2e/longrun_ubuntu.sh ' + pwd],
                    capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=260)
cross_result = r2
emit(r2.stdout.rstrip())
if r2.stderr.strip():
    cross_err += r2.stderr[:600]
    emit('STDERR: ' + r2.stderr[:600])
emit('CROSS EXIT: %d' % r2.returncode)

srv_alive_after_main = p.poll() is None
emit('服务 A 在两阶段长连接后仍存活: %s' % srv_alive_after_main)
sample_stop.set()
th.join(timeout=10)
srv_log = read_text(logpath)
main_console = read_text(console)
stop_server(p, cf)

# 阶段 3：idle=1 边界（服务 B）
emit('')
emit('=== 阶段 3：活跃长会话是否阻止 idle 退出（idle=1 分钟）===')
p2, log2, con2, cf2, pwd2, ready2 = start_server('guard', 1)
emit('服务 B 启动: ready=%s 密码=%s pid=%d' % (ready2, pwd2 or 'NOT FOUND', p2.pid))
g = subprocess.run([LONGRUN, '-mode', 'guard', '-addr', '127.0.0.1:2222',
                    '-log', log2, '-hold', '75'],
                   capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=140)
guard_result = g
emit(g.stdout.rstrip())
if g.stderr.strip():
    emit('STDERR: ' + g.stderr[:400])
emit('GUARD EXIT: %d' % g.returncode)
alive_after_guard = p2.poll() is None
emit('活跃会话保持 75 秒后服务 B 仍存活: %s' % alive_after_guard)

wait_start = time.time()
idle_exited = False
try:
    p2.wait(timeout=80)
    idle_exited = True
except subprocess.TimeoutExpired:
    p2.kill()
idle_elapsed = time.time() - wait_start
idle_text = read_text(log2)
idle_console = read_text(con2)
cf2.close()
idle_ok = (alive_after_guard and idle_exited and 50 <= idle_elapsed <= 80
           and '空闲超过 1 分钟' in idle_text and '清理完成' in idle_console)
emit('关闭会话后服务 B 自行退出: %s, 等待 %.1f 秒, 日志含超时事件=%s, 控制台含清理=%s'
     % (idle_exited, idle_elapsed, '空闲超过 1 分钟' in idle_text, '清理完成' in idle_console))
emit('idle 日志尾部: ' + ' | '.join(idle_text.strip().splitlines()[-3:]))

# 阶段 4：服务端关闭时长连接收尾（服务 C）
emit('')
emit('=== 阶段 4：服务端关闭时长连接及时收尾 ===')
p3, log3, con3, cf3, pwd3, ready3 = start_server('shutdown', 0)
emit('服务 C 启动: ready=%s 密码=%s pid=%d' % (ready3, pwd3 or 'NOT FOUND', p3.pid))
cl = subprocess.Popen([LONGRUN, '-mode', 'shutdown', '-addr', '127.0.0.1:2222',
                       '-log', log3, '-hold', '30'],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                      text=True, encoding='utf-8', errors='replace')
time.sleep(4)
stop_server(p3, cf3)
try:
    cl_out, _ = cl.communicate(timeout=20)
    cl_rc = cl.returncode
except subprocess.TimeoutExpired:
    cl.kill()
    cl_out, _ = cl.communicate()
    cl_rc = -9
emit(cl_out.rstrip())
emit('SHUTDOWN CLIENT EXIT: %d' % cl_rc)

# ------------------------- 判定与报告 -------------------------
emit('')
emit('=== 资源采样（服务 A，长连接全程）===')
if samples:
    for s in samples:
        emit('T+%-6.1fs 句柄=%-4d 线程=%-3d 工作集=%-7dKB 页面=%-7dKB 子进程=%s'
             % (s['t'], s['handles'], s['threads'], s['ws_kb'], s['pagefile_kb'],
                s['children'].get('cmd.exe', '?')))
    first, last = samples[1] if len(samples) > 1 else samples[0], samples[-1]
    dh = last['handles'] - first['handles']
    dt = last['threads'] - first['threads']
    dw = last['ws_kb'] - first['ws_kb']
    dc = last['children'].get('cmd.exe', 0) - first['children'].get('cmd.exe', 0)
    emit('长连接稳态变化: 句柄 %+d, 线程 %+d, 工作集 %+d KB, cmd.exe 子进程 %+d' % (dh, dt, dw, dc))
    res_ok = abs(dh) < 60 and abs(dt) < 20 and dc <= 0
else:
    dh = dt = dw = dc = -1
    res_ok = False
emit('资源无持续增长: %s' % res_ok)

panic = ('panic:' in main_console) or ('fatal error:' in main_console)
emit('panic/fatal 关键字: %s' % panic)
lines = srv_log.splitlines()
emit('服务端日志: %d 行 | 认证成功 %d | 认证失败 %d | 终端会话连/断 %d/%d | 文件传输连/断 %d/%d'
     % (len(lines), srv_log.count('认证成功'), srv_log.count('认证失败'),
        srv_log.count('终端会话已连接'), srv_log.count('终端会话结束'),
        srv_log.count('文件传输会话已连接'), srv_log.count('文件传输会话结束')))

local_ok = main_result is not None and main_result.returncode == 0
cross_ok = cross_result is not None and cross_result.returncode == 0
guard_ok = guard_result is not None and guard_result.returncode == 0 and alive_after_guard
shutdown_ok = cl_rc == 0 and 'PASS' in cl_out

emit('')
emit('==== 汇总 ====')
emit('本机长连接: %s' % ('PASS' if local_ok else 'FAIL'))
emit('跨主机长连接: %s' % ('PASS' if cross_ok else 'FAIL'))
emit('活跃会话阻止 idle 退出 + 退出后自行收尾: %s' % ('PASS' if guard_ok and idle_ok else 'FAIL'))
emit('服务端关闭时长连接收尾: %s' % ('PASS' if shutdown_ok else 'FAIL'))
emit('服务全程未崩溃: %s' % (srv_alive_after_main and not panic))
emit('资源稳定: %s' % res_ok)

report = [
    'ssh-temp.exe 长连接测试报告',
    '时间: ' + datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    '链路: 本机 127.0.0.1 + Ubuntu 172.16.0.103 (OpenSSH 9.6p1) -> Windows 172.16.0.106:2222',
    '构建: ssh-temp.exe (鲁棒性修复版), longrun.exe (长连接客户端)',
    '测试时长: %.1f 秒' % (time.time() - t_start),
    '',
] + out + [
    '', '=== 服务端 A 日志（最后 30 行）===',
] + lines[-30:] + [
    '', '=== 服务端 A 控制台（最后 10 行）===',
] + main_console.strip().splitlines()[-10:]
open(REPORT, 'w', encoding='utf-8').write('\n'.join(report))
emit('REPORT: ' + REPORT)

cleanup_dist()
emit('清理后 dist: ' + str([os.path.basename(x) for x in glob.glob(os.path.join(D, '*'))]))
