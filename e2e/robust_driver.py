# -*- coding: utf-8 -*-
"""ssh-temp 鲁棒性测试驱动：本机压力 + Ubuntu 跨主机压力 + 资源采样 + 生命周期。

必须在一条命令内跑完（沙箱会回收后台进程），服务由本脚本启动和终止。
"""
import ctypes
import datetime
import glob
import os
import re
import shutil
import socket
import subprocess
import time
from ctypes import wintypes

D = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'dist')
D = os.path.abspath(D)
E = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(D, 'ssh-temp.exe')
ROBUST = os.path.join(D, 'robust.exe')

# ---------- Windows 进程资源采样（纯 ctypes，无第三方依赖）----------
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
        return {
            'handles': hc.value,
            'threads': thread_count(pid),
            'ws_kb': pmc.WorkingSetSize // 1024,
            'pagefile_kb': pmc.PagefileUsage // 1024,
        }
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


def cleanup_files():
    for p in glob.glob(os.path.join(D, 'robust_*')):
        if os.path.isdir(p):
            shutil.rmtree(p, ignore_errors=True)
        else:
            try:
                os.remove(p)
            except OSError:
                pass


out = []


def emit(s=''):
    print(s)
    out.append(str(s))


def read_text(path):
    if not os.path.exists(path):
        return ''
    return open(path, 'rb').read().decode('utf-8', 'replace')


cleanup_files()
logname = 'robust-server.log'
logpath = os.path.join(D, logname)
console_path = os.path.join(D, 'robust-console.txt')
cf = open(console_path, 'wb')

local_exit = cross_exit = None
base = mid = final = None
base_children = final_children = {}
serverlog = ''
console_text = ''
alive_at_end = False

p = subprocess.Popen(
    [EXE, '-port', '2222', '-idle', '0', '-shell', 'cmd', '-log', logname],
    cwd=D, stdout=cf, stderr=subprocess.STDOUT, creationflags=0x10)

try:
    for _ in range(80):
        try:
            c = socket.create_connection(('127.0.0.1', 2222), 0.5)
            c.close()
            break
        except OSError:
            time.sleep(0.2)

    pwd = ''
    for _ in range(40):
        m = re.findall(r'连接密码:\s*(\S+)', read_text(logpath))
        if m:
            pwd = m[-1]
            break
        time.sleep(0.2)
    emit('PASSWORD: ' + (pwd or 'NOT FOUND'))
    if not pwd:
        raise SystemExit(1)

    base = sample(p.pid)
    base_children = child_processes()
    emit('BASELINE    ' + str(base))
    emit('BASELINE 子进程 ' + str(base_children))

    emit('')
    emit('=== 阶段 1：本机鲁棒性压力 (robust.exe) ===')
    r1 = subprocess.run([ROBUST, '-addr', '127.0.0.1:2222', '-log', logpath],
                        capture_output=True, text=True, encoding='utf-8',
                        errors='replace', timeout=300)
    emit(r1.stdout.rstrip())
    if r1.stderr.strip():
        emit('STDERR: ' + r1.stderr[:800])
    emit('LOCAL EXIT: %d' % r1.returncode)
    local_exit = r1.returncode
    emit('阶段 1 结束后服务进程存活: %s' % (p.poll() is None))
    mid = sample(p.pid)
    emit('AFTER LOCAL ' + str(mid))

    emit('')
    emit('=== 阶段 2：Ubuntu 跨主机压力 ===')
    ssh_base = ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no',
                'mypc@172.16.0.103']
    script = open(os.path.join(E, 'robust_ubuntu.sh'), 'rb').read()
    up = subprocess.run(ssh_base + ['cat > ~/ssh-temp-e2e/robust_ubuntu.sh'],
                        input=script, capture_output=True, timeout=30)
    emit('upload script rc=%d' % up.returncode)
    try:
        r2 = subprocess.run(ssh_base + ['bash ~/ssh-temp-e2e/robust_ubuntu.sh ' + pwd],
                            capture_output=True, text=True, encoding='utf-8',
                            errors='replace', timeout=180)
        emit(r2.stdout.rstrip())
        if r2.stderr.strip():
            emit('STDERR: ' + r2.stderr[:800])
        emit('CROSS EXIT: %d' % r2.returncode)
        cross_exit = r2.returncode
    except subprocess.TimeoutExpired as ex:
        emit('CROSS TIMEOUT after 180s')
        if ex.stdout:
            emit('partial stdout: ' + str(ex.stdout)[:1500])
        cross_exit = -1
    final = sample(p.pid)
    final_children = child_processes()
    emit('AFTER CROSS ' + str(final))
    emit('AFTER CROSS 子进程 ' + str(final_children))
    alive_at_end = p.poll() is None
    emit('服务进程测试结束时仍存活: %s' % alive_at_end)
finally:
    cf.flush()
    serverlog = read_text(logpath)
    console_text = read_text(console_path)
    p.terminate()
    try:
        p.wait(timeout=5)
    except Exception:
        p.kill()
    cf.close()

emit('')
emit('=== 阶段 3：空闲超时自动退出（idle=1 分钟）===')
idle_path = os.path.join(D, 'robust-idle.log')
idle_console = os.path.join(D, 'robust-idle-console.txt')
for f in (idle_path, idle_console):
    try:
        os.remove(f)
    except OSError:
        pass
icf = open(idle_console, 'wb')
p2 = subprocess.Popen([EXE, '-port', '2222', '-idle', '1', '-shell', 'cmd', '-log', 'robust-idle.log'],
                      cwd=D, stdout=icf, stderr=subprocess.STDOUT, creationflags=0x10)
t0 = time.time()
idle_exited = False
rc2 = None
try:
    rc2 = p2.wait(timeout=80)
    idle_exited = True
except subprocess.TimeoutExpired:
    p2.kill()
idle_elapsed = time.time() - t0
icf.close()
idle_text = read_text(idle_path)
idle_console_text = read_text(idle_console)
emit('idle 自行退出: %s, 耗时 %.1f 秒, 退出码 %s' % (idle_exited, idle_elapsed, rc2))
emit('idle 日志尾部: ' + ' | '.join(idle_text.strip().splitlines()[-4:]))
idle_ok = (idle_exited and 50 <= idle_elapsed <= 80
           and '空闲超过 1 分钟' in idle_text and '清理完成' in idle_console_text)

emit('')
emit('=== 阶段 4：端口占用自动顺延（两个真实实例）===')
a_path = os.path.join(D, 'robust-port-a.log')
b_path = os.path.join(D, 'robust-port-b.log')
a_console = os.path.join(D, 'robust-port-a-console.txt')
b_console = os.path.join(D, 'robust-port-b-console.txt')
for f in (a_path, b_path, a_console, b_console):
    try:
        os.remove(f)
    except OSError:
        pass
acf = open(a_console, 'wb')
bcf = open(b_console, 'wb')
# 用真实实例占位（Python socket 占位在 Windows SO_REUSEADDR 下不可靠）
pa = subprocess.Popen([EXE, '-port', '2222', '-idle', '0', '-shell', 'cmd',
                       '-log', 'robust-port-a.log'],
                      cwd=D, stdout=acf, stderr=subprocess.STDOUT, creationflags=0x10)
for _ in range(60):
    try:
        c = socket.create_connection(('127.0.0.1', 2222), 0.4)
        c.close()
        break
    except OSError:
        time.sleep(0.2)
time.sleep(0.4)
pb = subprocess.Popen([EXE, '-idle', '0', '-shell', 'cmd', '-log', 'robust-port-b.log'],
                      cwd=D, stdout=bcf, stderr=subprocess.STDOUT, creationflags=0x10)
time.sleep(2)
text_a, text_b = read_text(a_path), read_text(b_path)
port_ok = '监听端口 2222' in text_a and '监听端口 2223' in text_b
try:
    c = socket.create_connection(('127.0.0.1', 2223), 0.5)
    c.close()
except OSError:
    port_ok = False
emit('实例A 占 2222 / 实例B 自动顺延 2223: %s | A=%s | B=%s'
     % (port_ok, ' '.join(text_a.strip().splitlines()[-1:]),
        ' '.join(text_b.strip().splitlines()[-1:])))
for pr in (pa, pb):
    pr.terminate()
    try:
        pr.wait(timeout=5)
    except Exception:
        pr.kill()
acf.close()
bcf.close()

emit('')
emit('=== 资源与崩溃判定 ===')
panic = ('panic:' in console_text) or ('fatal error:' in console_text)
emit('panic/fatal 关键字: %s' % panic)
res_ok = False
if base and final:
    dh = final['handles'] - base['handles']
    dt = final['threads'] - base['threads']
    dw = final['ws_kb'] - base['ws_kb']
    dp = final['pagefile_kb'] - base['pagefile_kb']
    emit('句柄 %d -> %d (%+d), 线程 %d -> %d (%+d), 工作集 %+d KB, 页面文件 %+d KB'
         % (base['handles'], final['handles'], dh, base['threads'], final['threads'], dt, dw, dp))
    res_ok = dh < 150 and dt < 60
emit('资源无持续增长: %s (阈值 句柄+150 / 线程+60)' % res_ok)
if isinstance(base_children, dict) and isinstance(final_children, dict):
    delta_children = {k: final_children.get(k, 0) - base_children.get(k, 0)
                      for k in ('cmd.exe', 'conhost.exe', 'ping.exe')}
    emit('子进程数量变化: ' + str(delta_children))
    children_ok = all(v <= 2 for v in delta_children.values())
else:
    delta_children = {}
    children_ok = True
emit('无子进程残留堆积: %s' % children_ok)

lines = serverlog.splitlines()
emit('服务端日志: %d 行 | 认证成功 %d | 认证失败 %d | 拒绝会话 %d | 文件传输会话 %d'
     % (len(lines), serverlog.count('认证成功'), serverlog.count('认证失败'),
        serverlog.count('拒绝第二个'), serverlog.count('文件传输会话已连接')))

emit('')
emit('==== 汇总 ====')
emit('本机鲁棒性: %s' % ('PASS' if local_exit == 0 else 'FAIL'))
emit('跨主机鲁棒性: %s' % ('PASS' if cross_exit == 0 else 'FAIL'))
emit('服务未崩溃: %s' % (alive_at_end and not panic))
emit('空闲超时自动退出: %s' % idle_ok)
emit('端口顺延: %s' % port_ok)
emit('资源稳定: %s' % res_ok)
emit('子进程清理: %s' % children_ok)

report = [
    'ssh-temp.exe 鲁棒性测试报告',
    '时间: ' + datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    '链路: 本机 127.0.0.1 + Ubuntu 172.16.0.103 -> Windows 172.16.0.106:2222',
    '构建: ssh-temp.exe (scp exit-status 修复版), robust.exe (Go 压力客户端)',
    '',
] + out + ['', '=== Windows 服务端日志（最后 25 行）==='] + lines[-25:]
rp = os.path.join(E, 'robustness-report.txt')
open(rp, 'w', encoding='utf-8').write('\n'.join(report))
emit('REPORT: ' + rp)

cleanup_files()
print('cleanup done; dist =', [os.path.basename(x) for x in glob.glob(os.path.join(D, '*'))])
