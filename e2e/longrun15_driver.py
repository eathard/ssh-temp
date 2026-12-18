# -*- coding: utf-8 -*-
"""ssh-temp 15 分钟长连接测试驱动。

布局：
  服务 A（-idle 1）：本机 hold 模式（纯空闲连接 + SFTP 会话）与 Ubuntu 单条 PTY
  长会话 **并行** 保持 900 秒。服务端全局只有 1 个 shell 槽 + 1 个 SFTP 槽，
  因此本机不碰 shell 槽、Ubuntu 不碰 SFTP 槽，两者互不干扰。
  idle=1 让"15 分钟活跃会话期间不得自动退出"成为测试项；长连接结束后再验证
  空闲计时重新开始、服务自行退出。

必须在一条命令内跑完（沙箱会回收脱离命令的后台进程），服务由本脚本启动和终止。
"""
import ctypes
import datetime
import glob
import os
import re
import shlex
import shutil
import socket
import subprocess
import time
from ctypes import wintypes

D = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'dist'))
E = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(D, 'ssh-temp.exe')
LONGRUN = os.path.join(D, 'longrun.exe')
SMOKE = os.path.join(D, 'smoke.exe')
UBUNTU_SCRIPT = os.path.join(E, 'longrun15_ubuntu.sh')
REPORT = os.path.join(E, 'longrun15-report.txt')
PROGRESS = os.path.join(E, 'longrun15-progress.txt')
SSH_BASE = ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no',
            'mypc@172.16.0.103']

HOLD = int(os.environ.get('LONGRUN15_HOLD', '900'))   # 默认 15 分钟
TICK = int(os.environ.get('LONGRUN15_TICK', '30'))    # 每 30 秒一次心跳 / 资源采样
ROUNDS = HOLD // TICK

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
samples = []


def emit(s=''):
    print(s, flush=True)
    out.append(str(s))


def save_progress():
    try:
        open(PROGRESS, 'w', encoding='utf-8').write('\n'.join(out))
    except OSError:
        pass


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
    logname = 'longrun15-%s.log' % tag
    logpath = os.path.join(D, logname)
    console = os.path.join(D, 'longrun15-%s-console.txt' % tag)
    for p in (logpath, console):
        try:
            os.remove(p)
        except OSError:
            pass
    cf = open(console, 'wb')
    p = subprocess.Popen([EXE, '-port', '2222', '-idle', str(idle), '-shell', 'cmd', '-log', logname],
                         cwd=D, stdout=cf, stderr=subprocess.STDOUT, creationflags=0x10)
    return p, logpath, console, cf, read_pwd(logpath), wait_port(2222)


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
    for pat in ('longrun15-*', 'longrun15_*', 'hold_*.txt', 'smoke*.log', 'regress*'):
        for p in glob.glob(os.path.join(D, pat)):
            if os.path.isdir(p):
                shutil.rmtree(p, ignore_errors=True)
            elif os.path.isfile(p):
                try:
                    os.remove(p)
                except OSError:
                    pass


def slope(vals):
    n = len(vals)
    if n < 3:
        return 0.0
    mx = (n - 1) / 2.0
    my = sum(vals) / n
    den = sum((i - mx) ** 2 for i in range(n))
    return sum((i - mx) * (vals[i] - my) for i in range(n)) / den if den else 0.0


def third_avg(vals):
    n = len(vals)
    if n < 3:
        return sum(vals) / n if vals else 0
    k = n // 3
    return (sum(vals[:k]) / k, sum(vals[-k:]) / k)


# ------------------------- 测试主体 -------------------------
cleanup_dist()
t_start = time.time()
emit('ssh-temp.exe %d 秒长连接测试' % HOLD)
emit('时间: ' + datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
emit('链路: 本机 127.0.0.1 + Ubuntu 172.16.0.103 -> Windows 172.16.0.106:2222')
emit('配置: 并行保持 %d 秒（%d 轮 x %d 秒），服务 A -idle 1，每 %d 秒采样资源'
     % (HOLD, ROUNDS, TICK, TICK))
emit('')

# ---- 阶段 1：服务 A + 本机 hold + Ubuntu PTY 并行 ----
emit('=== 阶段 1：本机 + 跨主机并行 15 分钟长连接 ===')
p, logpath, console, cf, pwd, ready = start_server('main', 1)
emit('服务 A 启动: ready=%s 密码=%s pid=%d idle=1 分钟' % (ready, pwd or 'NOT FOUND', p.pid))
if not ready or not pwd:
    emit('服务未就绪，终止测试')
    stop_server(p, cf)
    raise SystemExit(1)

with open(UBUNTU_SCRIPT, 'rb') as f:
    script = f.read()
up = subprocess.run(SSH_BASE + ['mkdir -p ~/ssh-temp-e2e && cat > ~/ssh-temp-e2e/longrun15_ubuntu.sh'],
                    input=script, capture_output=True, timeout=40)
emit('上传 Ubuntu 脚本 rc=%d' % up.returncode)
if up.returncode != 0:
    emit('上传失败: ' + up.stderr.decode('utf-8', 'replace')[:300])

base_children = child_processes()
base_res = sample(p.pid)
emit('BASELINE  ' + str(base_res) + '  子进程 ' + str(base_children))
save_progress()

local_file = os.path.join(D, 'longrun15-local.txt')
cross_file = os.path.join(D, 'longrun15-cross.txt')
lf = open(local_file, 'wb')
xf = open(cross_file, 'wb')
pl = subprocess.Popen([LONGRUN, '-mode', 'hold', '-addr', '127.0.0.1:2222',
                       '-log', logpath, '-hold', str(HOLD), '-tick', str(TICK)],
                      cwd=D, stdout=lf, stderr=subprocess.STDOUT)
cross_cmd = ('bash ~/ssh-temp-e2e/longrun15_ubuntu.sh %s %s %s %d %d'
             % (shlex.quote(pwd), '172.16.0.106', '2222', ROUNDS, TICK))
px = subprocess.Popen(SSH_BASE + [cross_cmd], stdout=xf, stderr=subprocess.STDOUT)
emit('本机 hold pid=%d，Ubuntu PTY pid=%d，两者同时开始计时' % (pl.pid, px.pid))

t_hold = time.time()
last_round = -1
timed_out = False
while True:
    elapsed = time.time() - t_hold
    rnd = int(elapsed) // TICK
    if rnd > last_round:
        last_round = rnd
        s = sample(p.pid)
        if s:
            s['t'] = round(elapsed, 1)
            s['children'] = child_processes()
            samples.append(s)
            emit('T+%-6.1fs 轮 %2d/%d 句柄=%-4d 线程=%-3d 工作集=%-7dKB 页面=%-7dKB '
                 'cmd=%-2s 本机=%s Ubuntu=%s 服务=%s'
                 % (s['t'], rnd, ROUNDS, s['handles'], s['threads'], s['ws_kb'],
                    s['pagefile_kb'], s['children'].get('cmd.exe', '?'),
                    'running' if pl.poll() is None else 'exit%d' % pl.returncode,
                    'running' if px.poll() is None else 'exit%d' % px.returncode,
                    'alive' if p.poll() is None else 'DEAD'))
            save_progress()
    if pl.poll() is not None and px.poll() is not None:
        break
    if elapsed > HOLD + 150:
        timed_out = True
        emit('超时保护触发（%.1f 秒），强制结束客户端' % elapsed)
        break
    time.sleep(2)

for proc, name in ((pl, '本机 hold'), (px, 'Ubuntu PTY')):
    if proc.poll() is None:
        proc.kill()
    try:
        proc.wait(timeout=15)
    except Exception:
        pass
lf.close()
xf.close()
hold_elapsed = time.time() - t_hold
local_out = read_text(local_file)
cross_out = read_text(cross_file)
local_rc, cross_rc = pl.returncode, px.returncode
emit('')
emit('--- 本机 hold 输出 ---')
emit(local_out.rstrip())
emit('LOCAL EXIT: %d' % local_rc)
emit('')
emit('--- Ubuntu PTY 输出 ---')
emit(cross_out.rstrip())
emit('CROSS EXIT: %d' % cross_rc)
srv_alive_during = p.poll() is None
emit('15 分钟长连接结束时服务 A 仍存活（活跃会话阻止 idle 退出）: %s' % srv_alive_during)
emit('并行阶段实际耗时: %.1f 秒' % hold_elapsed)
save_progress()

# ---- 阶段 2：长连接结束后 idle 计时重新开始 ----
emit('')
emit('=== 阶段 2：长连接结束后 idle=1 自动退出 ===')
wait_start = time.time()
idle_exited = False
try:
    p.wait(timeout=95)
    idle_exited = True
except subprocess.TimeoutExpired:
    p.kill()
idle_elapsed = time.time() - wait_start
srv_log = read_text(logpath)
main_console = read_text(console)
cf.close()
idle_ok = (srv_alive_during and idle_exited and 50 <= idle_elapsed <= 95
           and '空闲超过 1 分钟' in srv_log and '清理完成' in main_console)
emit('服务 A 自行退出: %s，等待 %.1f 秒，日志含超时事件=%s，控制台含清理=%s'
     % (idle_exited, idle_elapsed, '空闲超过 1 分钟' in srv_log, '清理完成' in main_console))
emit('idle 日志尾部: ' + ' | '.join(srv_log.strip().splitlines()[-3:]))

# ---- 阶段 3：15 分钟长跑后的功能回归 ----
emit('')
emit('=== 阶段 3：长跑后功能回归（新实例，smoke 18 项）===')
p2, log2, con2, cf2, pwd2, ready2 = start_server('smoke', 0)
smoke_rc, smoke_out = -1, ''
if ready2 and pwd2:
    rs = subprocess.run([SMOKE, '-addr', '127.0.0.1:2222', '-log', log2],
                        capture_output=True, text=True, encoding='utf-8',
                        errors='replace', timeout=120)
    smoke_rc, smoke_out = rs.returncode, rs.stdout
    tail = [l for l in smoke_out.splitlines() if l.startswith(('RESULT', 'FAIL'))]
    emit('\n'.join(tail) if tail else smoke_out[-600:])
else:
    emit('服务 B 未就绪')
emit('SMOKE EXIT: %d' % smoke_rc)
stop_server(p2, cf2)

# ---- 阶段 4：服务端关闭时长连接收尾 ----
emit('')
emit('=== 阶段 4：服务端关闭时长连接及时收尾 ===')
p3, log3, con3, cf3, pwd3, ready3 = start_server('shutdown', 0)
cl_rc, cl_out = -1, ''
if ready3 and pwd3:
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
else:
    stop_server(p3, cf3)
emit('SHUTDOWN CLIENT EXIT: %d' % cl_rc)

# ------------------------- 判定与报告 -------------------------
emit('')
emit('=== 15 分钟资源趋势（服务 A，%d 个采样点）===' % len(samples))
res_ok = False
if len(samples) >= 6:
    hs = [s['handles'] for s in samples]
    ts = [s['threads'] for s in samples]
    ws = [s['ws_kb'] for s in samples]
    cs = [s['children'].get('cmd.exe', 0) for s in samples]
    h0, h1 = third_avg(hs)
    t0, t1 = third_avg(ts)
    w0, w1 = third_avg(ws)
    emit('句柄: 起点=%d 终点=%d 前1/3均值=%.1f 后1/3均值=%.1f 斜率=%.3f/采样'
         % (hs[0], hs[-1], h0, h1, slope(hs)))
    emit('线程: 起点=%d 终点=%d 前1/3均值=%.1f 后1/3均值=%.1f 斜率=%.3f/采样'
         % (ts[0], ts[-1], t0, t1, slope(ts)))
    emit('工作集: 起点=%dKB 终点=%dKB 前1/3均值=%.0fKB 后1/3均值=%.0fKB'
         % (ws[0], ws[-1], w0, w1))
    emit('cmd.exe 子进程: 全程取值 %s，基线 %s' % (sorted(set(cs)), base_children.get('cmd.exe', '?')))
    res_ok = (abs(slope(hs)) < 1.0 and abs(slope(ts)) < 0.5
              and (w1 - w0) < 20000 and max(cs) - min(cs) <= 2)
else:
    emit('采样点不足，无法做趋势判定')
emit('资源无持续线性增长: %s' % res_ok)

panic = ('panic:' in main_console) or ('fatal error:' in main_console)
emit('panic/fatal 关键字: %s' % panic)
lines = srv_log.splitlines()
emit('服务端日志: %d 行 | 认证成功 %d | 认证失败 %d | 终端会话连/断 %d/%d | 文件传输连/断 %d/%d | 执行会话 %d'
     % (len(lines), srv_log.count('认证成功'), srv_log.count('认证失败'),
        srv_log.count('终端会话已连接'), srv_log.count('终端会话结束'),
        srv_log.count('文件传输会话已连接'), srv_log.count('文件传输会话结束'),
        srv_log.count('执行会话已连接')))

local_ok = local_rc == 0 and not timed_out
cross_ok = cross_rc == 0 and 'RESULT:' in cross_out
smoke_ok = smoke_rc == 0
shutdown_ok = cl_rc == 0 and 'PASS' in cl_out
final_children = child_processes()
emit('测试结束后子进程: %s（基线 %s）' % (final_children, base_children))

emit('')
emit('==== 汇总 ====')
emit('本机 15 分钟长连接（hold）: %s' % ('PASS' if local_ok else 'FAIL'))
emit('Ubuntu 跨主机 15 分钟 PTY 长会话: %s' % ('PASS' if cross_ok else 'FAIL'))
emit('15 分钟内活跃会话阻止 idle 退出: %s' % ('PASS' if srv_alive_during else 'FAIL'))
emit('长连接结束后 idle 自动退出: %s' % ('PASS' if idle_ok else 'FAIL'))
emit('长跑后功能回归 smoke 18 项: %s' % ('PASS' if smoke_ok else 'FAIL'))
emit('服务端关闭时长连接收尾: %s' % ('PASS' if shutdown_ok else 'FAIL'))
emit('服务全程未崩溃: %s' % (srv_alive_during and not panic))
emit('资源稳定: %s' % res_ok)
emit('总耗时: %.1f 秒' % (time.time() - t_start))

report = [
    'ssh-temp.exe %d 秒长连接测试报告' % HOLD,
    '时间: ' + datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    '链路: 本机 127.0.0.1 + Ubuntu 172.16.0.103 (OpenSSH 9.6p1) -> Windows 172.16.0.106:2222',
    '构建: ssh-temp.exe (长连接修复版), longrun.exe (hold 模式)',
    '配置: 本机 hold + Ubuntu 单条 PTY 并行保持 %d 秒（%d 轮 x %d 秒），每 %d 秒一次心跳与资源采样，服务 A -idle 1'
    % (HOLD, ROUNDS, TICK, TICK),
    '总耗时: %.1f 秒' % (time.time() - t_start),
    '',
] + out + [
    '', '=== 服务端 A 日志（最后 30 行）===',
] + lines[-30:] + [
    '', '=== 服务端 A 控制台（最后 10 行）===',
] + main_console.strip().splitlines()[-10:]
open(REPORT, 'w', encoding='utf-8').write('\n'.join(report))
emit('REPORT: ' + REPORT)

cleanup_dist()
for f in (PROGRESS,):
    try:
        os.remove(f)
    except OSError:
        pass
emit('清理后 dist: ' + str([os.path.basename(x) for x in glob.glob(os.path.join(D, '*'))]))
