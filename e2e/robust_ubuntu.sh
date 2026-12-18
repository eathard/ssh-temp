#!/usr/bin/env bash
# Ubuntu 端跨主机鲁棒性测试：并发洪水、大文件、突然断链、半开连接、混合流量
# 用法: bash robust_ubuntu.sh <password>
set -u
WIN=172.16.0.106
PORT=2222
PASS="$1"
WORK="$HOME/ssh-temp-e2e-run/robust"
rm -rf "$WORK"
mkdir -p "$WORK"
cd "$WORK" || exit 2
KH="$WORK/known_hosts"
: > "$KH"

P=0
F=0
ok()   { echo "PASS  $1  $2"; P=$((P + 1)); }
no()   { echo "FAIL  $1 :: $2"; F=$((F + 1)); }
info() { echo "INFO  $1"; }

O=(-o "UserKnownHostsFile=$KH" -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR
   -o ConnectTimeout=3 -o PreferredAuthentications=password -o PubkeyAuthentication=no
   -o NumberOfPasswordPrompts=1)
SSHOPT=(-p "$PORT" "${O[@]}")
SCPOPT=(-P "$PORT" "${O[@]}")
H="temp@$WIN"
SSHC() { sshpass -p "$PASS" ssh "${SSHOPT[@]}" "$H" "$@"; }
alive() {
    out=$(timeout 12 sshpass -p "$PASS" ssh "${SSHOPT[@]}" "$H" 'echo CROSS_ALIVE' 2>&1)
    rc=$?
    [ "$rc" -eq 0 ] && grep -q CROSS_ALIVE <<<"$out"
}

echo "==== Ubuntu $(hostname) -> Windows $WIN:$PORT 鲁棒性测试 ===="

# 1. 60 个并发跨主机连接
export PASS WIN PORT KH
seq 1 60 | xargs -P 20 -I{} bash -c '
  out=$(timeout 15 sshpass -p "$PASS" ssh -p "$PORT" -o "UserKnownHostsFile=$KH" \
    -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -o ConnectTimeout=3 \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=1 "temp@$WIN" "echo CROSS_{}" 2>&1)
  if grep -q CROSS_{} <<<"$out"; then echo OK; else echo REJ; fi' > conn_results.txt 2>/dev/null
okc=$(grep -c '^OK$' conn_results.txt || true)
rej=$(grep -c '^REJ$' conn_results.txt || true)
if [ "$((okc + rej))" -eq 60 ] && [ "$okc" -ge 1 ]; then
    ok "60 个并发跨主机连接全部有明确结果" "$okc 成功 / $rej 被会话互斥拒绝"
else
    no "60 个并发跨主机连接" "ok=$okc rej=$rej total=$((okc + rej))"
fi
if alive; then ok "并发洪水后服务存活" ""; else no "并发洪水后服务存活" "连接失败"; fi

# 2. 8MB 文件跨主机往返（真实 scp / SFTP 协议）
dd if=/dev/urandom of=big.bin bs=1M count=8 status=none
s1=$(sha256sum big.bin | awk '{print $1}')
uout=$(timeout 60 sshpass -p "$PASS" scp "${SCPOPT[@]}" big.bin "$H:/robust_cross_big.bin" 2>&1)
urc=$?
dout=$(timeout 60 sshpass -p "$PASS" scp "${SCPOPT[@]}" "$H:/robust_cross_big.bin" big_back.bin 2>&1)
drc=$?
s2=$(sha256sum big_back.bin 2>/dev/null | awk '{print $1}')
if [ "$urc" -eq 0 ] && [ "$drc" -eq 0 ] && [ -n "$s2" ] && [ "$s1" = "$s2" ]; then
    ok "8MB 文件跨主机 scp 上传下载 sha256 一致" "${s1:0:16}…"
else
    no "8MB 文件跨主机往返" "up=$urc ${uout:0:120} | down=$drc ${dout:0:120}"
fi

# 3. 客户端进程被 KILL，观察服务端会话槽释放
timeout -s KILL 2 sshpass -p "$PASS" ssh "${SSHOPT[@]}" "$H" "ping -n 8 127.0.0.1 > NUL" >/dev/null 2>&1
waited=0
recovered=0
for i in $(seq 1 8); do
    if alive; then recovered=1; break; fi
    waited=$((waited + 1))
    sleep 1
done
if [ "$recovered" -eq 1 ]; then
    ok "客户端被 KILL 后服务恢复" "等待 ${waited} 秒（>2 秒说明残留命令占住会话槽）"
else
    no "客户端被 KILL 后服务恢复" "12 秒内未恢复"
fi

# 4. 50 个半开 TCP 连接（不发 SSH banner）
for i in $(seq 1 50); do
    ( exec 3<>/dev/tcp/$WIN/$PORT; sleep 3 ) >/dev/null 2>&1 &
done
wait
if alive; then ok "50 个半开 TCP 连接后服务存活" ""; else no "50 个半开 TCP 连接后服务存活" "连接失败"; fi

# 5. 混合流量：exec + sftp/scp + PTY 同时
printf 'mix payload\n' > mix.bin
SSHC 'echo MIX_EXEC' > mix_exec.txt 2>&1 &
EPID=$!
sshpass -p "$PASS" scp "${SCPOPT[@]}" mix.bin "$H:/robust_cross_mix.bin" > mix_scp.txt 2>&1 &
SPID=$!
printf 'echo MIX_PTY\nexit\n' | timeout 10 sshpass -p "$PASS" ssh -tt "${SSHOPT[@]}" "$H" > mix_pty.txt 2>&1 &
PTY_PID=$!
wait "$EPID"; erc=$?
wait "$SPID"; src=$?
wait "$PTY_PID"; prc=$?
# PTY 与 exec 同属 shell 类会话，互斥拒绝属于设计行为；这里只要求无挂起
if [ "$erc" -eq 0 ] && [ "$src" -eq 0 ] && [ "$prc" -ne 124 ]; then
    ok "exec + scp + PTY 混合并发无挂起" "exec=$erc scp=$src pty=$prc PTY标记=$(grep -c MIX_PTY mix_pty.txt)"
else
    no "混合并发" "exec=$erc scp=$src pty=$prc | $(head -c 150 mix_pty.txt)"
fi

# 6. 最终可用性
if alive; then ok "全部跨主机压力后服务仍可用" ""; else no "全部跨主机压力后服务仍可用" "连接失败"; fi

echo "==== RESULT: $P PASS / $F FAIL ===="
[ "$F" -eq 0 ]
