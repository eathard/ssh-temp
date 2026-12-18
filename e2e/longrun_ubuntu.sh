#!/usr/bin/env bash
# Ubuntu 端长连接测试：真实 OpenSSH 客户端跨主机保持长会话。
# 用法: bash longrun_ubuntu.sh <password> [windows_ip] [port]
set -u
PASS="${1:?需要密码}"
WIN="${2:-172.16.0.106}"
PORT="${3:-2222}"

WORK="$HOME/ssh-temp-e2e/longrun"
mkdir -p "$WORK"
cd "$WORK" || exit 2
KH="$WORK/known_hosts"
: > "$KH"

P=0
F=0
ok() { printf 'PASS  %s  %s\n' "$1" "$2"; P=$((P+1)); }
no() { printf 'FAIL  %s  :: %s\n' "$1" "$2"; F=$((F+1)); }
info() { printf 'INFO  %s\n' "$1"; }

H="longrun@$WIN"
O=(-o "UserKnownHostsFile=$KH" -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR
   -o ConnectTimeout=8 -o PreferredAuthentications=password -o PubkeyAuthentication=no
   -o NumberOfPasswordPrompts=1 -o ServerAliveInterval=10 -o ServerAliveCountMax=3
   -o TCPKeepAlive=yes)
SSHC() { sshpass -p "$PASS" ssh -p "$PORT" "${O[@]}" "$H" "$@"; }
echo "==== Ubuntu $(hostname) ($(hostname -I | awk '{print $1}')) -> Windows $WIN:$PORT ===="
echo "==== OpenSSH $(ssh -V 2>&1) ===="

# ---------- C1: PTY 长会话，周期性交互 60 秒 ----------
C1_ROUNDS=10
C1_TICK=6
t0=$(date +%s)
{
  for i in $(seq 1 "$C1_ROUNDS"); do
    printf 'echo C1_TICK_%02d\n' "$i"
    sleep "$C1_TICK"
  done
  printf 'exit\n'
} | timeout 68 sshpass -p "$PASS" ssh -tt -p "$PORT" "${O[@]}" "$H" > c1.txt 2>&1
c1_elapsed=$(( $(date +%s) - t0 ))
c1_hits=0
for i in $(seq 1 "$C1_ROUNDS"); do
  grep -q "C1_TICK_$(printf '%02d' "$i")" c1.txt && c1_hits=$((c1_hits+1))
done
if [ "$c1_hits" -eq "$C1_ROUNDS" ] && [ "$c1_elapsed" -ge 55 ]; then
  ok "跨主机 PTY 长会话 60 秒周期交互" "${c1_elapsed}s, $c1_hits/$C1_ROUNDS 个标记, $(wc -c < c1.txt) 字节"
else
  no "跨主机 PTY 长会话 60 秒周期交互" "${c1_elapsed}s, $c1_hits/$C1_ROUNDS | $(tail -c 200 c1.txt)"
fi
# ConPTY 会话在 cmd 输入 exit 后不会自行关闭，客户端被 timeout 结束，
# 留几秒让服务端回收 shell 槽再进入下一项。
sleep 3

# ---------- C2: ControlMaster 长连接复用 45 秒 ----------
CM="$WORK/cm.sock"
rm -f "$CM"
sshpass -p "$PASS" ssh -p "$PORT" "${O[@]}" \
  -o ControlMaster=yes -o "ControlPath=$CM" -o ControlPersist=120 \
  -N "$H" > cm.log 2>&1 &
CMPID=$!
cm_ready=0
for _ in $(seq 1 30); do
  [ -S "$CM" ] && { cm_ready=1; break; }
  sleep 0.5
done
if [ "$cm_ready" -eq 1 ]; then
  ok "跨主机 ControlMaster 长连接建立" "socket=$CM pid=$CMPID"
  c2_hits=0
  MOPTS=(-p "$PORT" -o "ControlPath=$CM" -o "UserKnownHostsFile=$KH"
         -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -o ConnectTimeout=8)
  for i in $(seq 1 9); do
    out=$(ssh "${MOPTS[@]}" "$H" "echo CM_TICK_$i" 2>&1)
    echo "$out" | grep -q "CM_TICK_$i" && c2_hits=$((c2_hits+1))
    sleep 5
  done
  [ "$c2_hits" -eq 9 ] && ok "ControlMaster 45 秒内复用 exec" "$c2_hits/9 次" \
    || no "ControlMaster 45 秒内复用 exec" "$c2_hits/9 次"

  # 复用已认证连接做 sftp，绕开 sftp -b 拿不到密码输入源的限制。
  # 注意 sftp 用大写 -P 指定端口，小写 -p 是 ssh 的参数，传进去会报 usage。
  SOPTS=(-P "$PORT" -o "ControlPath=$CM" -o "UserKnownHostsFile=$KH"
         -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -o ConnectTimeout=8)
  printf 'pwd\nls\nbye\n' > cm_batch.sftp
  sout=$(sftp "${SOPTS[@]}" -b cm_batch.sftp "$H" 2>&1)
  src=$?
  if [ "$src" -eq 0 ] && echo "$sout" | grep -qi 'ssh-temp'; then
    ok "ControlMaster 长连接末期复用 sftp" "pwd/ls 正常"
  else
    no "ControlMaster 长连接末期复用 sftp" "rc=$src | $(echo "$sout" | head -c 200)"
  fi
  ssh "${MOPTS[@]}" -O exit "$H" >/dev/null 2>&1
else
  no "跨主机 ControlMaster 长连接建立" "$(head -c 200 cm.log)"
fi
sleep 1
kill "$CMPID" 2>/dev/null
wait "$CMPID" 2>/dev/null
rm -f "$CM"

# ---------- C3: 静默 35 秒的长会话（ServerAlive 保活） ----------
t3=$(date +%s)
{
  printf 'echo C3_FIRST\n'
  sleep 35
  printf 'echo C3_SECOND\n'
} | timeout 45 sshpass -p "$PASS" ssh -tt -p "$PORT" "${O[@]}" "$H" > c3.txt 2>&1
c3_elapsed=$(( $(date +%s) - t3 ))
if grep -q C3_FIRST c3.txt && grep -q C3_SECOND c3.txt && [ "$c3_elapsed" -ge 33 ]; then
  ok "跨主机长会话静默 35 秒后仍可交互" "${c3_elapsed}s, ServerAliveInterval=10"
else
  no "跨主机长会话静默 35 秒后仍可交互" "${c3_elapsed}s | $(tail -c 200 c3.txt)"
fi
sleep 3

# ---------- C4: 长连接结束后服务端仍可服务 ----------
out=$(SSHC 'echo C4_AFTER_LONG' 2>&1)
rc=$?
if [ "$rc" -eq 0 ] && echo "$out" | grep -q C4_AFTER_LONG; then
  ok "全部长连接结束后服务端仍可服务" "新连接 exec 正常"
else
  no "全部长连接结束后服务端仍可服务" "rc=$rc | $(echo "$out" | head -c 200)"
fi

echo "RESULT: $P PASS / $F FAIL"
[ "$F" -eq 0 ]
