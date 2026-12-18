#!/usr/bin/env bash
# Ubuntu 端 15 分钟长连接测试：单条 PTY 会话持续 900 秒，每 30 秒一次交互。
# 用法: bash longrun15_ubuntu.sh <password> [windows_ip] [port] [rounds] [tick]
# 注意：服务端全局只有 1 个 shell 槽，本脚本的 PTY 会占用它，
# 因此与本机 hold 模式（只占 SFTP 槽）并行运行。
set -u
PASS="${1:?需要密码}"
WIN="${2:-172.16.0.106}"
PORT="${3:-2222}"
ROUNDS="${4:-30}"
TICK="${5:-30}"

WORK="$HOME/ssh-temp-e2e/longrun15"
mkdir -p "$WORK"
cd "$WORK" || exit 2
KH="$WORK/known_hosts"
: > "$KH"

P=0
F=0
ok()   { printf 'PASS  %s  %s\n' "$1" "$2"; P=$((P+1)); }
no()   { printf 'FAIL  %s  :: %s\n' "$1" "$2"; F=$((F+1)); }
info() { printf 'INFO  %s\n' "$1"; }

H="longrun15@$WIN"
DUR=$((ROUNDS * TICK))
O=(-o "UserKnownHostsFile=$KH" -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR
   -o ConnectTimeout=8 -o PreferredAuthentications=password -o PubkeyAuthentication=no
   -o NumberOfPasswordPrompts=1 -o ServerAliveInterval=10 -o ServerAliveCountMax=3
   -o TCPKeepAlive=yes)
SSHC() { sshpass -p "$PASS" ssh -p "$PORT" "${O[@]}" "$H" "$@"; }

echo "==== Ubuntu $(hostname) ($(hostname -I | awk '{print $1}')) -> Windows $WIN:$PORT ===="
echo "==== OpenSSH $(ssh -V 2>&1) ===="
info "计划：单条 PTY 会话持续 ${DUR}s（${ROUNDS} 轮 x ${TICK}s），ServerAliveInterval=10"

# ---------- C1：单条 PTY 长会话持续 15 分钟，周期交互 ----------
t0=$(date +%s)
{
  for i in $(seq 1 "$ROUNDS"); do
    printf 'echo H15_%02d\n' "$i"
    sleep "$TICK"
  done
  printf 'exit\n'
} | timeout "$((DUR + 25))" sshpass -p "$PASS" ssh -tt -p "$PORT" "${O[@]}" "$H" > h15_pty.txt 2>&1
c1_elapsed=$(( $(date +%s) - t0 ))
c1_hits=0
for i in $(seq 1 "$ROUNDS"); do
  grep -q "H15_$(printf '%02d' "$i")" h15_pty.txt && c1_hits=$((c1_hits + 1))
done
min=$((DUR - 15))
if [ "$c1_hits" -eq "$ROUNDS" ] && [ "$c1_elapsed" -ge "$min" ]; then
  ok "跨主机单条 PTY 长会话保持 ${DUR}s" "${c1_elapsed}s, $c1_hits/$ROUNDS 个交互标记, $(wc -c < h15_pty.txt) 字节"
else
  no "跨主机单条 PTY 长会话保持 ${DUR}s" "${c1_elapsed}s, $c1_hits/$ROUNDS | $(tail -c 240 h15_pty.txt)"
fi

if grep -qiE 'Broken pipe|Connection reset|Timeout, server|Write failed|Read from remote host' h15_pty.txt; then
  no "长会话期间无断链/保活超时" "$(grep -iE 'Broken pipe|Connection reset|Timeout, server|Write failed|Read from remote host' h15_pty.txt | head -3)"
else
  ok "长会话期间无断链/保活超时" "ServerAliveInterval=10 全程未触发"
fi
# ConPTY 会话在 cmd 输入 exit 后不自行关闭，客户端由 timeout 结束；留时间让服务端回收槽位。
sleep 3

# ---------- C2：15 分钟后新连接仍可服务 ----------
out=$(SSHC 'echo H15_AFTER' 2>&1)
rc=$?
if [ "$rc" -eq 0 ] && echo "$out" | grep -q H15_AFTER; then
  ok "15 分钟长连接结束后服务端仍可服务" "新连接 exec 正常"
else
  no "15 分钟长连接结束后服务端仍可服务" "rc=$rc | $(echo "$out" | head -c 200)"
fi

# ---------- C3：长跑后连续 10 次全新连接 ----------
hits=0
for i in $(seq 1 10); do
  o=$(SSHC "echo H15_NEW_$i" 2>&1)
  if [ "$?" -eq 0 ] && echo "$o" | grep -q "H15_NEW_$i"; then
    hits=$((hits + 1))
  fi
done
if [ "$hits" -eq 10 ]; then
  ok "长跑后连续 10 次全新连接均正常" "$hits/10"
else
  no "长跑后连续 10 次全新连接均正常" "$hits/10"
fi

echo "RESULT: $P PASS / $F FAIL"
[ "$F" -eq 0 ]
