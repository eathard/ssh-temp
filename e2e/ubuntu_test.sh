#!/usr/bin/env bash
# 在 Ubuntu 上用真实 OpenSSH 客户端 (ssh / sftp / scp) 测试 Windows 上的 ssh-temp.exe
# 用法: bash ubuntu_test.sh <windows-ip> <port> <password>
set -u
WIN="${1:?windows ip}"
PORT="${2:?port}"
PASS="${3:?password}"

WORK="$HOME/ssh-temp-e2e-run"
rm -rf "$WORK"
mkdir -p "$WORK"
cd "$WORK" || exit 2
KH="$WORK/known_hosts"
: > "$KH"

P=0
F=0
ok()   { echo "PASS  $1"; P=$((P + 1)); }
no()   { echo "FAIL  $1 :: $2"; F=$((F + 1)); }
info() { echo "INFO  $1"; }

COMMON=(-o "UserKnownHostsFile=$KH" -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR
        -o ConnectTimeout=8 -o PreferredAuthentications=password -o PubkeyAuthentication=no
        -o NumberOfPasswordPrompts=1 -o ServerAliveInterval=10)
SSHOPT=(-p "$PORT" "${COMMON[@]}")
SCPOPT=(-P "$PORT" "${COMMON[@]}")
HOSTQ="temp@$WIN"
SSHC() { sshpass -p "$PASS" ssh "${SSHOPT[@]}" "$HOSTQ" "$@"; }
SCPC()  { sshpass -p "$PASS" scp "${SCPOPT[@]}" "$@"; }

# sftp -b 会接管 fork 出的 ssh 的 stdin，使 password 认证拿不到输入源
# （客户端报 "No more authentication methods to try"）。先建立一条已认证的
# ControlMaster，sftp 复用它；仍然使用 Ubuntu 原生的 OpenSSH sftp 客户端。
CM="$WORK/cm.sock"
sshpass -p "$PASS" ssh -f -N -M -S "$CM" -o ControlPersist=180 \
    -p "$PORT" "${COMMON[@]}" "$HOSTQ" >/dev/null 2>&1
for i in $(seq 1 25); do [ -S "$CM" ] && break; sleep 0.2; done
SFTPC() {
    sftp -P "$PORT" -o "ControlPath=$CM" -o ControlMaster=no \
         -o "UserKnownHostsFile=$KH" -o StrictHostKeyChecking=accept-new \
         -o LogLevel=ERROR -o ConnectTimeout=8 "$@"
}

echo "==== Ubuntu $(hostname) ($(hostname -I | awk '{print $1}')) -> Windows $WIN:$PORT ===="

# 1. 网络可达
if timeout 6 bash -c "exec 3<>/dev/tcp/$WIN/$PORT"; then
    ok "TCP $PORT 从 Ubuntu 可达（防火墙已放行）"
else
    no "TCP $PORT 从 Ubuntu 可达" "连接失败或被防火墙拦截"
fi

if [ -S "$CM" ]; then
    ok "ControlMaster 已认证（sftp 复用该已登录连接）"
else
    no "ControlMaster 已认证" "socket 未生成，后续 sftp 测试不可用"
fi

# 2. 错误密码
out=$(sshpass -p 'definitely-wrong-password' ssh "${SSHOPT[@]}" "$HOSTQ" 'echo SHOULD_NOT_APPEAR' 2>&1)
rc=$?
if [ "$rc" -ne 0 ] && ! grep -q SHOULD_NOT_APPEAR <<<"$out"; then
    ok "错误密码被拒绝"
else
    no "错误密码被拒绝" "rc=$rc out=${out:0:160}"
fi

# 3. 正确密码 + exec stdout
out=$(SSHC 'echo HELLO_FROM_UBUNTU' 2>&1)
rc=$?
if [ "$rc" -eq 0 ] && grep -q HELLO_FROM_UBUNTU <<<"$out"; then
    ok "正确密码认证 + exec stdout 回传"
else
    no "正确密码认证 + exec stdout 回传" "rc=$rc out=${out:0:160}"
fi

# 4. exec 退出码透传
SSHC 'exit 7' >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 7 ]; then
    ok "exec 退出码 7 透传给 ssh 客户端"
else
    no "exec 退出码 7 透传给 ssh 客户端" "实际 rc=$rc"
fi

# 5. exec stderr
out=$(SSHC 'echo STDERR_MARK 1>&2' 2>&1)
rc=$?
if [ "$rc" -eq 0 ] && grep -q STDERR_MARK <<<"$out"; then
    ok "exec stderr 回传"
else
    no "exec stderr 回传" "rc=$rc out=${out:0:160}"
fi

# 6. 任意用户名
out=$(sshpass -p "$PASS" ssh "${SSHOPT[@]}" "ops@$WIN" 'echo ANYUSER_OK' 2>&1)
rc=$?
if [ "$rc" -eq 0 ] && grep -q ANYUSER_OK <<<"$out"; then
    ok "任意用户名可登录（仅校验密码）"
else
    no "任意用户名可登录（仅校验密码）" "rc=$rc out=${out:0:160}"
fi

# 7. legacy scp -O 被拒绝（服务端只支持 sftp 子系统）
printf 'legacy payload\n' > legacy.txt
out=$(SCPC -O legacy.txt "$HOSTQ:/legacy.txt" 2>&1)
rc=$?
if [ "$rc" -ne 0 ]; then
    ok "legacy scp -O 被拒绝"
    info "scp -O 输出: ${out:0:180}"
else
    no "legacy scp -O 被拒绝" "竟然成功了: ${out:0:160}"
fi

# 8. sftp 批处理：列目录 / 上传 / 下载 / mkdir / rename / rm / rmdir
printf 'sftp roundtrip payload 12345\n' > payload.txt
cat > batch_ok.sftp <<'EOF'
pwd
ls
put payload.txt /e2e_payload.txt
ls /e2e_payload.txt
get /e2e_payload.txt downloaded.txt
mkdir /e2e_dir
rename /e2e_payload.txt /e2e_renamed.txt
ls /e2e_renamed.txt
rm /e2e_renamed.txt
rmdir /e2e_dir
bye
EOF
out=$(SFTPC -b batch_ok.sftp "$HOSTQ" 2>&1)
rc=$?
if [ "$rc" -eq 0 ]; then
    ok "sftp 批处理 pwd/ls/put/get/mkdir/rename/rm/rmdir 全部成功"
else
    no "sftp 批处理" "rc=$rc out=${out:0:400}"
fi
if cmp -s payload.txt downloaded.txt; then
    ok "sftp 上传下载内容一致（roundtrip）"
else
    no "sftp 上传下载内容一致（roundtrip）" "downloaded.txt 与 payload.txt 不同"
fi
if grep -q 'ssh-temp.exe' <<<"$out"; then
    ok "sftp 根目录 = exe 所在目录（可见 ssh-temp.exe）"
else
    no "sftp 根目录 = exe 所在目录" "列目录未见 ssh-temp.exe: ${out:0:200}"
fi
printf 'INFO  sftp pwd/ls 输出: %s\n' "$(grep -m1 'Remote working directory' <<<"$out")"

# 9. SFTP 越界路径不可达（/../ 被归一化到根目录内）
printf 'ls\n-get /../../Windows/win.ini outside.ini\nbye\n' > batch_bad.sftp
out=$(SFTPC -b batch_bad.sftp "$HOSTQ" 2>&1)
rc=$?
# ls 必须成功（证明连接有效），越界文件必须没拿到；否则是假阳性
if grep -q 'ssh-temp.exe' <<<"$out" && [ ! -f outside.ini ]; then
    ok "SFTP 越界路径 /../../Windows/win.ini 不可达（连接有效）"
else
    no "SFTP 越界路径不可达" "rc=$rc out=${out:0:200}"
fi

# 10. OpenSSH 9.x 默认 scp 走 SFTP 协议，上传 + 下载
printf 'scp sftp-protocol payload\n' > scp_payload.txt
out=$(SCPC scp_payload.txt "$HOSTQ:/e2e_scp.txt" 2>&1)
rc=$?
out2=$(SCPC "$HOSTQ:/e2e_scp.txt" scp_back.txt 2>&1)
rc2=$?
if [ "$rc" -eq 0 ] && [ "$rc2" -eq 0 ] && cmp -s scp_payload.txt scp_back.txt; then
    ok "scp（默认 SFTP 协议）上传下载往返一致"
else
    no "scp（默认 SFTP 协议）上传下载往返一致" "up rc=$rc ${out:0:160} | down rc=$rc2 ${out2:0:160}"
fi

# 11. 同类型第二会话被拒绝
( SSHC 'ping -n 6 127.0.0.1 > NUL' >/dev/null 2>&1 ) &
BGPID=$!
sleep 1
out=$(SSHC 'echo SECOND_SHOULD_FAIL' 2>&1)
rc=$?
wait "$BGPID" 2>/dev/null
if ! grep -q SECOND_SHOULD_FAIL <<<"$out"; then
    ok "同类型第二会话被拒绝"
    info "第二会话返回: rc=$rc ${out:0:160}"
else
    no "同类型第二会话被拒绝" "第二个会话竟然执行了: ${out:0:160}"
fi

# 12. 固定 host key：第二次连接不得报 identification changed
out=$(sshpass -p "$PASS" ssh -p "$PORT" -o "UserKnownHostsFile=$KH" \
      -o StrictHostKeyChecking=yes -o LogLevel=ERROR -o PreferredAuthentications=password \
      -o PubkeyAuthentication=no -o ConnectTimeout=8 "$HOSTQ" 'echo HOSTKEY_STABLE' 2>&1)
rc=$?
if [ "$rc" -eq 0 ] && grep -q HOSTKEY_STABLE <<<"$out" && ! grep -qi 'IDENTIFICATION HAS CHANGED' <<<"$out"; then
    ok "固定 host key：known_hosts 二次连接无告警"
else
    no "固定 host key：known_hosts 二次连接无告警" "rc=$rc out=${out:0:200}"
fi
info "known_hosts 条目数: $(wc -l < "$KH")"

# 13. ConPTY 交互终端（-tt 真实申请 PTY）
out=$(printf 'echo PTY_MARK_OK\nexit\n' | timeout 20 sshpass -p "$PASS" ssh -tt "${SSHOPT[@]}" "$HOSTQ" 2>&1)
rc=$?
if grep -q PTY_MARK_OK <<<"$out"; then
    ok "ConPTY 交互终端输出 PTY_MARK_OK"
else
    no "ConPTY 交互终端输出" "rc=$rc out=${out:0:300}"
fi
if [ "$rc" -eq 124 ]; then
    info "ConPTY 会话在 exit 后未自行关闭（需客户端断开才收尾，与冒烟测试一致）"
fi

ssh -O exit -S "$CM" "$HOSTQ" >/dev/null 2>&1
echo "==== RESULT: $P PASS / $F FAIL ===="
[ "$F" -eq 0 ]
