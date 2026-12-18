#!/usr/bin/env bash
# 诊断 Ubuntu 上 sftp/scp 客户端连 ssh-temp 失败的原因
set -u
WIN=172.16.0.106
PORT=2222
PASS="$1"
KH=/tmp/diag_known_hosts
rm -f "$KH"
O=(-o "UserKnownHostsFile=$KH" -o StrictHostKeyChecking=accept-new
   -o PreferredAuthentications=password -o PubkeyAuthentication=no
   -o NumberOfPasswordPrompts=1 -o ConnectTimeout=8)
printf 'pwd\nls\nbye\n' > /tmp/diag_batch
printf 'diagnose payload\n' > /tmp/diag_payload.txt
rm -f /tmp/diag_back.txt

echo "########## A. sftp -v (sshpass -p) ##########"
sshpass -p "$PASS" sftp -v -P "$PORT" "${O[@]}" -b /tmp/diag_batch "temp@$WIN" 2>&1 | tail -60

echo "########## B. sftp (SSH_ASKPASS_REQUIRE=force) ##########"
cat > /tmp/diag_ask.sh <<EOF
#!/bin/sh
printf '%s\n' '$PASS'
EOF
chmod +x /tmp/diag_ask.sh
SSH_ASKPASS=/tmp/diag_ask.sh SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
    setsid -w sftp -P "$PORT" "${O[@]}" -b /tmp/diag_batch "temp@$WIN" </dev/null 2>&1 | tail -30
echo "B exit: ${PIPESTATUS[0]}"

echo "########## C. scp -v upload ##########"
sshpass -p "$PASS" scp -v -P "$PORT" "${O[@]}" /tmp/diag_payload.txt "temp@$WIN:/diag_payload.txt" 2>&1 | tail -45
echo "C exit: ${PIPESTATUS[0]}"

echo "########## D. scp -v download ##########"
sshpass -p "$PASS" scp -v -P "$PORT" "${O[@]}" "temp@$WIN:/diag_payload.txt" /tmp/diag_back.txt 2>&1 | tail -45
echo "D exit: ${PIPESTATUS[0]}"
echo "downloaded file:"; ls -l /tmp/diag_back.txt 2>&1; cat /tmp/diag_back.txt 2>&1

echo "########## E. ssh -v exec (control) ##########"
sshpass -p "$PASS" ssh -v -p "$PORT" "${O[@]}" "temp@$WIN" 'echo EXEC_OK' 2>&1 | tail -25
