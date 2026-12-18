# ssh-temp

Windows 绿色临时 SSH 运维通道：给客户的 Windows 10/11 机器一条临时的远程终端与文件传输通道，用完即走。

单个 exe，不安装、不注册服务、不写配置，普通权限双击即用；退出后不留进程、不留监听端口。

## 快速开始

1. 把 `ssh-temp.exe` 拷到客户机器任意目录，双击运行。
2. 弹出 Windows 防火墙提示时勾选并点"允许访问"。
3. 窗口里显示连接密码和一条完整的连接命令，工程师照着执行、输入密码即可：

   ```
   ssh -p 2222 temp@192.168.1.23
   ```

客户在路由器后面时，把命令里的地址换成客户提供的公网 IP。

## 提供的能力

- **交互终端**：PowerShell（失败回退 cmd），方向键、Tab 补全、清屏、中文、窗口缩放都正常。
- **远程执行**：`ssh host ipconfig` 这类命令直接执行并回传退出码。exec 走 `cmd /c`，PowerShell 命令要写成 `powershell -c "..."`。
- **文件传输**：SFTP（`sftp`、WinSCP、FileZilla），默认只能访问 exe 所在目录。
- **密码**：默认随机生成 16 位；可用 `-password` 指定，或运行中按 `P` 现场指定、按 `R` 换回随机。改密码会立即切断旧连接。
- **登录用户名**：默认不限制；用 `-user` 指定后只接受该用户名。
- **审计模式**：加 `-audit`，按连接把每条命令和结果写成终端回放式的日志。
- **会话限制**：终端 1 个 + SFTP 1 个，同类型第二个连接会被拒绝。

## 窗口按键

| 按键 | 作用 |
|---|---|
| `C` | 复制密码到剪贴板 |
| `R` | 换成新的随机密码 |
| `P` | 指定新密码（回车确认，直接回车取消） |
| `L` | 打开最新的一份审计日志，没有审计日志时打开主日志 |

## 命令行参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-port` | 2222 | 监听端口；默认被占用时自动顺延 +1（最多 10 个），显式指定时占用则报错退出 |
| `-idle` | 120 | 空闲超时（分钟），0 = 永不超时；有会话在连时不计时 |
| `-shell` | auto | 交互 shell：`auto` / `powershell` / `cmd` |
| `-root` | exe 所在目录 | SFTP 根目录 |
| `-log` | ssh-temp.log | 日志文件名，`-log=""` 禁用日志 |
| `-password` | 空 | 指定登录密码，留空则随机生成 16 位 |
| `-user` | 空 | 指定登录用户名，留空则不限制用户名 |
| `-audit` | 关闭 | 开启审计模式 |

不需要参数时双击即可；固定密码、端口或用户名时在快捷方式里加参数。

## 审计模式

加 `-audit` 启动，exe 所在目录按连接生成 `日期_时间_客户端IP.log`，例如 `20261113-142547_172.16.0.103.log`。一条命令一个块：时间、shell 与执行目录、命令、输出，没有会话标记和字节统计。

```text
[2026-11-15 21:12:03] PS C:\Temp\dist> ping www.baidu.com
正在 Ping www.a.shifen.com [223.109.82.16] 具有 32 字节的数据:
来自 223.109.82.16 的回复: 字节=32 时间=12ms TTL=50

[2026-11-15 21:12:36] cmd> ipconfig
Windows IP 配置
...
[2026-11-15 21:12:36] 退出码: 0
```

- 有命令才生成文件；纯 SFTP 传输、连上没提交命令的连接不生成空文件。
- 多行粘贴、连续快速回车提交的命令各占一个块；shell 没把某条命令的回显带出来时，这条命令记 `(无输出)`。
- 上下箭头召回历史命令不识别，需要留痕的命令直接键入或整行粘贴。

## 构建

需要 Go 1.22+：

```
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ssh-temp.exe .
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ssh-temp-arm64.exe .
```

`dist/` 与 `e2e/` 下的回归报告、日志不入库。

## 用完之后

- 删除 exe 同目录下的 `ssh-temp.log` 和审计日志。
- 如果点过防火墙弹窗，Windows 会留一条放行规则：Windows 安全中心 → 防火墙和网络保护 → 允许应用通过防火墙 → 更改设置 → 取消勾选本程序。
- 自查命令：`netsh advfirewall firewall show rule name=all | findstr ssh-temp`。

## 目录

```
main.go               入口、参数、密码与用户名、控制台、空闲计时、日志
server.go             SSH 服务端装配、认证、会话互斥、连接跟踪
session.go            终端 / exec 分发、命令 quote、退出码
sftp.go               SFTP 服务端与路径映射
audit.go              审计日志：命令-结果分块、输出还原
pty_windows.go        ConPTY 交互终端
console_windows.go    控制台按键、剪贴板、打开日志
firewall_windows.go   防火墙规则添加与清理
e2e/                  回归脚本与辅助程序
```
