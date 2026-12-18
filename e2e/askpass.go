package main

import (
	"fmt"
	"os"
)

// SSH_ASKPASS 辅助程序：把环境变量 AUDIT_PWD 里的密码交给 ssh.exe，实现免交互登录。
func main() { fmt.Println(os.Getenv("AUDIT_PWD")) }
