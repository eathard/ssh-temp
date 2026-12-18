//go:build windows

package main

import (
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func netsh(args ...string) (string, error) {
	cmd := exec.Command("netsh", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func ruleName(port int) string {
	return "ssh-temp-tcp-" + strconv.Itoa(port)
}

// AddFirewallRule 在管理员运行时成功；普通权限静默失败，由系统弹窗兜底。
func AddFirewallRule(port int) error {
	_, err := netsh("advfirewall", "firewall", "add", "rule",
		"name="+ruleName(port),
		"dir=in",
		"action=allow",
		"protocol=TCP",
		"localport="+strconv.Itoa(port))
	return err
}

// RemoveFirewallRule 只删自己按固定名字创建的规则，绝不按端口/程序通配删。
func RemoveFirewallRule(port int) {
	_, _ = netsh("advfirewall", "firewall", "delete", "rule", "name="+ruleName(port))
}

// RemoveRulesByExe 客户点弹窗生成的规则由系统自动命名，按名字删不到，
// 这里按 exe 路径枚举输出尽力匹配删除；无权限时静默留待手动清理。
func RemoveRulesByExe(exePath string) {
	out, err := netsh("advfirewall", "firewall", "show", "rule", "name=all")
	if err != nil {
		return
	}
	base := filepath.Base(exePath)
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, base) && !strings.Contains(line, exePath) {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		name := strings.TrimSpace(strings.TrimSuffix(line[idx+1:], "\r"))
		if name == "" {
			continue
		}
		_, _ = netsh("advfirewall", "firewall", "delete", "rule", "name="+name)
	}
}
