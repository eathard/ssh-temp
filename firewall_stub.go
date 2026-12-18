//go:build !windows

package main

func AddFirewallRule(int) error { return nil }

func RemoveFirewallRule(int) {}

func RemoveRulesByExe(string) {}
