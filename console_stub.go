//go:build !windows

package main

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"strings"
)

func SetupConsole() {}

func RegisterCtrlHandler(onQuit func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	go func() {
		<-ch
		onQuit()
	}()
}

var stdinReader = bufio.NewReader(os.Stdin)

func ReadKeys(onKey func(byte)) {
	for {
		b, err := stdinReader.ReadByte()
		if err != nil {
			return
		}
		onKey(b)
	}
}

func ReadPasswordLine() (string, bool) {
	line, err := stdinReader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", false
	}
	return strings.TrimRight(line, "\r\n"), true
}

func CopyToClipboard(string) error {
	return errors.New("仅 Windows 支持剪贴板")
}

func hideCmdWindow(*exec.Cmd) {}
