// diag_conpty 抓取 ConPTY 原始输出字节，用来定位逐字符回显碎片的来源。
// 只做诊断，不参与产品构建（位于独立的 main 包目录）。
package main

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/UserExistsError/conpty"
)

func main() {
	out := os.Args[1]
	dump, err := os.Create(out)
	if err != nil {
		panic(err)
	}
	defer dump.Close()

	cpty, err := conpty.Start("cmd.exe", conpty.ConPtyDimensions(80, 24))
	if err != nil {
		panic(err)
	}
	defer cpty.Close()

	t0 := time.Now()
	var mu sync.Mutex
	go func() {
		buf := make([]byte, 8192)
		for {
			n, e := cpty.Read(buf)
			if n > 0 {
				mu.Lock()
				fmt.Fprintf(dump, "\n=== +%dms  chunk=%d ===\n", time.Since(t0).Milliseconds(), n)
				fmt.Fprintf(dump, "TXT %q\n", string(buf[:n]))
				fmt.Fprintf(dump, "HEX % x\n", buf[:n])
				mu.Unlock()
			}
			if e != nil {
				return
			}
		}
	}()

	w := func(s string) {
		fmt.Fprintf(dump, "\n>>> INPUT %q at +%dms\n", s, time.Since(t0).Milliseconds())
		_, _ = cpty.Write([]byte(s))
	}

	time.Sleep(1200 * time.Millisecond)
	w("echo DIAG_OK\r")
	time.Sleep(1200 * time.Millisecond)

	// 模拟真实客户端逐字符送命令
	for _, c := range "whoami" {
		w(string(c))
		time.Sleep(45 * time.Millisecond)
	}
	w("\r")
	time.Sleep(1200 * time.Millisecond)

	// 再来一次整行送入
	w("hostname\r")
	time.Sleep(1200 * time.Millisecond)
	w("exit\r")
	time.Sleep(800 * time.Millisecond)

	mu.Lock()
	fmt.Fprintf(dump, "\n=== DONE ===\n")
	mu.Unlock()
}
