package cli

import (
	"io"
	"os"
	"syscall"
)

func console(w io.Writer) (syscall.Handle, uint32, bool) {
	f, ok := w.(*os.File)
	if !ok {
		return 0, 0, false
	}
	h := syscall.Handle(f.Fd())
	var mode uint32
	err := syscall.GetConsoleMode(h, &mode)
	return h, mode, err == nil
}

func terminal(w io.Writer) bool {
	_, _, ok := console(w)
	return ok
}

func supportsColor(w io.Writer) bool {
	h, mode, ok := console(w)
	if !ok {
		return false
	}
	const virtualTerminalProcessing = 0x0004
	setMode := syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")
	result, _, _ := setMode.Call(uintptr(h), uintptr(mode|virtualTerminalProcessing))
	return result != 0
}
