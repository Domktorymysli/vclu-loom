//go:build unix

package main

import (
	"errors"
	"io"
	"os"
	"syscall"
)

func wallSignal() os.Signal  { return syscall.SIGUSR1 }
func extraSignal() os.Signal { return syscall.SIGUSR2 }

// openPipe makes the FIFO at path (replacing a stale one) and opens it for reading;
// it is also opened for writing, so it does not end when a writer closes it.
func openPipe(path string) (io.ReadCloser, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_RDWR, 0)
}
