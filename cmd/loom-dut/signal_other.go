//go:build !unix

package main

import (
	"errors"
	"io"
	"os"
)

func wallSignal() os.Signal  { return nil } // no SIGUSR1: no wall switch
func extraSignal() os.Signal { return nil }

func openPipe(string) (io.ReadCloser, error) { return nil, errors.New("no named pipes here") }
