//go:build windows

package main

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestValidStdHandle(t *testing.T) {
	if validStdHandle(0) {
		t.Error("0 handle must be invalid")
	}
	if validStdHandle(windows.InvalidHandle) {
		t.Error("InvalidHandle must be invalid")
	}
	if !validStdHandle(windows.Handle(0x1234)) {
		t.Error("non-zero handle must be valid")
	}
}
