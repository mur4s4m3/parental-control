//go:build !linux

package logind

import "fmt"

func newPlatformManager() (Manager, error) {
	return nil, fmt.Errorf("logind: only supported on Linux")
}
