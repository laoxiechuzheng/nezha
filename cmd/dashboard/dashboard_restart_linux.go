//go:build linux && !agentcompat

package main

import (
	"fmt"
	"os"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

const dashboardSelfExecutable = "/proc/self/exe"

func prepareDashboardRestart() (func() error, error) {
	// 测试固定入口，而不是验证后再执行可能被替换的磁盘路径。
	if _, err := os.Readlink(dashboardSelfExecutable); err != nil {
		return nil, fmt.Errorf("resolve %s: %w", dashboardSelfExecutable, err)
	}
	if err := unix.Access(dashboardSelfExecutable, unix.X_OK); err != nil {
		return nil, fmt.Errorf("check execute access to %s: %w", dashboardSelfExecutable, err)
	}

	args, env := slices.Clone(os.Args), os.Environ()
	return func() error {
		// execve 不改变 cwd；不另起子进程、不传重启标记，也不接受外部命令。
		return syscall.Exec(dashboardSelfExecutable, args, env)
	}, nil
}
