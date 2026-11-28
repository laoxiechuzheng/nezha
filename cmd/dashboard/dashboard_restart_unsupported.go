//go:build !linux || agentcompat

package main

func prepareDashboardRestart() (func() error, error) { return nil, nil }
