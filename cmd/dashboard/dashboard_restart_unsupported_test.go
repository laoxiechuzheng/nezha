//go:build !linux || agentcompat

package main

import "testing"

func TestDashboardRestartUnsupported(t *testing.T) {
	restart, err := prepareDashboardRestart()
	if restart != nil || err != nil {
		t.Fatalf("restart defined = %v, error = %v", restart != nil, err)
	}
}
