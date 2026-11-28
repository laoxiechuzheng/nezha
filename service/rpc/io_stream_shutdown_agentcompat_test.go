//go:build agentcompat

package rpc

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestIOStreamShutdownRejectsAgentCompatMintAlreadyInProgress(t *testing.T) {
	handler := NewNezhaHandler()
	registration := AgentCompatCapabilityRegistration{
		Owner: AgentCompatCapabilityOwner{PATID: 1, UserID: 2}, Purpose: AgentCompatCapabilityTerminal,
		TargetServerID: 3, ServerAccessAllowed: true,
	}
	capability, err := handler.RegisterAgentCompatIOStreamCapability(t.Context(), registration)
	if err != nil {
		t.Fatal(err)
	}

	waiting := make(chan struct{})
	handler.setAgentCompatCapabilityWaitObserverForTest(func() { close(waiting) })
	waitResult := make(chan error, 1)
	go func() {
		_, err := handler.WaitAgentCompatIOStreamCapability(t.Context(), AgentCompatCapabilityAccess{
			Capability: capability, Owner: registration.Owner, Purpose: registration.Purpose,
			TargetServerID: registration.TargetServerID, ServerAccessAllowed: true,
		})
		waitResult <- err
	}()
	select {
	case <-waiting:
	case <-time.After(time.Second):
		t.Fatal("capability waiter did not start")
	}

	minting, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	handler.setAgentCompatCapabilityTokenSourceForTest(func(dst []byte) error {
		close(minting)
		<-release
		dst[0] = 9
		return nil
	})
	mintResult := make(chan error, 1)
	go func() {
		_, err := handler.RegisterAgentCompatIOStreamCapability(t.Context(), registration)
		mintResult <- err
	}()
	select {
	case <-minting:
	case <-time.After(time.Second):
		t.Fatal("mint did not pass its initial quota check")
	}
	if err := handler.ShutdownIOStreams(); err != nil {
		t.Fatal(err)
	}
	unblock()
	for _, result := range []struct {
		done <-chan error
		want error
	}{{mintResult, ErrAgentCompatCapabilityUnavailable}, {waitResult, ErrAgentCompatCapabilityHidden}} {
		select {
		case err := <-result.done:
			if !errors.Is(err, result.want) {
				t.Errorf("call after shutdown: %v, want %v", err, result.want)
			}
		case <-time.After(time.Second):
			t.Fatal("call did not return after shutdown")
		}
	}
}
