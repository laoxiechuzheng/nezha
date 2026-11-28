package model

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"

	pb "github.com/nezhahq/nezha/proto"
)

type runtimeOwnershipStream struct{}

func (runtimeOwnershipStream) Send(*pb.Receipt) error       { return nil }
func (runtimeOwnershipStream) Recv() (*pb.State, error)     { return nil, context.Canceled }
func (runtimeOwnershipStream) SetHeader(metadata.MD) error  { return nil }
func (runtimeOwnershipStream) SendHeader(metadata.MD) error { return nil }
func (runtimeOwnershipStream) SetTrailer(metadata.MD)       {}
func (runtimeOwnershipStream) Context() context.Context     { return context.Background() }
func (runtimeOwnershipStream) SendMsg(any) error            { return nil }
func (runtimeOwnershipStream) RecvMsg(any) error            { return nil }

type runtimeTaskStream struct {
	pb.NezhaService_RequestTaskServer
	send func(*pb.Task) error
}

func (s runtimeTaskStream) Send(task *pb.Task) error { return s.send(task) }

func TestServerSendTaskIfAdmission(t *testing.T) {
	s := &Server{}
	task := &pb.Task{Type: TaskTypeKeepalive}
	called, err := s.SendTaskIf(task, func() bool {
		t.Error("offline stream must not run the admission callback")
		return true
	})
	require.False(t, called)
	require.ErrorIs(t, err, ErrTaskStreamOffline)

	var delivered []*pb.Task
	s.SetTaskStream(runtimeTaskStream{send: func(task *pb.Task) error {
		delivered = append(delivered, task)
		return nil
	}})
	called, err = s.SendTaskIf(task, func() bool { return false })
	require.False(t, called)
	require.NoError(t, err)
	require.Empty(t, delivered)
	called, err = s.SendTaskIf(task, func() bool { return true })
	require.True(t, called)
	require.NoError(t, err)
	require.Equal(t, []*pb.Task{task}, delivered)
}

func TestServerSendTaskIfRechecksAfterWaitingForStreamLock(t *testing.T) {
	s := &Server{}
	started, release, ordinaryDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var deliveries atomic.Uint64
	s.SetTaskStream(runtimeTaskStream{send: func(task *pb.Task) error {
		deliveries.Add(1)
		if task.Type == TaskTypeKeepalive {
			close(started)
			<-release
		}
		return nil
	}})
	var workers sync.WaitGroup
	unblock := sync.OnceFunc(func() { close(release) })
	defer func() { unblock(); workers.Wait() }()
	workers.Go(func() { ordinaryDone <- s.SendTask(&pb.Task{Type: TaskTypeKeepalive}) })
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("ordinary SendTask did not acquire the stream lock")
	}

	var allowed atomic.Bool
	allowed.Store(true)
	var checks atomic.Uint64
	finished := make(chan struct{})
	var called bool
	var err error
	workers.Go(func() {
		defer close(finished)
		called, err = s.SendTaskIf(&pb.Task{Type: TaskTypeServerTransferApply}, func() bool {
			checks.Add(1)
			return allowed.Load()
		})
	})
	stacks := make([]byte, 64<<10)
	require.Eventually(t, func() bool {
		for {
			n := runtime.Stack(stacks, true)
			if n < len(stacks) {
				for block := range strings.SplitSeq(string(stacks[:n]), "\n\n") {
					if strings.Contains(block, "[sync.Mutex.Lock]") && strings.Contains(block, "TestServerSendTaskIfRechecksAfterWaitingForStreamLock.func") &&
						strings.Contains(block, "model.(*Server).SendTaskIf(") {
						return true
					}
				}
				return false
			}
			stacks = make([]byte, 2*len(stacks))
		}
	}, 2*time.Second, time.Millisecond, "guarded send never queued on the holder mutex")
	require.Zero(t, checks.Load(), "the check must not run while still queued")
	allowed.Store(false)
	unblock()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("guarded send did not finish")
	}
	require.NoError(t, <-ordinaryDone)
	require.False(t, called)
	require.NoError(t, err)
	require.EqualValues(t, 1, checks.Load())
	require.EqualValues(t, 1, deliveries.Load(), "only the ordinary task reached the stream")
}

func TestServerRuntimeOwnership_replacementAdoptsHolderBeforeFirstAttach(t *testing.T) {
	old := &Server{State: &HostState{Uptime: 1}, Host: &Host{BootTime: 10}}
	newServer := &Server{}
	var lease StateStreamLease
	started := make(chan struct{})
	var waitGroup sync.WaitGroup
	waitGroup.Add(1)
	go func() {
		defer waitGroup.Done()
		close(started)
		lease = old.AttachStateStream(runtimeOwnershipStream{})
	}()
	<-started
	newServer.CopyFromRunningServer(old)
	waitGroup.Wait()

	require.True(t, newServer.UpdateStateIfCurrent(lease, &HostState{Uptime: 2}, time.Unix(2, 0)))
	snapshot := newServer.RuntimeSnapshot()
	require.Equal(t, uint64(2), snapshot.State.Uptime)
	require.Equal(t, time.Unix(2, 0), snapshot.LastActive)
	require.False(t, old.ClearStateStreamIfCurrent(lease))
}

func TestServerRuntimeOwnership_oldLeaseMutatesCanonicalAfterReplacement(t *testing.T) {
	old := &Server{}
	InitServer(old)
	lease := old.AttachStateStream(runtimeOwnershipStream{})
	newServer := &Server{}
	newServer.CopyFromRunningServer(old)

	require.True(t, newServer.UpdateStateIfCurrent(lease, &HostState{Uptime: 7}, time.Unix(7, 0)))
	snapshot := newServer.RuntimeSnapshot()
	require.Equal(t, uint64(7), snapshot.State.Uptime)
	require.Equal(t, time.Unix(7, 0), snapshot.LastActive)
	require.False(t, old.ClearStateStreamIfCurrent(lease))
	require.True(t, newServer.ClearStateStreamIfCurrent(lease))
	snapshot = newServer.RuntimeSnapshot()
	require.True(t, snapshot.LastActive.IsZero())
	require.Equal(t, time.Unix(7, 0), snapshot.LastReportAt)
}

func TestServerRuntimeOwnership_leaseMutatesCanonicalWithoutReceiver(t *testing.T) {
	// Given
	old := &Server{}
	InitServer(old)
	lease := old.AttachStateStream(runtimeOwnershipStream{})
	canonical := &Server{}
	canonical.CopyFromRunningServer(old)

	// When
	accepted := lease.UpdateState(&HostState{Uptime: 19}, time.Unix(19, 0))

	// Then
	require.True(t, accepted)
	require.Equal(t, uint64(19), canonical.RuntimeSnapshot().State.Uptime)
	require.Equal(t, time.Unix(19, 0), canonical.RuntimeSnapshot().LastActive)
}

func TestServerRuntimeOwnership_oldReceiverMutatorsCannotChangeCanonical(t *testing.T) {
	// Given
	old := &Server{}
	InitServer(old)
	lease := old.AttachStateStream(runtimeOwnershipStream{})
	canonical := &Server{}
	canonical.CopyFromRunningServer(old)

	// When
	hostChanged := old.SetHost(&Host{Version: "stale"})
	snapshotChanged := old.SetTransferSnapshots(91, 92)
	inbound, outbound, deltaIn, deltaOut := old.TransferDeltaAndAdvance()

	// Then
	require.False(t, hostChanged)
	require.False(t, snapshotChanged)
	require.Equal(t, uint64(0), inbound)
	require.Equal(t, uint64(0), outbound)
	require.Equal(t, uint64(0), deltaIn)
	require.Equal(t, uint64(0), deltaOut)
	require.Empty(t, canonical.RuntimeSnapshot().Host.Version)
	require.Equal(t, uint64(0), canonical.RuntimeSnapshot().PrevTransferInSnapshot)
	require.Equal(t, uint64(0), canonical.RuntimeSnapshot().PrevTransferOutSnapshot)
	require.True(t, lease.UpdateState(&HostState{NetInTransfer: 10, NetOutTransfer: 20}, time.Unix(20, 0)))
}

func TestServerRuntimeOwnership_copyFallbackPreservesHost(t *testing.T) {
	// Given
	old := &Server{Host: &Host{Version: "fallback"}, State: &HostState{Uptime: 4}, LastActive: time.Unix(4, 0), PrevTransferInSnapshot: 5, PrevTransferOutSnapshot: 6}
	canonical := &Server{}

	// When
	canonical.CopyFromRunningServer(old)

	// Then
	snapshot := canonical.RuntimeSnapshot()
	require.Equal(t, "fallback", snapshot.Host.Version)
	require.Equal(t, uint64(4), snapshot.State.Uptime)
	require.Equal(t, time.Unix(4, 0), snapshot.LastActive)
	require.Equal(t, time.Unix(4, 0), snapshot.LastReportAt)
	require.Equal(t, uint64(5), snapshot.PrevTransferInSnapshot)
	require.Equal(t, uint64(6), snapshot.PrevTransferOutSnapshot)
}

func TestServerRuntimeSnapshot_isSafeDuringStateUpdates(t *testing.T) {
	server := &Server{}
	InitServer(server)
	lease := server.AttachStateStream(runtimeOwnershipStream{})
	var waitGroup sync.WaitGroup
	waitGroup.Add(2)
	go func() {
		defer waitGroup.Done()
		for index := uint64(1); index <= 500; index++ {
			server.UpdateStateIfCurrent(lease, &HostState{Uptime: index, GPU: []float64{float64(index)}}, time.Unix(int64(index), 0))
		}
	}()
	go func() {
		defer waitGroup.Done()
		for index := 0; index < 500; index++ {
			snapshot := server.RuntimeSnapshot()
			require.NotNil(t, snapshot.State)
			if snapshot.State.Uptime > 0 {
				require.Len(t, snapshot.State.GPU, 1)
			}
		}
	}()
	waitGroup.Wait()
}

func TestServerRuntimeOwnership_restartHostReportUsesCurrentCanonicalOnce(t *testing.T) {
	// Given
	old := &Server{}
	InitServer(old)
	lease := old.AttachStateStream(runtimeOwnershipStream{})
	require.True(t, lease.UpdateState(&HostState{NetInTransfer: 140, NetOutTransfer: 90}, time.Unix(10, 0)))
	require.True(t, old.SetTransferSnapshots(100, 70))
	middle := &Server{}
	middle.CopyFromRunningServer(old)
	current := &Server{}
	current.CopyFromRunningServer(middle)

	// When
	result, err := old.RuntimeHandle().ApplyHostReport(&Host{BootTime: 20}, time.Unix(20, 0), nil)

	// Then
	require.NoError(t, err)
	require.True(t, result.Applied)
	require.True(t, result.Restart)
	require.Equal(t, current.ID, result.ServerID)
	require.Equal(t, uint64(40), result.Transfer.In)
	require.Equal(t, uint64(20), result.Transfer.Out)
	require.Equal(t, uint64(0), current.RuntimeSnapshot().PrevTransferInSnapshot)
	require.Equal(t, uint64(0), current.RuntimeSnapshot().PrevTransferOutSnapshot)
	require.Equal(t, uint64(20), current.RuntimeSnapshot().Host.BootTime)

	secondResult, secondErr := old.RuntimeHandle().ApplyHostReport(&Host{BootTime: 20}, time.Unix(21, 0), nil)
	require.NoError(t, secondErr)
	require.True(t, secondResult.Applied)
	require.True(t, secondResult.Equal)
	require.Zero(t, secondResult.Transfer)
}

func TestServerRuntimeOwnership_hostReportPersistenceFailurePreservesRuntime(t *testing.T) {
	// Given
	old := &Server{}
	InitServer(old)
	lease := old.AttachStateStream(runtimeOwnershipStream{})
	require.True(t, lease.UpdateState(&HostState{NetInTransfer: 140, NetOutTransfer: 90}, time.Unix(10, 0)))
	require.True(t, old.SetTransferSnapshots(100, 70))
	current := &Server{}
	current.CopyFromRunningServer(old)
	handle := old.RuntimeHandle()
	before := current.RuntimeSnapshot()

	// When
	_, err := handle.ApplyHostReport(&Host{BootTime: 20}, time.Unix(20, 0), func(Transfer) error {
		return context.Canceled
	})

	// Then
	require.ErrorIs(t, err, context.Canceled)
	after := current.RuntimeSnapshot()
	require.Equal(t, before.Host, after.Host)
	require.Equal(t, before.State, after.State)
	require.Equal(t, before.LastActive, after.LastActive)
	require.Equal(t, before.PrevTransferInSnapshot, after.PrevTransferInSnapshot)
	require.Equal(t, before.PrevTransferOutSnapshot, after.PrevTransferOutSnapshot)
}

func TestServerRuntimeOwnership_hostReportRetryPersistsExactlyOnce(t *testing.T) {
	// Given
	server := &Server{Common: Common{ID: 41}, UUID: "server-41"}
	InitServer(server)
	lease := server.AttachStateStream(runtimeOwnershipStream{})
	require.True(t, lease.UpdateState(&HostState{NetInTransfer: 20, NetOutTransfer: 30}, time.Unix(10, 0)))
	require.True(t, server.SetTransferSnapshots(5, 10))
	callbackCalls := 0
	callback := func(transfer Transfer) error {
		callbackCalls++
		if callbackCalls == 1 {
			return context.Canceled
		}
		return nil
	}
	handle := server.RuntimeHandle()

	// When
	first, firstErr := handle.ApplyHostReport(&Host{BootTime: 20}, time.Unix(20, 0), callback)
	second, secondErr := handle.ApplyHostReport(&Host{BootTime: 20}, time.Unix(20, 0), callback)
	third, thirdErr := handle.ApplyHostReport(&Host{BootTime: 20}, time.Unix(21, 0), callback)

	// Then
	require.ErrorIs(t, firstErr, context.Canceled)
	require.NoError(t, secondErr)
	require.NoError(t, thirdErr)
	require.Equal(t, 2, callbackCalls)
	require.Equal(t, uint64(15), second.Transfer.In)
	require.Equal(t, uint64(20), second.Transfer.Out)
	require.True(t, third.Equal)
	require.Zero(t, third.Transfer)
	_ = first
}

func TestServerRuntimeOwnership_hostReportClassifiesLowerAndEqualWithoutRestart(t *testing.T) {
	// Given
	server := &Server{Common: Common{ID: 42}, UUID: "server-42"}
	InitServer(server)
	require.True(t, server.SetHost(&Host{BootTime: 20, Version: "old"}))
	lease := server.AttachStateStream(runtimeOwnershipStream{})
	require.True(t, lease.UpdateState(&HostState{Uptime: 7, NetInTransfer: 30}, time.Unix(7, 0)))
	require.True(t, server.SetTransferSnapshots(12, 0))
	persistCalls := 0
	persist := func(Transfer) error { persistCalls++; return nil }
	handle := server.RuntimeHandle()

	// When
	lower, lowerErr := handle.ApplyHostReport(&Host{BootTime: 19, Version: "stale"}, time.Unix(8, 0), persist)
	equal, equalErr := handle.ApplyHostReport(&Host{BootTime: 20, Version: "new"}, time.Unix(9, 0), persist)

	// Then
	require.NoError(t, lowerErr)
	require.True(t, lower.Stale)
	require.NoError(t, equalErr)
	require.True(t, equal.Equal)
	require.Zero(t, persistCalls)
	snapshot := server.RuntimeSnapshot()
	require.Equal(t, "new", snapshot.Host.Version)
	require.Equal(t, uint64(7), snapshot.State.Uptime)
	require.Equal(t, time.Unix(7, 0), snapshot.LastActive)
	require.Equal(t, uint64(12), snapshot.PrevTransferInSnapshot)
}

func TestServerRuntimeOwnership_hostReportReturnsLatestCanonicalIdentity(t *testing.T) {
	// Given
	old := &Server{Common: Common{ID: 11}, UUID: "old"}
	InitServer(old)
	middle := &Server{Common: Common{ID: 22}, UUID: "middle"}
	middle.CopyFromRunningServer(old)
	current := &Server{Common: Common{ID: 33}, UUID: "current"}
	current.CopyFromRunningServer(middle)

	// When
	result, err := old.RuntimeHandle().ApplyHostReport(&Host{BootTime: 1}, time.Unix(1, 0), nil)

	// Then
	require.NoError(t, err)
	require.True(t, result.Applied)
	require.Equal(t, current.ID, result.ServerID)
	require.Equal(t, current.UUID, result.UUID)
}

func TestServerRuntimeOwnership_transferAndRestartDoNotDuplicateWhenTransferRunsFirst(t *testing.T) {
	// Given
	server := &Server{Common: Common{ID: 51}, UUID: "server-51"}
	InitServer(server)
	lease := server.AttachStateStream(runtimeOwnershipStream{})
	require.True(t, lease.UpdateState(&HostState{NetInTransfer: 100, NetOutTransfer: 200}, time.Unix(10, 0)))
	require.True(t, server.SetTransferSnapshots(40, 80))
	handle := server.RuntimeHandle()
	holder := handle.holder
	holder.mu.Lock()
	hourlyDone := make(chan struct{})
	go func() {
		server.TransferDeltaAndAdvance()
		close(hourlyDone)
	}()
	holder.mu.Unlock()
	<-hourlyDone

	// When
	records := 0
	result, err := handle.ApplyHostReport(&Host{BootTime: 20}, time.Unix(20, 0), func(Transfer) error { records++; return nil })

	// Then
	require.NoError(t, err)
	require.Equal(t, 1, records)
	require.Equal(t, uint64(0), result.Transfer.In)
	require.Equal(t, uint64(0), result.Transfer.Out)
	require.Equal(t, uint64(51), result.ServerID)
	require.Equal(t, uint64(0), server.RuntimeSnapshot().PrevTransferInSnapshot)
}

func TestServerRuntimeOwnership_restartAndTransferDoNotDuplicateWhenRestartRunsFirst(t *testing.T) {
	// Given
	server := &Server{Common: Common{ID: 52}, UUID: "server-52"}
	InitServer(server)
	lease := server.AttachStateStream(runtimeOwnershipStream{})
	require.True(t, lease.UpdateState(&HostState{NetInTransfer: 100, NetOutTransfer: 200}, time.Unix(10, 0)))
	require.True(t, server.SetTransferSnapshots(40, 80))
	handle := server.RuntimeHandle()
	result, err := handle.ApplyHostReport(&Host{BootTime: 20}, time.Unix(20, 0), func(Transfer) error { return nil })
	require.NoError(t, err)

	// When
	inbound, outbound, deltaIn, deltaOut := server.TransferDeltaAndAdvance()

	// Then
	require.Equal(t, uint64(60), result.Transfer.In)
	require.Equal(t, uint64(120), result.Transfer.Out)
	require.Equal(t, uint64(0), inbound)
	require.Equal(t, uint64(0), outbound)
	require.Equal(t, uint64(0), deltaIn)
	require.Equal(t, uint64(0), deltaOut)
}

func TestServerRuntimeOwnership_failedRestartAllowsHourlyRecordThenRetry(t *testing.T) {
	// Given
	server := &Server{Common: Common{ID: 53}, UUID: "server-53"}
	InitServer(server)
	lease := server.AttachStateStream(runtimeOwnershipStream{})
	require.True(t, lease.UpdateState(&HostState{NetInTransfer: 90, NetOutTransfer: 110}, time.Unix(10, 0)))
	require.True(t, server.SetTransferSnapshots(30, 50))
	handle := server.RuntimeHandle()
	_, err := handle.ApplyHostReport(&Host{BootTime: 20}, time.Unix(20, 0), func(Transfer) error { return context.Canceled })
	require.ErrorIs(t, err, context.Canceled)

	// When
	_, _, hourlyIn, hourlyOut := server.TransferDeltaAndAdvance()
	records := 0
	result, retryErr := handle.ApplyHostReport(&Host{BootTime: 20}, time.Unix(20, 0), func(Transfer) error { records++; return nil })

	// Then
	require.NoError(t, retryErr)
	require.Equal(t, uint64(60), hourlyIn)
	require.Equal(t, uint64(60), hourlyOut)
	require.Equal(t, 1, records)
	require.Equal(t, uint64(0), result.Transfer.In)
	require.Equal(t, uint64(0), result.Transfer.Out)
}

func TestServerRuntimeOwnership_failedTransferWriteDoesNotAdvance(t *testing.T) {
	server := &Server{Common: Common{ID: 54}}
	InitServer(server)
	lease := server.AttachStateStream(runtimeOwnershipStream{})
	require.True(t, lease.UpdateState(&HostState{NetInTransfer: 150, NetOutTransfer: 200}, time.Unix(10, 0)))
	require.True(t, server.SetTransferSnapshots(80, 95))
	hour := time.Unix(60, 0)
	require.ErrorIs(t, server.RecordTransferDelta(hour, func(record Transfer) error {
		require.Equal(t, uint64(54), record.ServerID)
		require.Equal(t, uint64(70), record.In)
		require.Equal(t, uint64(105), record.Out)
		require.Equal(t, hour, record.CreatedAt)
		return context.DeadlineExceeded
	}), context.DeadlineExceeded)
	_, _, in, out := server.TransferSnapshotDelta()
	require.Equal(t, uint64(80), in)
	require.Equal(t, uint64(95), out)
	require.NoError(t, server.RecordTransferDelta(hour, func(record Transfer) error {
		require.Equal(t, uint64(70), record.In)
		require.Equal(t, uint64(105), record.Out)
		return nil
	}))
	require.NoError(t, server.RecordTransferDelta(hour, func(Transfer) error {
		t.Error("the already persisted delta must not be written twice")
		return nil
	}))
}

func TestServerRuntimeOwnership_slowTransferDoesNotBlockUnrelatedNodes(t *testing.T) {
	a := &Server{Common: Common{ID: 1}}
	InitServer(a)
	lease := a.AttachStateStream(runtimeOwnershipStream{})
	reportedAt := time.Unix(100, 0)
	require.True(t, lease.UpdateState(&HostState{NetInTransfer: 150, NetOutTransfer: 250}, reportedAt))
	require.True(t, a.SetTransferSnapshots(100, 200))

	var workers sync.WaitGroup
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer func() {
		unblock()
		workers.Wait()
	}()
	writing := make(chan Transfer, 1)
	written := make(chan error, 1)
	workers.Go(func() {
		written <- a.RecordTransferDelta(reportedAt, func(record Transfer) error {
			writing <- record
			<-release
			return nil
		})
	})
	select {
	case record := <-writing:
		require.Equal(t, Transfer{Common: Common{CreatedAt: reportedAt}, ServerID: 1, In: 50, Out: 50}, record)
	case <-time.After(2 * time.Second):
		t.Fatal("node A did not enter the transfer writer")
	}

	attachStarted, copyStarted := make(chan struct{}), make(chan struct{})
	attached := make(chan StateStreamLease, 1)
	copied := make(chan struct{})
	replacement := &Server{Common: Common{ID: a.ID}}
	workers.Go(func() {
		close(attachStarted)
		attached <- a.AttachStateStream(runtimeOwnershipStream{})
	})
	workers.Go(func() {
		close(copyStarted)
		replacement.CopyFromRunningServer(a)
		close(copied)
	})
	<-attachStarted
	<-copyStarted
	select {
	case <-attached:
		t.Fatal("node A attached a stream while the transfer writer held its lock")
	case <-copied:
		t.Fatal("node A copied its runtime while the transfer writer held its lock")
	case <-time.After(20 * time.Millisecond):
	}

	b, c := &Server{}, &Server{}
	InitServer(b)
	require.Nil(t, c.runtime.Load())
	ready := make(chan struct{}, 2)
	for name, node := range map[string]*Server{"B": b, "C": c} {
		workers.Go(func() {
			newLease := node.AttachStateStream(runtimeOwnershipStream{})
			applied := newLease.UpdateState(&HostState{Uptime: 7}, reportedAt)
			result, err := node.RuntimeHandle().ApplyHostReport(&Host{Version: name}, reportedAt, nil)
			before := node.RuntimeSnapshot()
			current := &Server{}
			current.CopyFromRunningServer(node)
			if !applied || err != nil || !result.Applied || before.Host == nil || before.Host.Version != name || before.State == nil || before.State.Uptime != 7 {
				t.Errorf("node %s did not apply its reports: state=%t host=%+v err=%v snapshot=%+v", name, applied, result, err, before)
			}
			if after := current.RuntimeSnapshot(); !after.LastReportAt.Equal(before.LastReportAt) || after.Host == nil || after.Host.Version != name || after.State == nil || after.State.Uptime != 7 {
				t.Errorf("node %s did not preserve its runtime across copy: %+v", name, after)
			}
			ready <- struct{}{}
		})
	}
	deadline := time.After(500 * time.Millisecond)
	for range 2 {
		select {
		case <-ready:
		case <-deadline:
			t.Fatal("an unrelated node was blocked by node A's pending runtime operations")
		}
	}

	unblock()
	workers.Wait()
	require.NoError(t, <-written)
	currentLease := <-attached
	snapshot := replacement.RuntimeSnapshot()
	require.Equal(t, uint64(150), snapshot.State.NetInTransfer)
	require.Equal(t, uint64(250), snapshot.State.NetOutTransfer)
	require.Equal(t, uint64(150), snapshot.PrevTransferInSnapshot)
	require.Equal(t, uint64(250), snapshot.PrevTransferOutSnapshot)
	require.Equal(t, reportedAt, snapshot.LastActive)
	require.Equal(t, reportedAt, snapshot.LastReportAt)
	require.False(t, lease.Clear())
	require.True(t, replacement.ClearStateStreamIfCurrent(currentLease))
}

func TestServerRuntimeOwnership_clearKeepsLastReportAt(t *testing.T) {
	server := &Server{Common: Common{ID: 101}}
	InitServer(server)
	lease := server.AttachStateStream(runtimeOwnershipStream{})
	reportAt := time.Now()
	require.True(t, lease.UpdateState(&HostState{}, reportAt))

	require.True(t, lease.Clear())
	require.True(t, server.LastActive.IsZero(), "clear must keep the public LastActive field zero")

	snapshot := server.RuntimeSnapshot()
	require.True(t, snapshot.LastActive.IsZero())
	require.Equal(t, reportAt, snapshot.LastReportAt, "clear must retain the private report timestamp")
	require.True(t, (&Rule{Type: "offline", Duration: 3}).Snapshot(nil, server, nil))

	expiredServer := &Server{Common: Common{ID: 105}}
	InitServer(expiredServer)
	expiredLease := expiredServer.AttachStateStream(runtimeOwnershipStream{})
	expiredReportAt := time.Now().Add(-4 * time.Second)
	require.True(t, expiredLease.UpdateState(&HostState{}, expiredReportAt))
	require.True(t, expiredLease.Clear())

	expiredSnapshot := expiredServer.RuntimeSnapshot()
	require.True(t, expiredSnapshot.LastActive.IsZero())
	require.Equal(t, expiredReportAt, expiredSnapshot.LastReportAt)
	require.False(t, (&Rule{Type: "offline", Duration: 3}).Snapshot(nil, expiredServer, nil),
		"a report older than Duration must still fail after the stream is cleared")
}

func TestServerRuntimeOwnership_holderConstructorsSeedLastReportAt(t *testing.T) {
	reportAt := time.Now().Add(-2 * time.Second)

	t.Run("attach stream", func(t *testing.T) {
		server := &Server{Host: &Host{}, State: &HostState{}, LastActive: reportAt}
		lease := server.AttachStateStream(runtimeOwnershipStream{})
		require.True(t, lease.Clear())

		snapshot := server.RuntimeSnapshot()
		require.True(t, snapshot.LastActive.IsZero())
		require.Equal(t, reportAt, snapshot.LastReportAt)
	})

	t.Run("runtime handle", func(t *testing.T) {
		server := &Server{Host: &Host{}, State: &HostState{}, LastActive: reportAt}
		_ = server.RuntimeHandle()
		lease := server.AttachStateStream(runtimeOwnershipStream{})
		require.True(t, lease.Clear())

		snapshot := server.RuntimeSnapshot()
		require.True(t, snapshot.LastActive.IsZero())
		require.Equal(t, reportAt, snapshot.LastReportAt)
	})

	t.Run("copy fallback", func(t *testing.T) {
		old := &Server{Host: &Host{}, State: &HostState{}, LastActive: reportAt}
		replacement := &Server{}
		replacement.CopyFromRunningServer(old)
		lease := replacement.AttachStateStream(runtimeOwnershipStream{})
		require.True(t, lease.Clear())

		snapshot := replacement.RuntimeSnapshot()
		require.True(t, snapshot.LastActive.IsZero())
		require.Equal(t, reportAt, snapshot.LastReportAt)
	})
}

func TestServerRuntimeOwnership_runtimeSnapshotLazilySeedsLastReportAt(t *testing.T) {
	legacyReportAt := time.Now().Add(-2 * time.Second)
	server := &Server{}
	holder := &serverRuntimeHolder{canonical: server, state: &HostState{}, lastActive: legacyReportAt}
	server.runtime.Store(holder)

	snapshot := server.RuntimeSnapshot()
	require.Equal(t, legacyReportAt, snapshot.LastReportAt)

	holder.mu.Lock()
	require.Equal(t, legacyReportAt, holder.lastReportAt)
	holder.mu.Unlock()

	empty := &Server{}
	empty.runtime.Store(&serverRuntimeHolder{canonical: empty, state: &HostState{}})
	before := time.Now()
	emptySnapshot := empty.RuntimeSnapshot()
	require.False(t, emptySnapshot.LastReportAt.IsZero())
	require.False(t, emptySnapshot.LastReportAt.Before(before))

	secondSnapshot := empty.RuntimeSnapshot()
	require.Equal(t, emptySnapshot.LastReportAt, secondSnapshot.LastReportAt,
		"an initialized zero-report holder must not refresh its grace timestamp")
}

func TestServerRuntimeOwnership_reconnectRejectsStaleReportTime(t *testing.T) {
	server := &Server{Common: Common{ID: 102}}
	InitServer(server)
	first := server.AttachStateStream(runtimeOwnershipStream{})
	oldReportAt := time.Now().Add(-4 * time.Second)
	require.True(t, first.UpdateState(&HostState{}, oldReportAt))

	second := server.AttachStateStream(runtimeOwnershipStream{})
	require.False(t, first.UpdateState(&HostState{}, time.Now()))
	require.False(t, first.Clear())
	require.Equal(t, oldReportAt, server.RuntimeSnapshot().LastReportAt)

	freshReportAt := time.Now()
	require.True(t, second.UpdateState(&HostState{}, freshReportAt))
	require.True(t, server.ClearStateStreamIfCurrent(second))
	snapshot := server.RuntimeSnapshot()
	require.True(t, snapshot.LastActive.IsZero())
	require.Equal(t, freshReportAt, snapshot.LastReportAt)
	require.True(t, (&Rule{Type: "offline", Duration: 3}).Snapshot(nil, server, nil))
}

func TestServerRuntimeOwnership_restartKeepsLastReportAt(t *testing.T) {
	server := &Server{Common: Common{ID: 103}}
	InitServer(server)
	lease := server.AttachStateStream(runtimeOwnershipStream{})
	reportAt := time.Now()
	require.True(t, lease.UpdateState(&HostState{}, reportAt))

	result, err := server.RuntimeHandle().ApplyHostReport(&Host{BootTime: 1}, time.Now(), nil)
	require.NoError(t, err)
	require.True(t, result.Restart)

	snapshot := server.RuntimeSnapshot()
	require.True(t, snapshot.LastActive.IsZero())
	require.Equal(t, reportAt, snapshot.LastReportAt)
}

func TestServerRuntimeOwnership_initServerGivesNeverReportedGrace(t *testing.T) {
	before := time.Now()
	server := &Server{Common: Common{ID: 104}}
	InitServer(server)

	snapshot := server.RuntimeSnapshot()
	require.False(t, snapshot.LastReportAt.IsZero())
	require.False(t, snapshot.LastReportAt.Before(before))
	require.True(t, (&Rule{Type: "offline", Duration: 3}).Snapshot(nil, server, nil))
}
