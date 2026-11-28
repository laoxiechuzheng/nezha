package singleton

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/robfig/cron/v3"
	"github.com/stretchr/testify/require"

	"github.com/nezhahq/nezha/model"
	pb "github.com/nezhahq/nezha/proto"
)

const lifecycleTestTimeout = time.Second

func TestCronClassClose_waitsForRunningJobs(t *testing.T) {
	// Given
	started := make(chan struct{})
	release := make(chan struct{})
	events := make(chan string, 9)
	cronClass := &CronClass{Cron: cron.New(cron.WithSeconds())}
	_, err := cronClass.AddFunc("@every 1ns", func() {
		defer func() { events <- "job" }()
		close(started)
		<-release
	})
	require.NoError(t, err)
	cronClass.Start()
	<-started

	// When
	closed := make(chan struct{})
	for range 8 {
		go func() {
			cronClass.Close()
			events <- "close"
			closed <- struct{}{}
		}()
	}

	// Then
	close(release)
	firstEvent := awaitCronLifecycleEvent(t, events, "cron lifecycle did not complete")
	if firstEvent != "job" {
		t.Fatalf("Close returned before the running cron job returned: first event=%q", firstEvent)
	}
	for range 8 {
		awaitCronLifecycleSignal(t, closed, "concurrent Close call did not return")
	}
	for range 8 {
		if event := awaitCronLifecycleEvent(t, events, "concurrent Close call did not complete"); event != "close" {
			t.Fatalf("unexpected cron lifecycle event: %q", event)
		}
	}
}

func TestCronClassShutdownKeepsRunningJobAfterDeadline(t *testing.T) {
	cronClass := &CronClass{Cron: cron.New(cron.WithSeconds())}
	started, release, persisted := make(chan struct{}), make(chan struct{}), make(chan struct{})
	finish := sync.OnceFunc(func() { close(release) })
	defer cronClass.Close()
	defer finish()
	job := sync.OnceFunc(func() {
		close(started)
		<-release
		close(persisted)
	})
	_, err := cronClass.AddFunc("@every 1s", job)
	require.NoError(t, err)
	cronClass.Start()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("scheduled write did not start")
	}
	schedulingStopped := make(chan struct{})
	go func() {
		cronClass.StopScheduling()
		close(schedulingStopped)
	}()
	awaitCronLifecycleSignal(t, schedulingStopped, "stopping scheduling must not wait for the running job")
	entries := cronClass.Entries()
	require.Len(t, entries, 1)
	require.True(t, entries[0].Next.After(entries[0].Prev), "scheduler did not advance past the admitted job")
	// 下一次到期后仍不推进条目；StopScheduling 已停止 tick，而不是稍后才排队停止。
	<-time.After(time.Until(entries[0].Next) + 30*time.Millisecond)
	require.Equal(t, entries[0].Prev, cronClass.Entries()[0].Prev)

	short, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, cronClass.Shutdown(short), context.DeadlineExceeded)
	select {
	case <-persisted:
		t.Fatal("blocked write unexpectedly completed")
	default:
	}
	finish()
	ctx, cancelWait := context.WithTimeout(t.Context(), time.Second)
	defer cancelWait()
	require.NoError(t, cronClass.Shutdown(ctx))
	select {
	case <-persisted:
	default:
		t.Fatal("shutdown returned before existing write")
	}
}

func TestCronClassClose_isIdempotentAndNilSafe(t *testing.T) {
	cronClass := &CronClass{Cron: cron.New(cron.WithSeconds())}
	cronClass.Start()

	closed := make(chan struct{})
	for range 8 {
		go func() {
			cronClass.Close()
			closed <- struct{}{}
		}()
	}
	for range 8 {
		awaitCronLifecycleSignal(t, closed, "concurrent Close call did not return")
	}
	cronClass.Close()
	var nilCronClass *CronClass
	nilCronClass.Close()
	(&CronClass{}).Close()
}

type cronLifecycleTaskStream struct {
	pb.NezhaService_RequestTaskServer
	enter   chan<- struct{}
	release <-chan struct{}
}

func (s *cronLifecycleTaskStream) Send(*pb.Task) error {
	s.enter <- struct{}{}
	if s.release != nil {
		<-s.release
	}
	return nil
}

func TestCronClassShutdownDrainsAdmittedTriggersAndRejectsNewOnes(t *testing.T) {
	for _, stopLocally := range []bool{false, true} {
		name := "global cutoff before local stop"
		if stopLocally {
			name = "local stop"
		}
		t.Run(name, func(t *testing.T) {
			ResetDashboardShutdownForTest()
			defer ResetDashboardShutdownForTest()
			before, after := make(chan struct{}, 1), make(chan struct{}, 1)
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			cronTask := &model.Cron{Common: model.Common{ID: 10, UserID: 100}, Cover: model.CronCoverAlertTrigger}
			scheduler := &CronClass{class: class[uint64, *model.Cron]{list: map[uint64]*model.Cron{cronTask.ID: cronTask}}}
			s1 := &model.Server{Common: model.Common{ID: 1, UserID: 100}}
			s1.SetTaskStream(&cronLifecycleTaskStream{enter: before, release: release})
			s2 := &model.Server{Common: model.Common{ID: 2, UserID: 100}}
			s2.SetTaskStream(&cronLifecycleTaskStream{enter: after})
			prevServers, prevCron := ServerShared, CronShared
			ServerShared = &ServerClass{class: class[uint64, *model.Server]{list: map[uint64]*model.Server{1: s1, 2: s2}}}
			CronShared = scheduler
			defer func() {
				unblock()
				scheduler.Close()
				ServerShared, CronShared = prevServers, prevCron
			}()

			scheduler.SendTriggerTasks([]uint64{cronTask.ID}, s1.ID, s1.GetUserID())
			awaitCronLifecycleSignal(t, before, "trigger did not reach local dispatch")
			if stopLocally {
				scheduler.StopScheduling()
			} else {
				BeginDashboardShutdown()
			}
			scheduler.SendTriggerTasks([]uint64{cronTask.ID}, s2.ID, s2.GetUserID())

			short, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			require.ErrorIs(t, scheduler.Shutdown(short), context.DeadlineExceeded)
			unblock()
			ctx, cancelWait := context.WithTimeout(t.Context(), lifecycleTestTimeout)
			defer cancelWait()
			require.NoError(t, scheduler.Shutdown(ctx), "local dispatch must finish without an Agent result")
			require.Empty(t, after, "shutdown must not admit a new trigger")
		})
	}
}

func TestCronPeriodicJobReachingDispatchAfterGlobalCutoff(t *testing.T) {
	ResetDashboardShutdownForTest()
	defer ResetDashboardShutdownForTest()
	entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	scheduler := &CronClass{Cron: cron.New(cron.WithSeconds())}
	before, after := make(chan struct{}, 1), make(chan struct{}, 1)
	blocked := make(chan struct{})
	finishSend := sync.OnceFunc(func() { close(blocked) })
	first := &model.Server{Common: model.Common{ID: 1, UserID: 100}}
	first.SetTaskStream(&cronLifecycleTaskStream{enter: before, release: blocked})
	second := &model.Server{Common: model.Common{ID: 2, UserID: 100}}
	second.SetTaskStream(&cronLifecycleTaskStream{enter: after})
	// 本轮的第二个目标离线；未获准入连通知分支也不能到达。
	offline := &model.Server{Common: model.Common{ID: 3, UserID: 100}}
	prevServers, prevCron := ServerShared, CronShared
	ServerShared = &ServerClass{class: class[uint64, *model.Server]{list: map[uint64]*model.Server{1: first, 2: second, 3: offline}}}
	CronShared = scheduler
	defer func() {
		unblock()
		finishSend()
		scheduler.Close()
		ServerShared, CronShared = prevServers, prevCron
	}()

	admitted := &model.Cron{Common: model.Common{ID: 10, UserID: 100}, Cover: model.CronCoverIgnoreAll, Servers: []uint64{1}}
	manualDone := make(chan error, 1)
	go func() { manualDone <- ManualTrigger(admitted) }()
	awaitCronLifecycleSignal(t, before, "manual cron did not reach the admitted local send")

	late := &model.Cron{Common: model.Common{ID: 11, UserID: 100}, Cover: model.CronCoverIgnoreAll, Servers: []uint64{2, 3}}
	periodic := scheduler.CronTrigger(late)
	_, err := scheduler.AddFunc("@every 1s", sync.OnceFunc(func() {
		defer close(returned)
		close(entered)
		<-release // robfig 已唤醒 job，还没进入应用派发。
		periodic()
	}))
	require.NoError(t, err)
	scheduler.Start()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("robfig did not start the scheduled job")
	}
	BeginDashboardShutdown()
	require.True(t, scheduler.IsStopping())
	unblock() // 故意不调用 StopScheduling：只靠全局分界拒绝这个 tick。
	awaitCronLifecycleSignal(t, returned, "late periodic job did not return")
	require.Empty(t, after, "late periodic job reached the Agent stream")
	require.ErrorIs(t, ManualTrigger(late), ErrCronStopping)
	require.ErrorIs(t, scheduler.Shutdown(contextWithCanceledParent(t)), context.Canceled, "shutdown must still wait for the already-admitted manual send")
	finishSend()
	ctx, cancel := context.WithTimeout(t.Context(), lifecycleTestTimeout)
	defer cancel()
	require.NoError(t, scheduler.Shutdown(ctx))
	require.NoError(t, <-manualDone)
}

func awaitCronLifecycleSignal(t *testing.T, signal <-chan struct{}, message string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), lifecycleTestTimeout)
	defer cancel()
	select {
	case <-signal:
	case <-ctx.Done():
		t.Fatal(message)
	}
}

func awaitCronLifecycleEvent(t *testing.T, events <-chan string, message string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), lifecycleTestTimeout)
	defer cancel()
	select {
	case event := <-events:
		return event
	case <-ctx.Done():
		t.Fatal(message)
		return ""
	}
}
