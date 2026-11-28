package rpc

import (
	"context"
	"errors"
	"io"
	"time"
)

type ioStreamDetach struct {
	endpoints []io.ReadWriteCloser
}

func detachStreamLocked(streamID string, retainedStream *ioStreamContext, streams map[string]*ioStreamContext) (ioStreamDetach, bool) {
	current, live := streams[streamID]
	if !live || current != retainedStream {
		return ioStreamDetach{}, false
	}
	retainedStream.revoke()
	endpoints := make([]io.ReadWriteCloser, 0, 2)
	if retainedStream.userIo != nil {
		endpoints = append(endpoints, retainedStream.userIo)
	}
	if retainedStream.agentIo != nil {
		endpoints = append(endpoints, retainedStream.agentIo)
	}
	delete(streams, streamID)
	return ioStreamDetach{endpoints: endpoints}, true
}

func (s *NezhaHandler) detachExactStream(streamID string, retainedStream *ioStreamContext) error {
	s.ioStreamMutex.Lock()
	detached, ok := detachStreamLocked(streamID, retainedStream, s.ioStreams)
	if !ok {
		s.ioStreamMutex.Unlock()
		return nil
	}
	s.publishIOStreamStateChangeLocked()
	s.ioStreamMutex.Unlock()

	return detached.close()
}

func (d ioStreamDetach) close() error {
	var err error
	for _, endpoint := range d.endpoints {
		err = errors.Join(err, endpoint.Close())
	}
	return err
}

func (s *NezhaHandler) detachStreamsLocked(shouldDetach func(*ioStreamContext) bool) []ioStreamDetach {
	var detached []ioStreamDetach
	for streamID, stream := range s.ioStreams {
		if !shouldDetach(stream) {
			continue
		}
		item, ok := detachStreamLocked(streamID, stream, s.ioStreams)
		if ok {
			detached = append(detached, item)
		}
	}
	if len(detached) > 0 {
		s.publishIOStreamStateChangeLocked()
	}
	return detached
}

func closeDetachedIOStreams(detached []ioStreamDetach) error {
	var err error
	for _, item := range detached {
		// 先发布摘除，再关闭端点，允许 Close 回调重入。
		err = errors.Join(err, item.close())
	}
	return err
}

func (s *NezhaHandler) detachStreams(shouldDetach func(*ioStreamContext) bool) (int, error) {
	s.ioStreamMutex.Lock()
	detached := s.detachStreamsLocked(shouldDetach)
	s.ioStreamMutex.Unlock()
	return len(detached), closeDetachedIOStreams(detached)
}

// ShutdownIOStreams 只由进程退出协调器调用。一次封闭注册并摘除既有流，
// 不分用途扫多次；否则在扫描过的用途下仍可能注册新流。
func (s *NezhaHandler) ShutdownIOStreams() error {
	return s.ioStreamShutdown()
}

func (s *NezhaHandler) shutdownIOStreams() error {
	s.ioStreamMutex.Lock()
	s.ioStreamStopping = true
	s.clearAgentCompatCapabilitiesLocked()
	detached := s.detachStreamsLocked(func(*ioStreamContext) bool { return true })
	s.ioStreamMutex.Unlock()
	return closeDetachedIOStreams(detached)
}

func (s *NezhaHandler) CloseStream(streamID string) error {
	_, err := s.detachStreams(func(stream *ioStreamContext) bool {
		return stream != nil && streamID != "" && stream == s.ioStreams[streamID]
	})
	return err
}

func (s *NezhaHandler) WaitForAgent(ctx context.Context, streamID string, timeout time.Duration) (io.ReadWriteCloser, bool) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		s.ioStreamMutex.RLock()
		stream, ok := s.ioStreams[streamID]
		if ok && ctx.Err() == nil && stream.agentIo != nil {
			agentIo := stream.agentIo
			s.ioStreamMutex.RUnlock()
			return agentIo, true
		}
		if !ok {
			s.ioStreamMutex.RUnlock()
			return nil, false
		}
		revokedCh := stream.revokedCh
		agentIoConnectCh := stream.agentIoConnectCh
		stream.waitStartedOnce.Do(func() { close(stream.waitStartedCh) })
		s.ioStreamMutex.RUnlock()
		select {
		case <-ctx.Done():
			return nil, false
		case <-deadline.C:
			return nil, false
		case <-revokedCh:
			return nil, false
		case <-agentIoConnectCh:
		}
	}
}

func (s *NezhaHandler) RevokeStreamsForServer(serverID uint64) {
	if serverID == 0 {
		return
	}
	_, _ = s.detachStreams(func(stream *ioStreamContext) bool { return stream.targetServerID == serverID })
}

func (s *NezhaHandler) RevokeStreamsForPurpose(purpose StreamPurpose) int {
	revoked, _ := s.detachStreams(func(stream *ioStreamContext) bool { return stream.purpose == purpose })
	return revoked
}
