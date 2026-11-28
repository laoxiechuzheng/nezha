package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/service/singleton"
)

// mcpAuditWrite 异步写一条 MCP 审计日志，不阻塞请求。
// argsBytes 只记录全文哈希，不保留可能含凭据或文件内容的明文片段。
func mcpAuditWrite(entry model.MCPAuditLog, argsBytes []byte) {
	if len(argsBytes) > 0 {
		sum := sha256.Sum256(argsBytes)
		entry.ArgsHash = hex.EncodeToString(sum[:])
	}
	persistMCPAudit(entry, mcpAuditSync)
}

// mcpAuditWriteSync 保留文件传输成功路径的同步审计，与异步路径共用错误归类。
func mcpAuditWriteSync(entry model.MCPAuditLog) {
	persistMCPAudit(entry, true)
}

func persistMCPAudit(entry model.MCPAuditLog, synchronous bool) {
	entry.ArgsPeek = ""
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now()
	}
	db := singleton.DB
	if db == nil {
		return
	}

	mcpAuditMu.Lock()
	if mcpAuditInFlight == 0 {
		mcpAuditDone = make(chan struct{})
	}
	mcpAuditInFlight++
	mcpAuditMu.Unlock()

	write := func() {
		defer func() {
			mcpAuditMu.Lock()
			mcpAuditInFlight--
			if mcpAuditInFlight == 0 {
				close(mcpAuditDone)
				mcpAuditDone = nil
			}
			mcpAuditMu.Unlock()
		}()
		if err := db.Create(&entry).Error; err != nil {
			recordMCPAuditFailure(fmt.Errorf("mcp audit write failed: %w", err))
		}
	}
	if synchronous {
		write()
	} else {
		go write()
	}
}

func recordMCPAuditFailure(err error) {
	mcpAuditMu.Lock()
	if singleton.IsDashboardShuttingDown() {
		if mcpAuditShutdownErr == nil {
			mcpAuditShutdownErr = err
		}
	} else {
		mcpAuditHistoricalCount++
		if mcpAuditHistoricalErr == nil {
			mcpAuditHistoricalErr = err
		}
	}
	mcpAuditMu.Unlock()
	log.Printf("NEZHA>> %v", err)
}

// ShutdownMCPAudit 排空已准入的审计写入；drained 表示所有在途写入均已结束，
// err 表示等待超时或关停期发生的审计落盘错误。ctx 到期只停止等待，不取消写入。
// 必须在 HTTP handler 全部退出后调用。
func ShutdownMCPAudit(ctx context.Context) (drained bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	mcpAuditMu.Lock()
	done := mcpAuditDone
	mcpAuditMu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			select {
			case <-done:
			default:
				return false, ctx.Err()
			}
		}
	}
	mcpAuditMu.Lock()
	count, historical, shutdownErr := mcpAuditHistoricalCount, mcpAuditHistoricalErr, mcpAuditShutdownErr
	mcpAuditMu.Unlock()
	if historical != nil {
		log.Printf("NEZHA>> Warning: %d historical MCP audit write failures before shutdown; first: %v", count, historical)
	}
	return true, shutdownErr
}

// ResetMCPAuditStateForTest 在测试已排空写入后清除该测试的审计错误记录。
func ResetMCPAuditStateForTest() {
	mcpAuditMu.Lock()
	defer mcpAuditMu.Unlock()
	mcpAuditHistoricalCount = 0
	mcpAuditHistoricalErr = nil
	mcpAuditShutdownErr = nil
}

var (
	mcpAuditMu              sync.Mutex
	mcpAuditInFlight        int
	mcpAuditDone            chan struct{}
	mcpAuditHistoricalCount uint64
	mcpAuditHistoricalErr   error
	mcpAuditShutdownErr     error

	// mcpAuditSync 仅供测试切换为同步写入，生产保持 false。
	mcpAuditSync = false
)
