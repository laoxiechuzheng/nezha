package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/nezhahq/nezha/cmd/dashboard/controller"
	"github.com/nezhahq/nezha/cmd/dashboard/rpc"
	"github.com/nezhahq/nezha/model"
	pb "github.com/nezhahq/nezha/proto"
	"github.com/nezhahq/nezha/service/singleton"
)

// Windows' no-cgo SQLite stub cannot assign primary keys. Replace only the
// empty fixture DB in that case. Authentication, registration, the live
// index, stream handlers, real gRPC client and HTTP/2 mux are unchanged.
type allowMuxDB struct {
	sqlite.Dialector
	created atomic.Uint64
}

func (d *allowMuxDB) Initialize(db *gorm.DB) error {
	return db.Callback().Create().Register("fixture:server-id", func(tx *gorm.DB) {
		s := tx.Statement.Dest.(*model.Server)
		s.ID = d.created.Add(1)
		tx.RowsAffected = 1
	})
}

func TestWebAllowlistAgentMux(t *testing.T) {
	// Server registries and RPC hooks are process globals. Use the existing
	// dashboard child harness to keep this fixture isolated under -shuffle.
	if !runDashboardInChild(t) {
		return
	}
	cfg := new(model.Config)
	require.NoError(t, cfg.Read(filepath.Join(t.TempDir(), "config.yaml"), nil))
	const admin = "198.51.100.1"
	policy := model.WebAllowlistConfig{Enabled: true, Entries: []model.WebAllowlistEntry{{CIDR: admin}}}
	_, err := cfg.UpdateWebAllowlist(policy, admin, 0)
	require.NoError(t, err)
	singleton.Conf = &singleton.ConfigClass{Config: cfg}
	stub := new(allowMuxDB)
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil && strings.Contains(err.Error(), "go-sqlite3 requires cgo") {
		db, err = gorm.Open(stub, &gorm.Config{Logger: logger.Discard})
		require.NoError(t, err)
	} else {
		require.NoError(t, err)
		sqlDB, err := db.DB()
		require.NoError(t, err)
		defer sqlDB.Close()
		sqlDB.SetMaxOpenConns(1)
		require.NoError(t, db.AutoMigrate(&model.Server{}, &model.WAF{}, &model.NAT{}))
	}
	singleton.DB = db
	singleton.NATShared = singleton.NewNATClass()
	singleton.ServerShared = singleton.NewServerClass()
	singleton.AgentSecretToUserId = map[string]uint64{cfg.AgentSecretKey: 0}
	lifecycle, err := controller.NewDashboardLifecycle(false)
	require.NoError(t, err)
	grpcServer := rpc.ServeRPC()
	defer grpcServer.Stop()
	mux := newHTTPandGRPCMux(controller.ServeWeb(frontendDist, lifecycle), grpcServer)
	const uuid = "2ea674d8-3836-4d95-80fe-e8b3bab93c79"
	var registered uint64
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 12 {
			if err := singleton.Conf.UpdateSettings(func(save func() error) error {
				cfg.AgentRealIPHeader = "X-Real-IP"
				return save()
			}); err != nil {
				t.Error(err)
			}
			if _, err := cfg.UpdateWebAllowlist(policy, admin, 0); err != nil {
				t.Error(err)
			}
		}
	})
	defer wg.Wait()
	for i, ip := range []string{"203.0.113.55", "203.0.113.99"} {
		t.Run(ip, func(t *testing.T) {
			// Only the transport peer is simulated. The server itself receives real
			// HTTP/1.1 and plaintext HTTP/2 traffic on a single ephemeral listener.
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.RemoteAddr = ip + ":54321"
				mux.ServeHTTP(w, r)
			}))
			srv.Config.Protocols = new(http.Protocols)
			srv.Config.Protocols.SetHTTP1(true)
			srv.Config.Protocols.SetUnencryptedHTTP2(true)
			srv.Start()
			defer srv.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			for _, path := range []string{"/", "/healthz", "/api/v1/setting", "/api/v1/ws/server"} {
				req, err := http.NewRequestWithContext(ctx, "GET", srv.URL+path, nil)
				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/grpc")
				res, err := srv.Client().Do(req)
				require.NoError(t, err)
				res.Body.Close()
				require.Equal(t, 403, res.StatusCode)
			}
			conn, err := grpc.NewClient(srv.Listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
			require.NoError(t, err)
			defer conn.Close()
			client := pb.NewNezhaServiceClient(conn)
			_, err = client.ReportSystemInfo2(ctx, &pb.Host{})
			require.Equal(t, codes.Unauthenticated, status.Code(err))
			ctx = metadata.AppendToOutgoingContext(ctx, "client-secret", cfg.AgentSecretKey, "client-uuid", uuid)
			_, err = client.ReportSystemInfo2(ctx, &pb.Host{Platform: "fixture-" + ip})
			require.NoError(t, err)
			id, ok := singleton.ServerShared.UUIDToID(uuid)
			require.True(t, ok)
			require.NotZero(t, id)
			if i == 0 {
				registered = id
			} else {
				require.Equal(t, registered, id)
			}
			node, ok := singleton.ServerShared.Get(id)
			require.True(t, ok)
			require.Equal(t, "fixture-"+ip, node.RuntimeSnapshot().Host.Platform)
			// Empty Agent report must resolve to the current transport peer, not
			// the dashboard Web caller or the previous connection's address.
			_, err = client.ReportGeoIP(ctx, &pb.GeoIP{})
			require.NoError(t, err)
			_, previous, changed, err := singleton.ServerShared.AcceptGeoIPReport(id, model.GeoIP{IP: model.IP{IPv4Addr: ip}})
			require.NoError(t, err)
			require.False(t, changed)
			require.Equal(t, ip, previous.IP.IPv4Addr)
			states, err := client.ReportSystemState(ctx)
			require.NoError(t, err)
			require.NoError(t, states.Send(&pb.State{Cpu: float64(41 + i)}))
			receipt, err := states.Recv()
			require.NoError(t, err)
			require.True(t, receipt.GetProced())
			require.Equal(t, float64(41+i), node.RuntimeSnapshot().State.CPU)
			tasks, err := client.RequestTask(ctx)
			require.NoError(t, err)
			require.Eventually(t, func() bool { return node.GetTaskStream() != nil }, 5*time.Second, 10*time.Millisecond)
			require.NoError(t, node.SendTask(&pb.Task{Id: uint64(i + 1), Type: model.TaskTypeKeepalive}))
			task, err := tasks.Recv()
			require.NoError(t, err)
			require.Equal(t, uint64(i+1), task.GetId())
			require.Equal(t, uint64(model.TaskTypeKeepalive), task.GetType())
			cancel()
			require.Eventually(t, func() bool { return node.GetTaskStream() == nil }, 5*time.Second, 10*time.Millisecond)
		})
	}
	if db.Dialector == stub {
		require.Equal(t, uint64(1), stub.created.Load())
	} else {
		var count int64
		require.NoError(t, db.Model(&model.Server{}).Where("uuid = ?", uuid).Count(&count).Error)
		require.Equal(t, int64(1), count)
	}
}
