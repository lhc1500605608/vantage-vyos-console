package alerts

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"vantage/internal/httpapi"
)

// Module owns the worker goroutine lifecycle. Close cancels the worker and
// waits for it to exit, so no goroutine outlives the HTTP server.
type Module struct {
	svc    *Service
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

// NewModule builds the alert service from srv.Config.Alerts, srv.Store and
// srv.Config.VantageDataKey, mounts the admin alert endpoints (status, test,
// check and webhook channel CRUD/test), then starts the background worker bound
// to ctx. The worker stays alive so channels added at runtime are picked up
// within about a second; workerRunning stays false (no sampling or delivery)
// while no channel is configured or enabled.
func NewModule(ctx context.Context, srv *httpapi.Server) (*Module, error) {
	if srv == nil {
		return nil, errors.New("alerts: nil httpapi server")
	}
	if srv.Config == nil {
		return nil, errors.New("alerts: httpapi server has no config")
	}
	if srv.Store == nil {
		return nil, errors.New("alerts: httpapi server has no store")
	}
	svc, err := NewService(srv.Config.Alerts, srv.Store.DB(), Options{DataKey: srv.Config.VantageDataKey})
	if err != nil {
		return nil, err
	}
	if err := RegisterRoutes(srv, svc); err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	module := &Module{svc: svc, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(module.done)
		svc.runWorker(runCtx)
	}()
	return module, nil
}

// Register is the integration alias used by the API entrypoint.
func Register(srv *httpapi.Server) (*Module, error) { return NewModule(context.Background(), srv) }

// Service exposes the underlying service (useful for tests).
func (m *Module) Service() *Service { return m.svc }

// Close stops the worker and waits until it has exited. It is idempotent.
func (m *Module) Close() {
	if m == nil {
		return
	}
	m.once.Do(func() {
		m.cancel()
		<-m.done
	})
}

func (s *Service) runWorker(ctx context.Context) {
	defer s.client.CloseIdleConnections()
	deliverTicker := time.NewTicker(time.Second)
	defer deliverTicker.Stop()
	checkTicker := time.NewTicker(time.Duration(s.cfg.IntervalSeconds) * time.Second)
	defer checkTicker.Stop()

	pass := func(kind string, check bool) {
		if check {
			if _, err := s.CheckNow(ctx); err != nil && ctx.Err() == nil {
				log.Printf("alerts: %s check failed: %v", kind, err)
			}
		}
		if _, err := s.ProcessDue(ctx); err != nil && ctx.Err() == nil {
			log.Printf("alerts: delivery pass failed: %v", err)
		}
	}

	active := false
	for {
		available := s.deliveryAvailable(ctx)
		if available && !active {
			// Startup with a channel, or the first channel was enabled at runtime.
			active = true
			s.workerRunning.Store(true)
			pass("initial", true)
		} else if !available && active {
			active = false
			s.workerRunning.Store(false)
		}
		select {
		case <-ctx.Done():
			s.workerRunning.Store(false)
			return
		case <-deliverTicker.C:
			if s.deliveryAvailable(ctx) {
				pass("delivery", false)
			}
		case <-checkTicker.C:
			if s.deliveryAvailable(ctx) {
				pass("periodic", true)
			}
		}
	}
}
