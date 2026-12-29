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

// NewModule builds the alert service from srv.Config.Alerts and srv.Store,
// mounts GET /api/alerts/status, POST /api/alerts/test and POST /api/alerts/check,
// then starts the background worker bound to ctx. When no webhook is configured
// the worker exits immediately (disabled channel, no polling).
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
	svc, err := NewService(srv.Config.Alerts, srv.Store.DB(), Options{})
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
	if !s.cfg.Configured() {
		return
	}
	s.workerRunning.Store(true)
	defer s.workerRunning.Store(false)
	defer s.client.CloseIdleConnections()
	deliverTicker := time.NewTicker(time.Second)
	defer deliverTicker.Stop()
	checkTicker := time.NewTicker(time.Duration(s.cfg.IntervalSeconds) * time.Second)
	defer checkTicker.Stop()

	if _, err := s.CheckNow(ctx); err != nil && ctx.Err() == nil {
		log.Printf("alerts: initial check failed: %v", err)
	}
	if _, err := s.ProcessDue(ctx); err != nil && ctx.Err() == nil {
		log.Printf("alerts: delivery pass failed: %v", err)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-deliverTicker.C:
			if _, err := s.ProcessDue(ctx); err != nil && ctx.Err() == nil {
				log.Printf("alerts: delivery pass failed: %v", err)
			}
		case <-checkTicker.C:
			if _, err := s.CheckNow(ctx); err != nil && ctx.Err() == nil {
				log.Printf("alerts: check failed: %v", err)
			}
			if _, err := s.ProcessDue(ctx); err != nil && ctx.Err() == nil {
				log.Printf("alerts: delivery pass failed: %v", err)
			}
		}
	}
}
