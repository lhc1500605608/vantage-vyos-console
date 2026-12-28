package ipc

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

type Handler func(ctx context.Context, peer Peer, request Request) Response

type Server struct {
	AllowedUIDs map[uint32]bool
	PeerOf      func(net.Conn) (Peer, error)
	Handler     Handler
	ReadIdle    time.Duration
	WriteLimit  time.Duration
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	if s.Handler == nil {
		return errors.New("ipc handler is required")
	}
	if s.PeerOf == nil {
		s.PeerOf = PeerCredentials
	}
	if s.ReadIdle <= 0 {
		s.ReadIdle = DefaultReadIdle
	}
	if s.WriteLimit <= 0 {
		s.WriteLimit = DefaultWrite
	}
	var wg sync.WaitGroup
	var connsMu sync.Mutex
	conns := map[net.Conn]bool{}
	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
			connsMu.Lock()
			for conn := range conns {
				_ = conn.Close()
			}
			connsMu.Unlock()
		case <-stop:
		}
	}()
	defer close(stop)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Temporary() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			wg.Wait()
			return err
		}
		connsMu.Lock()
		conns[conn] = true
		connsMu.Unlock()
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() {
				connsMu.Lock()
				delete(conns, c)
				connsMu.Unlock()
				_ = c.Close()
			}()
			s.serveConn(ctx, c)
		}(conn)
	}
}

func (s *Server) write(conn net.Conn, response Response) bool {
	line, err := EncodeLine(response)
	if err != nil {
		fallback, _ := EncodeLine(ErrorResponse("INTERNAL", "response encoding failed"))
		_ = conn.SetWriteDeadline(time.Now().Add(s.WriteLimit))
		_, _ = conn.Write(fallback)
		return false
	}
	_ = conn.SetWriteDeadline(time.Now().Add(s.WriteLimit))
	if _, err := conn.Write(line); err != nil {
		return false
	}
	return true
}

func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	peer, err := s.PeerOf(conn)
	if err != nil {
		s.write(conn, ErrorResponse("PEER_UNVERIFIED", "peer credentials could not be verified"))
		return
	}
	if s.AllowedUIDs != nil && !s.AllowedUIDs[peer.UID] {
		s.write(conn, ErrorResponse("FORBIDDEN", "peer uid is not authorized for this socket"))
		return
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), MaxLineBytes)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(s.ReadIdle))
		if !scanner.Scan() {
			err := scanner.Err()
			if errors.Is(err, bufio.ErrTooLong) {
				s.write(conn, ErrorResponse("LINE_TOO_LONG", "request line exceeds 1 MiB limit"))
			} else if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				var netErr net.Error
				if !errors.As(err, &netErr) || !netErr.Timeout() {
					s.write(conn, ErrorResponse("READ_FAILED", "request read failed"))
				}
			}
			return
		}
		request, err := DecodeRequest(scanner.Bytes())
		if err != nil {
			if !s.write(conn, ErrorResponse("INVALID_REQUEST", err.Error())) {
				return
			}
			continue
		}
		response := s.Handler(ctx, peer, request)
		if !s.write(conn, response) {
			return
		}
	}
}
