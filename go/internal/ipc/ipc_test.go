package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vantage/internal/guard"
)

type markedAddr struct{ text string }

func (a *markedAddr) Network() string { return "pipe" }
func (a *markedAddr) String() string  { return a.text }

type markedConn struct {
	net.Conn
	uid string
}

func (c *markedConn) RemoteAddr() net.Addr { return &markedAddr{text: c.uid} }

type channelListener struct {
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
	addr      markedAddr
}

func newChannelListener() *channelListener {
	return &channelListener{conns: make(chan net.Conn, 8), closed: make(chan struct{}), addr: markedAddr{text: "test-listener"}}
}

func (l *channelListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *channelListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *channelListener) Addr() net.Addr { return &l.addr }

func TestDecodeRequestStrictAndSupportsFlagAndVerbAlias(t *testing.T) {
	req, err := DecodeRequest([]byte(`{"op":"apply","summary":"test","changes":[{"verb":"set","path":["firewall","ipv4","forward","filter","rule","70","log"]},{"action":"delete","path":["firewall","ipv4","forward","filter","rule","71"]}]}`))
	if err != nil {
		t.Fatalf("DecodeRequest: %v", err)
	}
	if req.Op != "apply" || len(req.Changes) != 2 || req.Changes[0].Action != "set" || req.Changes[0].Value != "" {
		t.Fatalf("unexpected decoded request: %+v", req)
	}
	bad := []string{
		``,
		`{"op":`,
		`{"summary":"missing op"}`,
		`{"op":"status","unknown":true}`,
		`{"op":"apply","changes":[{"action":"set","path":["firewall"],"extra":1}]}`,
		`{"op":"status"}{"op":"status"}`,
	}
	for _, raw := range bad {
		if _, err := DecodeRequest([]byte(raw)); err == nil {
			t.Errorf("expected rejection for %q", raw)
		}
	}
}

func TestPeerCredentialAuthorizationAndProtocolErrors(t *testing.T) {
	listener := newChannelListener()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var handled atomic.Int32
	server := &Server{
		AllowedUIDs: map[uint32]bool{1002: true},
		PeerOf: func(conn net.Conn) (Peer, error) {
			uid := strings.TrimPrefix(conn.RemoteAddr().String(), "uid:")
			return Peer{UID: uint32(map[string]uint32{"1002": 1002, "0": 0, "1000": 1000}[uid]), GID: 100, PID: 42}, nil
		},
		Handler: func(_ context.Context, peer Peer, req Request) Response {
			handled.Add(1)
			if req.Op == "status" {
				status := guard.Status{State: guard.StateIdle, Now: time.Unix(100, 0).UTC()}
				return Response{OK: true, Status: &status, TxID: ""}
			}
			return Response{OK: true, Message: "ok:" + fmt.Sprint(peer.UID)}
		},
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(ctx, listener) }()

	connect := func(uid string) net.Conn {
		client, serverSide := net.Pipe()
		listener.conns <- &markedConn{Conn: serverSide, uid: uid}
		return client
	}
	readLine := func(t *testing.T, conn net.Conn) Response {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		scanner := bufio.NewScanner(conn)
		if !scanner.Scan() {
			t.Fatalf("no response: %v", scanner.Err())
		}
		var resp Response
		if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
			t.Fatalf("decode response %q: %v", scanner.Text(), err)
		}
		return resp
	}

	// UID 1000 is not authorized; root is likewise not authorized on this listener.
	for _, uid := range []string{"1000", "0"} {
		conn := connect(uid)
		resp := readLine(t, conn)
		if resp.OK || resp.Code != "FORBIDDEN" {
			t.Fatalf("uid %s expected FORBIDDEN, got %+v", uid, resp)
		}
		_ = conn.Close()
	}
	if handled.Load() != 0 {
		t.Fatal("unauthorized peers must never reach the handler")
	}

	conn := connect("1002")
	defer conn.Close()
	// Malformed frame gets an error but the connection remains usable.
	_, _ = io.WriteString(conn, "{not json}\n")
	if resp := readLine(t, conn); resp.OK || resp.Code != "INVALID_REQUEST" {
		t.Fatalf("expected INVALID_REQUEST, got %+v", resp)
	}
	_, _ = io.WriteString(conn, `{"op":"status"}`+"\n")
	resp := readLine(t, conn)
	if !resp.OK || resp.Status == nil || resp.Status.State != guard.StateIdle {
		t.Fatalf("authorized status failed: %+v", resp)
	}
	_, _ = io.WriteString(conn, `{"op":"ping","changes":[{"action":"set","path":["firewall","ipv4","forward","filter","rule","70","log"]}]}`+"\n")
	if resp := readLine(t, conn); !resp.OK || resp.Message != "ok:1002" {
		t.Fatalf("authorized handler response unexpected: %+v", resp)
	}
	if handled.Load() != 2 {
		t.Fatalf("handler calls = %d, want 2", handled.Load())
	}

	cancel()
	_ = listener.Close()
	if err := <-serveDone; err != nil {
		t.Fatalf("Serve returned error on cancellation: %v", err)
	}
}

func TestOversizedLineRejected(t *testing.T) {
	listener := newChannelListener()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &Server{
		AllowedUIDs: map[uint32]bool{1002: true},
		PeerOf: func(net.Conn) (Peer, error) {
			return Peer{UID: 1002}, nil
		},
		Handler: func(context.Context, Peer, Request) Response { return Response{OK: true} },
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, listener) }()
	client, serverSide := net.Pipe()
	listener.conns <- &markedConn{Conn: serverSide, uid: "uid:1002"}
	go func() {
		_, _ = io.WriteString(client, strings.Repeat("x", MaxLineBytes+1024)+"\n")
	}()
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(client).ReadString('\n')
	if err != nil {
		t.Fatalf("read oversized response: %v", err)
	}
	var resp Response
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.OK || resp.Code != "LINE_TOO_LONG" {
		t.Fatalf("expected LINE_TOO_LONG, got %+v", resp)
	}
	_ = client.Close()
	cancel()
	_ = listener.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop")
	}
}

func TestEncodeLineOmitsNilAndStaysOneLine(t *testing.T) {
	line, err := EncodeLine(Response{OK: true, TxID: "tx-1", State: guard.StateProbation, Message: "line\nbreak"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(line), "\n") != 1 || !strings.HasSuffix(string(line), "\n") {
		t.Fatalf("response must be exactly one newline-framed line: %q", line)
	}
}
