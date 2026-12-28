package main

import (
	"context"
	"os"
	"time"
)

type keyKind int

const (
	keyChar keyKind = iota
	keyEnter
	keyEsc
	keyUp
	keyDown
	keyBackspace
	keyCtrlC
)

type keyEvent struct {
	kind keyKind
	ch   byte
}

func emitKey(ctx context.Context, out chan<- keyEvent, event keyEvent) bool {
	select {
	case out <- event:
		return true
	case <-ctx.Done():
		return false
	}
}

func mapPrintableByte(b byte) keyEvent {
	switch b {
	case 3:
		return keyEvent{kind: keyCtrlC}
	case 10, 13:
		return keyEvent{kind: keyEnter}
	case 8, 127:
		return keyEvent{kind: keyBackspace}
	default:
		return keyEvent{kind: keyChar, ch: b}
	}
}

// readKeyEvents decodes raw terminal bytes, including vt100/xterm cursor key
// escape sequences. A lone ESC is distinguished from a sequence by a short
// inter-byte timeout.
func readKeyEvents(ctx context.Context) <-chan keyEvent {
	bytesCh := make(chan byte, 256)
	go func() {
		buf := make([]byte, 64)
		for {
			n, err := os.Stdin.Read(buf)
			for i := 0; i < n; i++ {
				select {
				case bytesCh <- buf[i]:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	out := make(chan keyEvent, 64)
	go func() {
		defer close(out)
		for {
			var b byte
			select {
			case <-ctx.Done():
				return
			case next, ok := <-bytesCh:
				if !ok {
					return
				}
				b = next
			}
			if b != 27 {
				if !emitKey(ctx, out, mapPrintableByte(b)) {
					return
				}
				continue
			}
			// ESC: wait briefly for '[' (CSI) or 'O' (application cursor mode).
			select {
			case <-ctx.Done():
				return
			case next, ok := <-bytesCh:
				if !ok {
					emitKey(ctx, out, keyEvent{kind: keyEsc})
					return
				}
				if next != '[' && next != 'O' {
					if !emitKey(ctx, out, keyEvent{kind: keyEsc}) {
						return
					}
					if !emitKey(ctx, out, mapPrintableByte(next)) {
						return
					}
					continue
				}
				seq := []byte{next}
				for len(seq) < 9 {
					select {
					case <-ctx.Done():
						return
					case last, ok := <-bytesCh:
						if !ok {
							break
						}
						seq = append(seq, last)
						if (last >= 'A' && last <= 'Z') || (last >= 'a' && last <= 'z') || last == '~' {
							goto decoded
						}
					case <-time.After(25 * time.Millisecond):
						goto decoded
					}
				}
			decoded:
				if len(seq) >= 2 {
					last := seq[len(seq)-1]
					switch last {
					case 'A':
						emitKey(ctx, out, keyEvent{kind: keyUp})
					case 'B':
						emitKey(ctx, out, keyEvent{kind: keyDown})
					}
				}
			case <-time.After(30 * time.Millisecond):
				if !emitKey(ctx, out, keyEvent{kind: keyEsc}) {
					return
				}
			}
		}
	}()
	return out
}
