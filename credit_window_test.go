package smb2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/edulution-io/go-smb2/internal/ntlm"
	. "github.com/edulution-io/go-smb2/internal/smb2"
)

// windowConn is the server's end of a connection that holds the client to its
// credit window as MS-SMB2 3.3.1.1 and 3.3.5.2.3 describe: a request may only
// use sequence numbers the server granted and nobody used yet. One that does
// not ends the connection, as it does on Samba.
type windowConn struct {
	net.Conn

	m         sync.Mutex
	limit     uint64 // one past the highest sequence number granted
	used      map[uint64]bool
	violation error

	frame []byte // what is left of the frame Read is handing out
}

func newWindowConn(c net.Conn) *windowConn {
	return &windowConn{Conn: c, limit: 1, used: make(map[uint64]bool)}
}

func (w *windowConn) Read(b []byte) (int, error) {
	if len(w.frame) == 0 {
		pkt, err := readFrame(w.Conn)
		if err != nil {
			return 0, err
		}
		if err := w.admit(pkt); err != nil {
			_ = w.Conn.Close()
			return 0, err
		}
		w.frame = append([]byte{0, byte(len(pkt) >> 16), byte(len(pkt) >> 8), byte(len(pkt))}, pkt...)
	}
	n := copy(b, w.frame)
	w.frame = w.frame[n:]
	return n, nil
}

// admit takes the sequence numbers a request uses out of the window.
func (w *windowConn) admit(pkt []byte) error {
	p := PacketCodec(pkt)
	if p.Command() == SMB2_CANCEL {
		return nil
	}
	first, charge := p.MessageId(), uint64(max(p.CreditCharge(), 1))

	w.m.Lock()
	defer w.m.Unlock()

	for id := first; id < first+charge; id++ {
		if id >= w.limit || w.used[id] {
			w.violation = fmt.Errorf("command %d with message id %d and charge %d uses sequence number %d, outside the window below %d", p.Command(), first, charge, id, w.limit)
			return w.violation
		}
	}
	for id := first; id < first+charge; id++ {
		w.used[id] = true
	}
	return nil
}

// Write grants the credits of the response it writes.
func (w *windowConn) Write(b []byte) (int, error) {
	w.m.Lock()
	w.limit += uint64(PacketCodec(b[4:]).CreditResponse())
	w.m.Unlock()
	return w.Conn.Write(b)
}

// available is the number of granted sequence numbers nobody used yet.
func (w *windowConn) available() int {
	w.m.Lock()
	defer w.m.Unlock()
	return int(w.limit) - len(w.used)
}

func (w *windowConn) err() error {
	w.m.Lock()
	defer w.m.Unlock()
	return w.violation
}

// windowFiles answers like fakeFiles, but grants every request exactly the
// credits it asks for and holds READ and WRITE responses back: until release
// is closed, or, without release, until the client has used up its window or
// sent nothing for a while. The requests of a transfer then all run on the
// credits granted before it.
type windowFiles struct {
	*fakeFiles
	w       *windowConn
	release chan struct{}
}

func (f windowFiles) serve(conn net.Conn, key []byte) {
	frames := make(chan []byte)
	go func() {
		defer close(frames)
		for {
			req, err := readFrame(conn)
			if err != nil {
				return
			}
			frames <- req
		}
	}()

	var held [][]byte
	flush := func() bool {
		for _, resp := range held {
			if writeFrame(conn, resp) != nil {
				return false
			}
		}
		held = nil
		return true
	}

	for {
		var idle <-chan time.Time
		if f.release == nil {
			idle = time.After(250 * time.Millisecond)
		}

		var req []byte
		select {
		case r, ok := <-frames:
			if !ok {
				return
			}
			req = r
		case <-f.release:
			f.release = nil
			if !flush() {
				return
			}
			continue
		case <-idle:
			if !flush() {
				return
			}
			continue
		}

		resp := f.answer(req)
		p := PacketCodec(resp)
		p.SetSessionId(fakeSession)
		p.SetTreeId(1)
		held = append(held, signSMB21(resp, key))

		switch PacketCodec(req).Command() {
		case SMB2_READ, SMB2_WRITE:
			if f.release != nil || f.w.available() > 0 {
				continue
			}
		}
		if !flush() {
			return
		}
	}
}

// dialWindow logs in to a server that advertises large MTU and holds the
// client to its credit window, and mounts the share files serves.
func dialWindow(t *testing.T, files *fakeFiles, release chan struct{}) (*Session, *Share, *windowConn) {
	t.Helper()
	client, server := net.Pipe()
	w := newWindowConn(server)
	s := &fakeServer{
		conn:     w,
		ntlm:     ntlm.NewServer("FAKE"),
		largeMTU: true,
		files:    windowFiles{fakeFiles: files, w: w, release: release},
	}
	s.ntlm.AddAccount(fakeUser, fakePassword)
	go s.serve()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d := &Dialer{Initiator: &NTLMInitiator{User: fakeUser, Password: fakePassword}}
	sess, err := d.DialContext(ctx, client)
	if err != nil {
		_ = client.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.s.t.Close() })

	share, err := sess.Mount("share")
	if err != nil {
		t.Fatal(err)
	}
	return sess, share, w
}

// Seven requests used to go out without being charged to the credit balance,
// so after the login the client counted two credits more than the server had
// granted. A transfer spending the whole balance at once then used sequence
// numbers past the window, and a server that enforces it ends the connection
// (MS-SMB2 3.3.5.2.3): Samba did, whenever the last chunk of the first
// pipelined transfer reached it before it answered an earlier one.
func TestTransferStaysInsideTheCreditWindow(t *testing.T) {
	const size = 8 << 20 // eight 1 MiB chunks of 16 credits: the whole balance

	_, share, w := dialWindow(t, &fakeFiles{}, nil)

	f, err := share.Create("file")
	if err != nil {
		t.Fatal(err)
	}

	want := make([]byte, size)
	for i := range want {
		want[i] = byte(i * 7)
	}
	if n, err := f.WriteAt(want, 0); err != nil || n != size {
		t.Fatalf("WriteAt: %d, %v; server: %v", n, err, w.err())
	}

	got := make([]byte, size)
	n, err := f.ReadAt(got, 0)
	if (err != nil && err != io.EOF) || n != size || !bytes.Equal(got, want) {
		t.Fatalf("ReadAt: %d, %v, data intact: %v; server: %v", n, err, bytes.Equal(got, want), w.err())
	}

	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v; server: %v", err, w.err())
	}
	if err := w.err(); err != nil {
		t.Fatal(err)
	}
}

// A read whose caller gave up while the server still held its response used
// to hand its credits back at once, though the server only grants them again
// with that response: until it came, the client counted credits outside the
// window. The response, when it came, was dropped with what it granted.
func TestAbandonedReadKeepsTheBalanceInsideTheWindow(t *testing.T) {
	release := make(chan struct{})
	sess, share, w := dialWindow(t, &fakeFiles{data: make([]byte, 1<<20)}, release)

	ctx, cancel := context.WithCancel(context.Background())
	f, err := share.WithContext(ctx).Open("file")
	if err != nil {
		t.Fatal(err)
	}

	before := w.available()
	read := make(chan error, 1)
	go func() {
		_, err := f.ReadAt(make([]byte, 1<<20), 0)
		read <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); w.available() == before; {
		if time.Now().After(deadline) {
			t.Fatal("the READ never reached the server")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-read; !errors.As(err, new(*ContextError)) {
		t.Fatalf("ReadAt: %v, want a *ContextError", err)
	}

	if balance, window := len(sess.s.account.balance), w.available(); balance > window {
		t.Errorf("credit balance after the abandoned read = %d, but the server's window has %d", balance, window)
	}

	close(release)
	for deadline := time.Now().Add(5 * time.Second); len(sess.s.account.balance) != w.available(); {
		if time.Now().After(deadline) {
			t.Fatalf("credit balance = %d once the read's response arrived, want the window's %d", len(sess.s.account.balance), w.available())
		}
		time.Sleep(time.Millisecond)
	}
}

// A request numbered while the sender was busy with another, whose caller then
// gave up, used to be dropped unsent. The server never saw its message id, and
// a server does not move its window past an id it has not received (MS-SMB2
// 3.3.1.1): Samba stops granting credits once 8192 are outstanding above it.
func TestAbandonedRequestStillGoesOut(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var (
		mu  sync.Mutex
		ids []uint64
	)
	tr := newFakeTransport(func(p []byte) error {
		mu.Lock()
		ids = append(ids, PacketCodec(p).MessageId())
		first := len(ids) == 1
		mu.Unlock()
		if first {
			close(started)
			<-release
		}
		return nil
	})
	c := newFakeConn(t, tr)

	go func() { _, _ = c.send(newRequest(), context.Background()) }()
	<-started

	ctx, cancel := context.WithCancel(context.Background())
	abandoned := make(chan error, 1)
	go func() {
		_, err := c.send(newRequest(), ctx)
		abandoned <- err
	}()
	for numbered := false; !numbered; time.Sleep(time.Millisecond) {
		c.m.Lock()
		numbered = c.sequenceWindow == 2
		c.m.Unlock()
	}
	cancel()
	if err := <-abandoned; !errors.As(err, new(*ContextError)) {
		t.Fatalf("send: %v, want a *ContextError", err)
	}
	close(release)

	if _, err := c.send(newRequest(), context.Background()); err != nil {
		t.Fatal(err)
	}

	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		mu.Lock()
		sent := slices.Sorted(slices.Values(ids))
		mu.Unlock()
		if slices.Equal(sent, []uint64{0, 1, 2}) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("message ids sent: %v, want 0, 1 and 2", sent)
		}
	}
}
