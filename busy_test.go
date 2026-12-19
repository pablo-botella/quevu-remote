package qremote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

// openStream gives the two ends of a stream over HTTPS on this machine.
func openStream(t *testing.T) (here, there net.Conn) {
	t.Helper()
	p := newPair(t)
	l := p.acceptor.Listen(View)
	srv := tlsServer(l)
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	here, err := p.caller(t, "view", srv).Dial(ctx, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	there = accepted(t, l)
	t.Cleanup(func() { here.Close(); there.Close() })
	return here, there
}

// The two ends write all the road takes, each reads slowly, and pings
// cross all the time. Whoever reads must never wait for whoever writes:
// if it did, each end would be waiting for the other to read.
func TestAFullStreamBothWaysWithPingsCrossing(t *testing.T) {
	here, there := openStream(t)
	const size = 6 << 20
	stop := make(chan struct{})
	var pings sync.WaitGroup
	for _, c := range []net.Conn{here, there} {
		pings.Add(1)
		go func() {
			defer pings.Done()
			for {
				select {
				case <-stop:
					return
				case <-time.After(200 * time.Microsecond):
					c.(*Conn).ws.writeFrame(opPing, []byte("there?"))
				}
			}
		}()
	}
	var wg sync.WaitGroup
	sums := make([][32]byte, 4)
	for i, dir := range [][2]net.Conn{{here, there}, {there, here}} {
		wg.Add(2)
		go func() {
			defer wg.Done()
			data := make([]byte, size)
			for j := range data {
				data[j] = byte(j*7 + i)
			}
			sums[2*i] = sha256.Sum256(data)
			if _, err := dir[0].Write(data); err != nil {
				t.Errorf("writing: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			h := sha256.New()
			buf := make([]byte, 9000)
			for got := 0; got < size; {
				n, err := dir[1].Read(buf)
				if err != nil {
					t.Errorf("reading after %d bytes: %v", got, err)
					return
				}
				h.Write(buf[:n])
				got += n
				if got%(64<<10) < n {
					time.Sleep(200 * time.Microsecond) // a reader with other things to do
				}
			}
			h.Sum(sums[2*i+1][:0])
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("the two ends are waiting for each other")
	}
	close(stop)
	pings.Wait()
	if sums[0] != sums[1] || sums[2] != sums[3] {
		t.Fatal("what arrived is not what was sent")
	}
	// And it still ends as it should.
	here.Close()
	if _, err := there.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("after the close: %v", err)
	}
}

// pattern is data that is not the same twice in a row.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i ^ i>>8 ^ i>>16)
	}
	return b
}

// A Write that runs out of time has written what it says, and the rest
// can be written again: nothing is lost and nothing arrives twice.
func TestAWriteThatRunsOutOfTime(t *testing.T) {
	here, there := openStream(t)
	data := pattern(48 << 20) // more than the road holds with nobody reading
	here.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	start := time.Now()
	n, err := here.Write(data)
	if !errors.Is(err, os.ErrDeadlineExceeded) || n == 0 || n >= len(data) {
		t.Fatalf("wrote %d of %d: %v", n, len(data), err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("it took %v to give up", took)
	}
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("%v does not say it is a timeout", err)
	}
	// With the moment past, the next gives up at once and writes nothing.
	if m, err := here.Write(data[n:]); m != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("with the moment past: %d, %v", m, err)
	}
	here.SetWriteDeadline(time.Time{})
	go func() {
		if _, err := here.Write(data[n:]); err != nil {
			t.Errorf("writing the rest: %v", err)
		}
		here.Close()
	}()
	got, err := io.ReadAll(there)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%d bytes arrived of %d, %v", len(got), len(data), err)
	}
}

// A moment that has passed stops Read and Write, and nothing else: what
// the stream sends of its own goes on, and so does the stream afterwards.
func TestAMomentThatHasPassedBreaksNothing(t *testing.T) {
	here, there := openStream(t)
	here.SetDeadline(time.Now().Add(-time.Second))
	if _, err := here.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("reading: %v", err)
	}
	if _, err := here.Write([]byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("writing: %v", err)
	}
	// The other end asks whether this one is there, and it has to answer.
	for range 5 {
		if err := there.(*Conn).ws.writeFrame(opPing, []byte("there?")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	here.SetDeadline(time.Time{})
	for _, dir := range [][2]net.Conn{{here, there}, {there, here}} {
		if _, err := dir[0].Write([]byte("still here")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		dir[1].SetReadDeadline(time.Now().Add(10 * time.Second))
		if n, err := dir[1].Read(buf); err != nil || string(buf[:n]) != "still here" {
			t.Fatalf("%q, %v", buf[:n], err)
		}
	}
}

// Close does not wait for a Write that cannot go on. The other end gets
// the start of what was being written, never more than Write said it
// wrote, and the stream only looks finished there if all of that arrived.
func TestCloseWithAWriteThatWaits(t *testing.T) {
	here, there := openStream(t)
	data := pattern(48 << 20) // more than the road holds with nobody reading
	var n int
	wrote := make(chan error, 1)
	go func() {
		var err error
		n, err = here.Write(data)
		wrote <- err
	}()
	// Some of it arrives, and then nobody reads: the Write is half way.
	const first = 1 << 20
	head := make([]byte, first)
	if _, err := io.ReadFull(there, head); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	here.Close()
	if took := time.Since(start); took > closeTime+time.Second {
		t.Fatalf("Close took %v", took)
	}
	select {
	case err := <-wrote:
		if !errors.Is(err, net.ErrClosed) || n >= len(data) {
			t.Fatalf("the Write that was waiting: %d, %v", n, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the Write is still waiting")
	}
	there.SetReadDeadline(time.Now().Add(20 * time.Second))
	rest, err := io.ReadAll(there)
	got := first + len(rest)
	if got > n || (err == nil && got != n) {
		t.Fatalf("%d bytes arrived of the %d that Write said it wrote, and then: %v", got, n, err)
	}
	if !bytes.Equal(head, data[:first]) || !bytes.Equal(rest, data[first:got]) {
		t.Fatal("what arrived is not the start of what was sent")
	}
}

// Once the other end has closed nothing more is sent to it.
func TestWritingAfterTheOtherEndClosed(t *testing.T) {
	here, there := openStream(t)
	there.Close()
	if _, err := here.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("reading: %v", err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := here.Write([]byte("anybody?")); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("still writing to an end that closed")
		}
	}
}
