package audit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/lawi22/adim/internal/canonjson"
)

// ErrClosed is returned by Append after Close.
var ErrClosed = errors.New("audit log is closed")

// Record is what a caller asks to log. The log adds seq, ts, prev and hash.
type Record struct {
	Engagement string
	Actor      string
	Event      string
	Data       map[string]any
}

// Options configure Open.
type Options struct {
	// Now returns the current time; it defaults to time.Now.
	Now func() time.Time
}

// Log is an open audit log. Only adimd opens a Log for writing; it holds
// an exclusive lock on the file while open. Append is safe for concurrent
// use: one goroutine performs every write, in order, with an fsync each.
type Log struct {
	f    *os.File
	now  func() time.Time
	reqs chan request
	quit chan struct{}
	done chan struct{}
	once sync.Once

	mu   sync.Mutex
	head Head
	err  error // set after a failed write; the log then refuses appends
}

type request struct {
	e     Entry
	reply chan result
}

type result struct {
	e   Entry
	err error
}

// Open opens or creates the log at path, verifies the existing chain and
// starts its writer. It refuses a log that fails verification or that
// another process holds open.
func Open(path string, opts Options) (*Log, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600) //nolint:gosec // G304: the broker chooses its own log path.
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // G115: file descriptors fit in an int.
		_ = f.Close()
		return nil, fmt.Errorf("lock audit log %s (is another adimd running?): %w", path, err)
	}
	head, err := Verify(f, nil)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("refusing to append to %s: %w", path, err)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	l := &Log{
		f:    f,
		now:  opts.Now,
		reqs: make(chan request),
		quit: make(chan struct{}),
		done: make(chan struct{}),
		head: head,
	}
	go l.run()
	return l, nil
}

// Head returns the last entry written.
func (l *Log) Head() Head {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.head
}

// Append writes r as the next entry and returns it once it is on disk.
func (l *Log) Append(ctx context.Context, r Record) (Entry, error) {
	if r.Data == nil {
		r.Data = map[string]any{}
	}
	data, err := canonjson.Marshal(r.Data)
	if err != nil {
		return Entry{}, fmt.Errorf("audit %s: %w", r.Event, err)
	}
	e := Entry{Engagement: r.Engagement, Actor: r.Actor, Event: r.Event, Data: data}
	if err := checkFields(&e); err != nil {
		return Entry{}, fmt.Errorf("audit %s: %w", r.Event, err)
	}
	req := request{e: e, reply: make(chan result, 1)}
	select {
	case l.reqs <- req:
	case <-l.quit:
		return Entry{}, ErrClosed
	case <-ctx.Done():
		return Entry{}, fmt.Errorf("audit %s: %w", r.Event, ctx.Err())
	}
	// Once accepted, the write happens; wait for it whatever ctx does.
	res := <-req.reply
	return res.e, res.err
}

// Close stops the writer and releases the file. Appends already accepted
// complete first.
func (l *Log) Close() error {
	var err error
	l.once.Do(func() {
		close(l.quit)
		<-l.done
		err = l.f.Close() // also releases the lock
	})
	return err
}

func (l *Log) run() {
	defer close(l.done)
	for {
		select {
		case req := <-l.reqs:
			e, err := l.write(req.e)
			req.reply <- result{e, err}
		case <-l.quit:
			return
		}
	}
}

// write chains e onto the head, writes it and fsyncs. Any failure leaves
// the log refusing further appends, since the file may hold a torn line.
func (l *Log) write(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return Entry{}, l.err
	}
	e.Seq = l.head.Seq + 1
	e.TS = l.now().UTC().Format(time.RFC3339Nano)
	e.Prev = l.head.Hash
	h, err := computeHash(e)
	if err != nil {
		return Entry{}, err
	}
	e.Hash = h
	line, err := canonjson.Marshal(e)
	if err != nil {
		return Entry{}, fmt.Errorf("canonicalize entry: %w", err)
	}
	if len(line)+1 > MaxEntrySize {
		return Entry{}, fmt.Errorf("audit %s: entry is %d bytes, limit is %d", e.Event, len(line)+1, MaxEntrySize)
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		l.err = fmt.Errorf("audit log failed, refusing further appends: write: %w", err)
		return Entry{}, l.err
	}
	if err := l.f.Sync(); err != nil {
		l.err = fmt.Errorf("audit log failed, refusing further appends: fsync: %w", err)
		return Entry{}, l.err
	}
	l.head = Head{Seq: e.Seq, Hash: e.Hash}
	return e, nil
}
