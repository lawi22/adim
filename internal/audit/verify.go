package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/lawi22/adim/internal/canonjson"
)

// Head identifies the last entry of a chain. An empty chain has Seq 0
// and Hash Genesis.
type Head struct {
	Seq  uint64
	Hash string
}

// ChainError reports the first sequence number at which a log stops
// being a valid chain.
type ChainError struct {
	Seq    uint64 // the sequence number expected at Line
	Line   int
	Reason string
}

func (e *ChainError) Error() string {
	return fmt.Sprintf("audit chain broken at seq %d (line %d): %s", e.Seq, e.Line, e.Reason)
}

var errLineTooLong = errors.New("line too long")

// Verify reads a log from r and checks every entry: line format, sequence,
// prev link, hash and fields. It calls visit, if not nil, for each entry
// after that entry has been verified, and stops at the first failure.
func Verify(r io.Reader, visit func(Entry) error) (Head, error) {
	head := Head{Hash: Genesis}
	br := bufio.NewReader(r)
	for line := 1; ; line++ {
		raw, err := readLine(br)
		if errors.Is(err, io.EOF) && len(raw) == 0 {
			return head, nil
		}
		fail := func(format string, args ...any) (Head, error) {
			return head, &ChainError{Seq: head.Seq + 1, Line: line, Reason: fmt.Sprintf(format, args...)}
		}
		switch {
		case errors.Is(err, errLineTooLong):
			return fail("line exceeds %d bytes", MaxEntrySize)
		case errors.Is(err, io.EOF):
			return fail("last line is not newline-terminated (torn write?)")
		case err != nil:
			return head, fmt.Errorf("read audit log: %w", err)
		}
		e, err := checkLine(raw[:len(raw)-1], head)
		if err != nil {
			return fail("%v", err)
		}
		head = Head{Seq: e.Seq, Hash: e.Hash}
		if visit != nil {
			if err := visit(e); err != nil {
				return head, err
			}
		}
	}
}

// ReadFile verifies the log at path, calling visit for each verified
// entry as Verify does.
func ReadFile(path string, visit func(Entry) error) (Head, error) {
	f, err := os.Open(path) //nolint:gosec // G304: callers pass the broker's own log path.
	if err != nil {
		return Head{}, fmt.Errorf("open audit log: %w", err)
	}
	defer func() { _ = f.Close() }()
	return Verify(f, visit)
}

// checkLine verifies one line (without its newline) against the head of
// the chain before it.
func checkLine(raw []byte, prev Head) (Entry, error) {
	var e Entry
	if len(raw) == 0 {
		return e, errors.New("empty line")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return e, fmt.Errorf("invalid entry: %w", err)
	}
	if e.Seq != prev.Seq+1 {
		return e, fmt.Errorf("expected seq %d, found seq %d (entry missing, duplicated or reordered)", prev.Seq+1, e.Seq)
	}
	if e.Prev != prev.Hash {
		return e, fmt.Errorf("prev does not match the hash of seq %d (an earlier entry was rewritten, or this one was)", prev.Seq)
	}
	canon, err := canonjson.Marshal(e)
	if err != nil {
		return e, fmt.Errorf("invalid entry: %w", err)
	}
	if !bytes.Equal(canon, raw) {
		return e, errors.New("line is not the canonical form of its entry")
	}
	want, err := computeHash(e)
	if err != nil {
		return e, err
	}
	if e.Hash != want {
		return e, errors.New("hash does not match the entry's contents")
	}
	if _, err := time.Parse(time.RFC3339Nano, e.TS); err != nil {
		return e, fmt.Errorf("invalid timestamp %q", e.TS)
	}
	if err := checkFields(&e); err != nil {
		return e, err
	}
	return e, nil
}

// readLine returns the next line including its newline. At the end of
// input it returns io.EOF, with any unterminated final bytes.
func readLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > MaxEntrySize+1 {
			return nil, errLineTooLong
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return buf, err
		}
	}
}
