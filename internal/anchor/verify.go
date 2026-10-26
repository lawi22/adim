package anchor

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"

	"github.com/lawi22/adim/internal/audit"
)

// ErrMismatch means the local log disagrees with the witness: it was
// rewritten or cut short after the witness recorded its head.
var ErrMismatch = errors.New("the audit log disagrees with the witness")

// Report is the outcome of checking a log against a witness.
type Report struct {
	Head    audit.Head // the local log's head
	Anchors int        // receipts checked
	Last    *Anchor    // the latest anchored head, if any
}

// CheckReceipts verifies a witness's receipts on their own: each is
// signed by the witness and carries an anchor signed by adimd, indices
// run from 0 without gaps, and sequence numbers only increase.
func CheckReceipts(rs []Receipt, witness, broker ed25519.PublicKey) error {
	var last uint64
	for i, r := range rs {
		if r.Index != uint64(i) {
			return fmt.Errorf("witness receipt %d has index %d: the witness's store has a gap", i, r.Index)
		}
		if err := VerifyReceipt(r, witness, broker); err != nil {
			return err
		}
		if i > 0 && r.Signed.Seq <= last {
			return fmt.Errorf("witness receipt %d anchors seq %d after seq %d", i, r.Signed.Seq, last)
		}
		last = r.Signed.Seq
	}
	return nil
}

// Check verifies the log read from r as a hash chain, then checks that
// every head the witness recorded is in it, with the same hash.
func Check(r io.Reader, rs []Receipt, witness, broker ed25519.PublicKey) (*Report, error) {
	if err := CheckReceipts(rs, witness, broker); err != nil {
		return nil, err
	}
	want := map[uint64]string{}
	for _, rc := range rs {
		want[rc.Signed.Seq] = rc.Signed.Hash
	}
	matched := map[uint64]bool{}
	var mismatch error
	head, err := audit.Verify(r, func(e audit.Entry) error {
		if h, ok := want[e.Seq]; ok {
			if h != e.Hash {
				mismatch = fmt.Errorf("%w: the witness recorded seq %d with hash %s, the local log has %s; history up to seq %d was rewritten",
					ErrMismatch, e.Seq, short(h), short(e.Hash), e.Seq)
				return mismatch
			}
			matched[e.Seq] = true
		}
		return nil
	})
	if mismatch != nil {
		return nil, mismatch
	}
	if err != nil {
		return nil, err
	}
	rep := &Report{Head: head, Anchors: len(rs)}
	for _, rc := range rs {
		if !matched[rc.Signed.Seq] {
			return nil, fmt.Errorf("%w: the witness recorded seq %d, but the local log ends at seq %d; entries were removed",
				ErrMismatch, rc.Signed.Seq, head.Seq)
		}
	}
	if len(rs) > 0 {
		a := rs[len(rs)-1].Signed.Anchor
		rep.Last = &a
	}
	return rep, nil
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
