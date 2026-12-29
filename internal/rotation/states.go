// Package rotation is molt's state machine. It is pure logic over the plugin
// interfaces: no I/O of its own, an injected clock, and one Step per call so a
// run can be persisted between steps (watch windows last days).
package rotation

import "fmt"

// State of a rotation run.
type State string

const (
	Due           State = "due"            // cadence reached; nothing done yet
	Plan          State = "plan"           // read copies, check fingerprints agree with the registry
	Mint          State = "mint"           // provider API mints, or a human step is requested
	AwaitHuman    State = "await_human"    // waiting for a person to paste the new value
	Test          State = "test"           // provider says the new value works, before anything is written
	Write         State = "write"          // check-and-set write of every copy
	Refresh       State = "refresh"        // consumers pick up the new value
	Verify        State = "verify"         // every copy reads back with the new fingerprint
	Probe         State = "probe"          // provider says the new value works
	Keep          State = "keep"           // new value accepted
	DisableOld    State = "disable_old"    // provider disables the old credential
	Watch         State = "watch"          // per-provider window: is the old one still used?
	AwaitApproval State = "await_approval" // a person approves deleting the old credential
	DeleteOld     State = "delete_old"     // provider deletes the old credential
	Done          State = "done"

	Rollback   State = "rollback"    // restore the previous version everywhere
	RolledBack State = "rolled_back" // terminal: old value restored and probed OK
	Hold       State = "hold"        // terminal: refused to proceed; nothing changed, or restored, or only the old credential is left
	Broken     State = "broken"      // terminal: consumers may be down; page
	Failed     State = "failed"      // terminal: failed before anything was written
)

// transitions is the whole state machine. Engine.Step refuses any move not
// listed here, so the table is the reviewable contract.
//
// A run can be stopped at any point. The state it was in is stored, and the
// next Step does that state's work again, so each one copes with work that was
// already done.
var transitions = map[State][]State{
	Due:           {Plan},
	Plan:          {Mint, Hold, Failed},
	Mint:          {Test, AwaitHuman, Failed, Broken},
	AwaitHuman:    {Test, AwaitHuman, Failed, Broken},
	Test:          {Write, Failed, Broken},
	Write:         {Refresh, Hold, Rollback, Failed, Broken},
	Refresh:       {Verify, Rollback, Broken},
	Verify:        {Probe, Rollback, Broken},
	Probe:         {Keep, Rollback, Broken},
	Keep:          {DisableOld},
	DisableOld:    {Watch},
	Watch:         {Watch, AwaitApproval, DeleteOld, Hold, Rollback},
	AwaitApproval: {AwaitApproval, DeleteOld, Hold, Rollback},
	DeleteOld:     {DeleteOld, Done, Hold},
	Rollback:      {RolledBack, Hold, Broken},
	// Only by force, and only when the old credential is what is left: see Run.OldRemains.
	Hold: {DeleteOld},
}

// Terminal reports whether the run has ended. Only a person's force takes one
// up again, from Hold (Run.ApproveEvenIfUsed).
func (s State) Terminal() bool {
	switch s {
	case Done, RolledBack, Hold, Broken, Failed:
		return true
	}
	return false
}

// StagedDone reports whether a run in this state no longer needs its staged
// value: every copy has it, or the run ended with the old value in place.
// After "broken" it is still needed, because it may be the only working one.
func (s State) StagedDone() bool {
	switch s {
	case DisableOld, Watch, AwaitApproval, DeleteOld, Done, RolledBack, Hold, Failed:
		return true
	}
	return false
}

// Allowed reports whether from -> to is a legal transition.
func Allowed(from, to State) bool {
	for _, t := range transitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

func checkMove(from, to State) error {
	if !Allowed(from, to) {
		return fmt.Errorf("illegal transition %s -> %s", from, to)
	}
	return nil
}
