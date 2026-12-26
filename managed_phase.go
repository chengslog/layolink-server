package main

import (
	"crypto/sha256"
	"encoding/binary"
	stdhash "hash"
)

// Only the explicitly selected Linux managed entry uses this protocol.
// A receipt is transient, local and never logged, persisted or accepted from
// an environment variable. It is a change detector, not an access grant.
type phaseReceipt [sha256.Size]byte

type phaseNode struct {
	Device, Inode         uint64
	ChangeSec, ChangeNsec int64
}
type phaseSide struct {
	Root, Child phaseNode
	Policy      phaseReceipt
}
type phaseView struct {
	Mounts phaseReceipt
	Sides  [2]phaseSide
}
type phaseMode byte

const (
	phaseNew phaseMode = iota + 1
	phaseReopen
	phaseHealth
	phasePreview
)

func (v phaseView) seal(mode phaseMode) phaseReceipt {
	h := sha256.New()
	must(binary.Write(h, binary.LittleEndian, mode))
	must(binary.Write(h, binary.LittleEndian, v))
	return phaseReceipt(h.Sum(nil))
}
func proofField(h stdhash.Hash, value []byte) {
	must(binary.Write(h, binary.LittleEndian, uint64(len(value))))
	_, err := h.Write(value)
	must(err)
}

func (v phaseView) requireLayout(empty bool) {
	storageCode = "PAIR_PARTIAL"
	require((v.Sides[0].Child.Inode == 0) == (v.Sides[1].Child.Inode == 0))
	storageCode = "NAS_EXPECT_EXISTING"
	if empty {
		storageCode = "NAS_EXPECT_EMPTY"
	}
	require((v.Sides[0].Child.Inode == 0) == empty)
}

func (v phaseView) match(now phaseView) {
	storageCode = "NAS_ROOT_CHANGED"
	require(v == now)
}

// A successful mkdir may change the corresponding parent's ctime. It
// cannot explain a new parent, a changed policy, a different child or any
// difference at the other side. The new child must be the pinned inode.
func (v phaseView) afterCreate(i int, made phaseNode, now phaseView) phaseView {
	storageCode = "NAS_CREATE_CHANGED"
	require(made.Inode != 0 && v.Sides[i].Child.Inode == 0)
	v.Sides[i].Child = made
	v.Sides[i].Root.ChangeSec = now.Sides[i].Root.ChangeSec
	v.Sides[i].Root.ChangeNsec = now.Sides[i].Root.ChangeNsec
	require(v == now)
	return now
}

// A new child's direct-access policy is observed before its owner changes
// and compared with the service's own observation of that same object.
// No comparison is ever made between parent and child ACLs here.
// For an existing private child the startup identity has no need for access.
func (v phaseView) withChildren(mode phaseMode, policies [2]phaseReceipt) phaseReceipt {
	root := v.seal(mode)
	if mode != phaseNew {
		return root
	}
	h := sha256.New()
	proofField(h, root[:])
	for _, p := range policies {
		proofField(h, p[:])
	}
	return phaseReceipt(h.Sum(nil))
}

// Used by the actual startup code and the portable fault-injection tests.
// No named mutation until both roots pass under the *service* credentials.
// Probe/reopen never enter the creator. No rollback by pathname on failure.
func phasePrepare(mode phaseMode, inspect func() phaseView, preview func(phaseReceipt), create func(int) (phaseNode, phaseReceipt)) phaseReceipt {
	require(mode == phaseNew || mode == phaseReopen || mode == phaseHealth)
	v := inspect()
	v.requireLayout(mode == phaseNew)
	var policies [2]phaseReceipt
	if mode == phaseNew {
		preview(v.seal(phasePreview))
		for i := range v.Sides {
			v.match(inspect())
			made, policy := create(i)
			policies[i] = policy
			v = v.afterCreate(i, made, inspect())
		}
	}
	v.match(inspect())
	return v.withChildren(mode, policies)
}

// Reopen through the unprivileged process's own mount paths. No privileged
// directory handle or permission decision is passed to this process.
func phaseAccept(mode phaseMode, fromParent phaseReceipt, inspect func() phaseView, inspectChildren func(phaseView) [2]phaseReceipt) phaseView {
	require(mode == phaseNew || mode == phaseReopen || mode == phaseHealth || mode == phasePreview)
	v := inspect()
	v.requireLayout(mode == phasePreview)
	var policies [2]phaseReceipt
	if mode == phaseNew {
		policies = inspectChildren(v)
	}
	storageCode = "NAS_HANDOFF_CHANGED"
	require(v.withChildren(mode, policies) == fromParent)
	return v
}

// Named probe work and marker operations update only one child ctime.
// Parent and sibling changes, including a replaced same-mode inode, stop.
func (v phaseView) afterChildWrite(i int, now phaseView) phaseView {
	storageCode = "NAS_CHILD_CHANGED"
	v.Sides[i].Child.ChangeSec = now.Sides[i].Child.ChangeSec
	v.Sides[i].Child.ChangeNsec = now.Sides[i].Child.ChangeNsec
	require(v == now)
	return now
}

// All roots and their sensitive descendants pass their read-only checks
// before even an anonymous write attempt. A health check never writes.
func phaseReadBoth(mode phaseMode, expected phaseView, inspect func() phaseView, side func(int)) {
	require(mode == phaseNew || mode == phaseReopen || mode == phaseHealth)
	expected.match(inspect())
	for i := range expected.Sides {
		side(i)
	}
	expected.match(inspect())
}

// Opt-in by an explicit startup command only. Never infer delegation from an
// environment variable, metadata, firmware name, or a previously written file.
// Enrollment and reopening are different operations, including on an empty pair.
var managedStorage, managedEnrollment bool

// Set only during synchronous initialization. The database is separately
// tied to the authenticated vault ID and the matching two marker names.
var activePairTag string

// Do not forward subprocess stderr, paths or payloads.
func phasePreviewStop(line string) string {
	for _, role := range []string{"A", "B"} {
		for _, kind := range []string{"TRAVERSE", "ROOT_CHANGED", "ROOT_MODE", "NOT_EMPTY", "CHILD",
			"OUT_ATTR_UNKNOWN", "OUT_ATTR_READ", "OUT_ACL_READ", "OUT_ACL_ACCESS", "OUT_TRAVERSE"} {
			if line == "STORAGE "+role+"_"+kind {
				return role + "_PRE_" + kind
			}
		}
		for _, kind := range []string{"UG_SELF", "ACL_ACCESS"} {
			for _, reason := range []string{"FORMAT", "UNSUPPORTED", "GRANT", "DENIED", "MISSING", "IO", "RESOURCE", "SIZE", "READ"} {
				suffix := "_OUT_" + kind + "_" + reason
				if line == "STORAGE "+role+suffix {
					return role + "_PRE" + suffix
				}
			}
		}
	}
	if line == "STORAGE NAS_HANDOFF_CHANGED" || line == "STORAGE NAS_ROOT_CHANGED" {
		return "NAS_PRE_CHANGED"
	}
	return "NAS_SERVICE_PRECHECK"
}
