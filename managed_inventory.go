package main

import "maps"

// Read-only bootstrap inventory. Paths are internal map keys only. It is
// compared until the first normal DB open; the live application can then
// legitimately change its files. Health checks intentionally do not scan
// the live database or the vault.
type phaseObject struct {
	Node   phaseNode
	Size   int64
	Policy phaseReceipt
}

type phaseInventory struct {
	previous, current map[string]phaseObject
}

func (p *phaseInventory) begin() {
	require(p.current == nil)
	p.current = make(map[string]phaseObject)
}

func (p *phaseInventory) observe(name string, info phaseObject) {
	if p.current == nil {
		return
	}
	prev := storageCode
	storageCode = "NAS_FILE_CHANGED"
	if p.previous != nil {
		old, found := p.previous[name]
		require(found && old == info)
	}
	if old, seen := p.current[name]; seen {
		require(old == info)
	}
	p.current[name] = info
	storageCode = prev
}

func (p *phaseInventory) finish() {
	storageCode = "NAS_TREE_CHANGED"
	require(p.current != nil && (p.previous == nil || maps.Equal(p.previous, p.current)))
	p.previous, p.current = p.current, nil
}
