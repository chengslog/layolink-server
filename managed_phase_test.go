//go:build windows || linux

package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Native temporary directories, handles, file IDs, moves and sentinels.
// Credential-bound UG views, mount IDs and ctime fields are synthetic.
// The transitions and UG policy reader are the same functions as Linux.
type phaseLab struct {
	t                   *testing.T
	mode                phaseMode
	roots               [2]string
	ids                 []os.FileInfo
	change              [2]int64
	mount               byte
	lookup              func(service, child bool, side int) (variant bool, err error)
	between             func(event string, side int)
	mkdir, ready, reads int
	seen                [2][2]int
}

func newPhaseLab(t *testing.T, mode phaseMode) *phaseLab {
	l := &phaseLab{t: t, mode: mode}
	d := t.TempDir()
	for i, n := range []string{"data", "private", "backups", "Apps"} {
		p := filepath.Join(d, n)
		must(os.Mkdir(p, 0755))
		if i >= 2 {
			continue
		}
		l.roots[i] = p
		if mode != phaseNew {
			must(os.Mkdir(l.child(i), 0700))
			must(os.WriteFile(filepath.Join(l.child(i), "prior"), []byte("unchanged"), 0600))
		}
	}
	l.lookup = func(bool, bool, int) (bool, error) { return false, nil }
	l.between = func(string, int) {}
	return l
}

func (l *phaseLab) child(i int) string { return filepath.Join(l.roots[i], ".layolink-store") }

func (l *phaseLab) node(p string) phaseNode {
	f, e := os.Open(p)
	if os.IsNotExist(e) {
		return phaseNode{}
	}
	must(e)
	s, e := f.Stat()
	must(e)
	must(f.Close())
	for i, old := range l.ids {
		if os.SameFile(s, old) {
			return phaseNode{Device: 1, Inode: uint64(i + 1)}
		}
	}
	l.ids = append(l.ids, s)
	return phaseNode{Device: 1, Inode: uint64(len(l.ids))}
}

func (l *phaseLab) policy(service, child bool, i int) phaseReceipt {
	role := []string{"A", "B"}[i]
	return aclInspection{&storageCode}.readManagedMetadata([]string{ugBit, ugVersion}, !child, role, func(key string, b []byte) (int, error) {
		switch key {
		case ugSelf:
			who := 0
			if service {
				who = 1
			}
			if !child {
				l.seen[who][i]++
			}
			variant, err := l.lookup(service, child, i)
			if err != nil {
				return -1, err
			}
			if variant {
				// A different, individually acceptable direct ACL without a ctime change.
				clear(b[:24])
				b[0], b[4], b[8] = 1, 6, 4
				binary.LittleEndian.PutUint32(b[16:], 1000)
				return 24, nil
			}
			return 0, nil
		}
		l.t.Fatal("unexpected value read")
		return -1, syscall.EINVAL
	})
}

func (l *phaseLab) inspect(service bool) phaseView {
	var v phaseView
	v.Mounts[0] = l.mount
	for i, p := range l.roots {
		s := &v.Sides[i]
		s.Root = l.node(p)
		s.Root.ChangeNsec = l.change[i]
		s.Policy = l.policy(service, false, i)
		s.Child = l.node(l.child(i))
	}
	return v
}

func (l *phaseLab) run() {
	svc := func() phaseView { return l.inspect(true) }
	seal := phasePrepare(l.mode, func() phaseView { return l.inspect(false) }, func(token phaseReceipt) {
		phaseAccept(phasePreview, token, svc, nil).match(svc())
		l.between("after-preview", -1)
	}, func(i int) (phaseNode, phaseReceipt) {
		must(os.Mkdir(l.child(i), 0700))
		l.change[i]++
		l.mkdir++
		n := l.node(l.child(i))
		p := l.policy(false, true, i)
		l.between("created", i)
		return n, p
	})
	l.between("handoff", -1)
	s := phaseAccept(l.mode, seal, svc, func(view phaseView) (p [2]phaseReceipt) {
		phaseReadBoth(l.mode, view, svc, func(i int) { p[i] = l.policy(true, true, i) })
		return
	})
	phaseReadBoth(l.mode, s, svc, func(i int) {
		l.policy(true, true, i)
		l.reads++
		l.between("read", i)
	})
	// This is a counter for passing the gate, not a simulated successful write.
	l.ready++
}

func (l *phaseLab) checkPrior() {
	l.t.Helper()
	expected := 0
	if l.mode != phaseNew {
		expected = 2
	}
	found := 0
	must(filepath.WalkDir(filepath.Dir(l.roots[0]), func(p string, d os.DirEntry, err error) error {
		must(err)
		if !d.IsDir() {
			b, e := os.ReadFile(p)
			must(e)
			if d.Name() != "prior" || string(b) != "unchanged" {
				l.t.Fatal("prior file modified or unexpected entry")
			}
			found++
		}
		return nil
	}))
	if found != expected {
		l.t.Fatal("prior file count changed")
	}
}

func (l *phaseLab) result(stop string, mkdir int) {
	l.t.Helper()
	storageCode = ""
	failed := phasePanic(l.run)
	if failed != (stop != "") || failed && storageCode != stop || l.mkdir != mkdir || (l.ready != 0) == failed {
		l.t.Fatalf("stopped=%v stage=%s created=%d ready=%d", failed, storageCode, l.mkdir, l.ready)
	}
	l.checkPrior()
}

func phaseTitle(m phaseMode) string { return []string{"", "new", "reopen", "health", "preview"}[m] }

func TestPhaseSplitIdentity(t *testing.T) {
	for _, m := range []phaseMode{phaseNew, phaseReopen, phaseHealth} {
		for i, role := range []string{"A", "B"} {
			for _, both := range []bool{true, false} {
				name := "only_service_denied"
				if both {
					name = "both_denied"
				}
				t.Run(phaseTitle(m)+"/"+role+"/"+name, func(t *testing.T) {
					l := newPhaseLab(t, m)
					l.lookup = func(service, child bool, side int) (bool, error) {
						if !child && side == i {
							if !service && both {
								return false, syscall.EPERM
							}
							if service {
								return false, syscall.EACCES
							}
						}
						return false, nil
					}
					l.result(role+"_UG_SELF_DENIED", 0)
					if l.seen[0][i] == 0 || (l.seen[1][i] == 0) != both {
						t.Fatal("wrong credential path")
					}
					if m == phaseNew {
						for _, p := range l.roots {
							names, e := os.ReadDir(p)
							must(e)
							if len(names) != 0 {
								t.Fatal("premature creation")
							}
						}
					}
				})
			}
		}
		t.Run(phaseTitle(m)+"/control", func(t *testing.T) {
			l := newPhaseLab(t, m)
			created := 0
			if m == phaseNew {
				created = 2
			}
			l.result("", created)
			if l.reads != 2 || l.seen[1][0] == 0 || l.seen[1][1] == 0 {
				t.Fatal("missing service check")
			}
		})
	}
}

func TestPhaseProjectionAndPathChanges(t *testing.T) {
	for _, m := range []phaseMode{phaseNew, phaseReopen, phaseHealth} {
		n := 0
		if m == phaseNew {
			n = 2
		}
		for _, kind := range []string{"projection", "root", "child", "mount", "ctime"} {
			t.Run(phaseTitle(m)+"/handoff/"+kind, func(t *testing.T) {
				l := newPhaseLab(t, m)
				l.between = func(event string, i int) {
					if event != "handoff" {
						return
					}
					switch kind {
					case "projection":
						l.lookup = func(_, child bool, j int) (bool, error) { return !child && j == 1, nil }
					case "root":
						p := l.roots[0]
						must(os.Rename(p, p+"-held"))
						must(os.Mkdir(p, 0755))
						must(os.Mkdir(l.child(0), 0700))
					case "child":
						p := l.child(1)
						must(os.Rename(p, filepath.Join(filepath.Dir(l.roots[1]), "held")))
						must(os.Mkdir(p, 0700))
					case "mount":
						l.mount++
					case "ctime":
						l.change[0]++
					}
				}
				l.result("NAS_HANDOFF_CHANGED", n)
			})
		}
		t.Run(phaseTitle(m)+"/during-read", func(t *testing.T) {
			l := newPhaseLab(t, m)
			l.between = func(event string, i int) {
				if event == "read" && i == 0 {
					l.change[1]++
				}
			}
			l.result("NAS_ROOT_CHANGED", n)
		})
	}
	for _, event := range []string{"after-preview", "created"} {
		t.Run("new/"+event, func(t *testing.T) {
			l := newPhaseLab(t, phaseNew)
			l.between = func(e string, i int) {
				if e == event {
					l.change[1]++
				}
			}
			if event == "after-preview" {
				l.result("NAS_ROOT_CHANGED", 0)
			} else {
				l.result("NAS_CREATE_CHANGED", 1)
			}
		})
	}
	t.Run("inner-view-after-owner-change", func(t *testing.T) {
		l := newPhaseLab(t, phaseNew)
		l.lookup = func(service, child bool, i int) (bool, error) { return child && service && i == 1, nil }
		l.result("NAS_HANDOFF_CHANGED", 2)
	})
}

func TestPhaseLateFailureResidue(t *testing.T) {
	for i, role := range []string{"A", "B"} {
		for _, svc := range []bool{false, true} {
			name := "creator"
			n := i + 1
			if svc {
				name = "service"
				n = 2
			}
			t.Run(role+"/"+name, func(t *testing.T) {
				l := newPhaseLab(t, phaseNew)
				l.lookup = func(service, child bool, j int) (bool, error) {
					if child && i == j && service == svc {
						return false, syscall.EACCES
					}
					return false, nil
				}
				l.result(role+"_UG_SELF_DENIED", n)
				for j := 0; j < n; j++ {
					files, e := os.ReadDir(l.child(j))
					must(e)
					if len(files) != 0 {
						t.Fatal("wrote past child rejection")
					}
				}
				l.lookup = func(bool, bool, int) (bool, error) { return false, nil }
				if n == 1 {
					l.result("PAIR_PARTIAL", 1)
				} else {
					l.result("NAS_EXPECT_EMPTY", 2)
				}
			})
		}
	}
}

func TestPhaseInventory(t *testing.T) {
	for _, kind := range []string{"missing", "inode", "ctime", "size", "policy", "extra", "duplicate", "stable"} {
		t.Run(kind, func(t *testing.T) {
			var p phaseInventory
			before := phaseObject{Node: phaseNode{Device: 1, Inode: 5}, Size: 12}
			p.begin()
			p.observe("item", before)
			p.finish()
			now := before
			p.begin()
			if phasePanic(func() {
				switch kind {
				case "inode":
					now.Node.Inode++
				case "ctime":
					now.Node.ChangeNsec++
				case "size":
					now.Size++
				case "policy":
					now.Policy[0]++
				case "extra":
					p.observe("other", before)
				case "duplicate":
					p.observe("item", before)
					now.Node.Inode++
				}
				if kind != "missing" {
					p.observe("item", now)
				}
				p.finish()
			}) != (kind != "stable") {
				t.Fatal("wrong bootstrap decision")
			}
		})
	}
}

func TestPhasePreviewDiagnostic(t *testing.T) {
	for line, code := range map[string]string{
		"STORAGE A_OUT_UG_SELF_IO":           "A_PRE_OUT_UG_SELF_IO",
		"STORAGE B_OUT_UG_SELF_DENIED":       "B_PRE_OUT_UG_SELF_DENIED",
		"STORAGE A_OUT_UG_SELF_GRANT":        "A_PRE_OUT_UG_SELF_GRANT",
		"STORAGE A_OUT_UG_PROJECTION_IO raw": "NAS_SERVICE_PRECHECK",
		"STORAGE NAS_HANDOFF_CHANGED":        "NAS_PRE_CHANGED",
		"STORAGE A_UG_PSEUDO extra":          "NAS_SERVICE_PRECHECK",
		"STORAGE B_CUSTOM":                   "NAS_SERVICE_PRECHECK",
		"":                                   "NAS_SERVICE_PRECHECK",
	} {
		if phasePreviewStop(line) != code {
			t.Fatal("untrusted child diagnostic")
		}
	}
}
