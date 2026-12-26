package main

import (
	"strings"
	"testing"
)

func TestServiceIdentity(t *testing.T) {
	const status = "Uid:\t1000 1000 1000 1000\nGid:\t1000 1000 1000 1000\nGroups: \nNoNewPrivs: 1\nCapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapBnd: 0000000000000000\nCapAmb: 0000000000000000\n"
	if !serviceIdentity(status) {
		t.Fatal("valid process rejected")
	}
	for _, field := range strings.Split(strings.TrimSpace(status), "\n") {
		for _, bad := range []string{"", field + " 1"} {
			if serviceIdentity(strings.Replace(status, field, bad, 1)) {
				t.Fatalf("accepted incorrect field %s", field)
			}
		}
	}
}
