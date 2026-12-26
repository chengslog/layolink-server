package main

import (
	"encoding/json"
	"fmt"
	"os"
	"syscall"
	"testing"
)

func TestAppOutputFailures(t *testing.T) {
	appWrite("create", nil)
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{syscall.EACCES, "denied"}, {syscall.EPERM, "denied"},
		{syscall.EROFS, "readonly"}, {syscall.EDQUOT, "quota"}, {syscall.ENOSPC, "space"},
		{syscall.EOPNOTSUPP, "unsupported"}, {syscall.EIO, "unknown"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			defer func() {
				p, ok := recover().(problem)
				if !ok || p.status != 503 {
					t.Fatal("missing typed error")
				}
				out, err := json.Marshal(p.data)
				want := fmt.Sprintf("{\"error\":\"apps_write\",\"failure\":{\"reason\":%q,\"step\":\"stage\"}}", tc.reason)
				var decoded M
				if err != nil || json.Unmarshal(out, &decoded) != nil {
					t.Fatal("invalid response")
				}
				reencoded, _ := json.Marshal(decoded)
				if string(reencoded) != want {
					t.Fatal("unexpected response data")
				}
			}()
			appWrite("stage", fmt.Errorf("private detail: %w", &os.PathError{Op: "mkdir", Path: "/sensitive/hidden", Err: tc.err}))
		})
	}
}
