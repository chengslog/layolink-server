package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAX9000Transaction(t *testing.T) {
	sh := "sh"
	if runtime.GOOS == "windows" {
		sh = filepath.Join(os.Getenv("ProgramFiles"), "Git", "bin", "sh.exe")
		if _, err := os.Stat(sh); err != nil {
			t.Skip("Git sh required for the isolated fw3 test on Windows")
		}
	}
	dir := t.TempDir()
	must(os.MkdirAll(filepath.Join(dir, "etc", "config"), 0700))
	must(os.Mkdir(filepath.Join(dir, "tmp"), 0700))
	mock, err := os.ReadFile("ci/ax9000-fixture.sh")
	must(err)
	// No real system paths or device utilities in the fixture.
	script := strings.NewReplacer("/etc/init.d/firewall", "enabled", "/etc/", "./etc/", "/tmp/", "./tmp/", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PATH=$PATH").Replace(ax9000Script)
	script = string(mock) + "\n" + script
	write := func(name, data string) { must(os.WriteFile(filepath.Join(dir, name), []byte(data), 0600)) }
	read := func(name string) string { b, err := os.ReadFile(filepath.Join(dir, name)); must(err); return string(b) }
	clearFlag := func(name string) { must(os.Remove(filepath.Join(dir, name))) }
	const firewall = "etc/config/firewall"
	const anchor = `# Keep this comment
config rule 'layolink_v6'
    option name 'Layolink-NAS-18443'
    option family 'ipv6'
    option src 'wan'
    option dest 'lan'
    option proto 'tcp'
    option dest_ip '::ab/::ffff:ffff:ffff:ffff'
    option dest_port '18443'
    option target 'ACCEPT'

config defaults 'defaults'
    option forward 'REJECT'
`
	write(firewall, anchor)
	write("unrelated", "-A zone_wan_forward -p tcp -m tcp --dport 21010:21020 -j ACCEPT\n")
	write("live", "")
	invoke := func(op, proto, port, expect string) string {
		t.Helper()
		cmd := exec.Command(sh, "-s", "--", op, proto, port, "192.168.7.21", "18443")
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader(script)
		var output, stderr bytes.Buffer
		cmd.Stdout = &output
		cmd.Stderr = &stderr
		err := cmd.Run()
		out := strings.ReplaceAll(output.String(), "\r\n", "\n")
		_, code := decodePorts(out, err == nil)
		if code != expect {
			t.Fatalf("%s %s %s: got %q, want %q, output %q, stderr %q", op, proto, port, code, expect, out, stderr.String())
		}
		if !strings.HasPrefix(read(firewall), anchor) {
			t.Fatal("changed a foreign section")
		}
		if files, err := os.ReadDir(filepath.Join(dir, "tmp")); err != nil || len(files) > 0 {
			t.Fatal("lock or staging data left behind")
		}
		return out
	}
	inspect := func() string { return invoke("inspect", "none", "0", "") }
	if inspect() != "LLPORTS 1\nOK\n" {
		t.Fatal("unexpected baseline")
	}
	for _, tc := range []struct{ flag, reason string }{
		{"off", "profile"}, {"pending", "busy"}, {"other-device", "lease"},
		{"ipv4-leak", "drift"}, {"block-insert", "apply"}, {"break-after-insert", "apply"},
	} {
		write(tc.flag, "")
		invoke("open", "tcp", "22001", "port_"+tc.reason)
		if read(firewall) != anchor || read("live") != "" {
			t.Fatal("incomplete rollback: " + tc.flag)
		}
		clearFlag(tc.flag)
	}
	invoke("open", "tcp", "21011", "port_conflict")
	invoke("open", "tcp", "22001", "")
	invoke("open", "tcp", "22001", "port_conflict")
	invoke("open", "udp", "22001", "")
	if !strings.Contains(inspect(), "tcp 22001 open\nudp 22001 open") {
		t.Fatal("both protocols should be active")
	}
	before, live := read(firewall), read("live")
	write("block-delete", "")
	invoke("close", "tcp", "22001", "port_apply")
	if read(firewall) != before || read("live") != live {
		t.Fatal("delete rollback changed rules")
	}
	clearFlag("block-delete")
	write("other-device", "")
	invoke("close", "tcp", "22001", "")
	if strings.Contains(read("live"), "tcp-22001") || !strings.Contains(read("live"), "udp-22001") {
		t.Fatal("removed wrong rule")
	}
	clearFlag("other-device")
	write("live", "")
	if !strings.Contains(inspect(), "udp 22001 partial") {
		t.Fatal("configuration-only rule must be reported")
	}
	invoke("close", "udp", "22001", "")
	if read(firewall) != anchor {
		t.Fatal("adding and closing rules changed unrelated file contents")
	}
	write("live", live)
	if !strings.Contains(inspect(), "tcp 22001 partial") {
		t.Fatal("runtime-only rule must be reported")
	}
	invoke("close", "tcp", "22001", "")
	invoke("close", "udp", "22001", "")
	write(firewall, strings.Replace(before, "option dest_port '22001'", "option dest_port '22002'", 1))
	changed := read(firewall)
	invoke("close", "tcp", "22001", "port_drift")
	if read(firewall) != changed {
		t.Fatal("altered section was overwritten")
	}
}
