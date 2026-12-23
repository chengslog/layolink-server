package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestRequestHashCompatibility(t *testing.T) {
	js := `{"id":"测试","items":[1.2,0,10,"a/b","<&>"],"after":0}`
	ios := `{ "id":"\u6d4b\u8bd5", "items":[1.200,-0,1e1,"a\/b","\u003c\u0026\u003e"],"after":0.0 }`
	if requestHash([]byte(ios)) != hash(js) || requestHash([]byte(js)) != hash(js) {
		t.Fatal("changed old JSON.stringify replay identity")
	}
	if requestHash([]byte(`{"n":1,"after":0}`)) == requestHash([]byte(`{"after":0,"n":1}`)) {
		t.Fatal("reordered properties must not replay as the original request")
	}
}

// This adapter only exists in the test binary. Production has no cleartext listener.
func TestMain(m *testing.M) {
	if os.Getenv("GO_PROTOCOL_ADAPTER") != "yes" {
		os.Exit(m.Run())
	}
	dir := os.Getenv("DATA_DIR")
	if len(os.Args) == 3 && os.Args[1] == "import-cold" {
		must(os.Mkdir(dir, 0700))
		require(migrate(os.Args[2], dir))
		return
	}
	s := openStore(filepath.Join(dir, "sync.db"))
	defer s.Close()
	if len(os.Args) == 1 {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		must(err)
		fmt.Println("ready", l.Addr().(*net.TCPAddr).Port)
		must(http.Serve(l, s.syncHandler(&activity{})))
		return
	}
	args := append(os.Args, "", "")
	cmd, id, arg := args[1], args[2], args[3]
	if cmd == "backup" {
		_, err := s.Exec("VACUUM INTO ?", id)
		must(err)
		return
	}
	res := s.atomic(func(t tx) M { return t.admin(cmd, id, arg) })
	if cmd == "register" {
		file := hash(id) + ".token"
		must(os.WriteFile(filepath.Join(dir, file), []byte(str(res["token"])), 0600))
		fmt.Println(file)
	}
}
