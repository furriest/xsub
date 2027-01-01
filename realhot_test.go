package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// socksSite — SOCKS5-сервер в роли узла: любой адрес открывает сам и отвечает своим
// именем, поэтому по ответу видно, через какой узел прошёл запрос.
func socksSite(t *testing.T, name string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	serve := func(c net.Conn) {
		defer c.Close()
		br := bufio.NewReader(c)
		h := make([]byte, 2)
		if _, err := io.ReadFull(br, h); err != nil {
			return
		}
		io.CopyN(io.Discard, br, int64(h[1]))
		c.Write([]byte{5, 0})
		req := make([]byte, 4)
		if _, err := io.ReadFull(br, req); err != nil {
			return
		}
		n := int64(4)
		switch req[3] {
		case 3:
			l, _ := br.ReadByte()
			n = int64(l)
		case 4:
			n = 16
		}
		io.CopyN(io.Discard, br, n+2)
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		r, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if r.URL.Path == "/slow" {
			fmt.Fprint(c, "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n")
			for i := 0; i < 40; i++ {
				if _, err := c.Write([]byte("x")); err != nil {
					return
				}
				time.Sleep(200 * time.Millisecond)
			}
			return
		}
		body := name + strings.Repeat(" ", 2000)
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// Весь путь на настоящем ядре: списки и узлы меняются без перезапуска, ручной выбор
// держится, открытое соединение не рвётся.
func TestRealXrayHotApply(t *testing.T) {
	c := realXray(t)
	dir := t.TempDir()
	in := freePort(t)
	c.Xray.APIListen = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	c.Xray.ProbePort, c.Xray.TestPortBase = 23990, 24000
	c.Xray.ObservatoryURL = "http://obs.test/"
	c.Watch.TestURL, c.Watch.LatencyURL, c.Watch.TestBytes = "http://load.test/", "http://lat.test/", 1024
	c.Watch.RestartDelaySec = 0
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "DIRECT") }))
	defer direct.Close()
	c.Watch.DirectURLs = []string{direct.URL}
	writeConf(t, c.Xray.ConfDir, map[string]string{
		"03_inbounds.json":  fmt.Sprintf(`{"inbounds":[{"tag":"in","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}]}`, in),
		"04_outbounds.json": fmt.Sprintf(`{"outbounds":[{"tag":"direct","protocol":"freedom","settings":{"redirect":"%s"}}]}`, strings.TrimPrefix(direct.URL, "http://")),
	})
	pidFile, restarts := filepath.Join(dir, "pid"), filepath.Join(dir, "restarts")
	restart := filepath.Join(dir, "restart.sh")
	os.WriteFile(restart, []byte(fmt.Sprintf("#!/bin/sh\n[ -f %[1]s ] && kill $(cat %[1]s) && sleep 1\necho r >> %[2]s\n%[3]s run -confdir %[4]s >%[5]s/xray.log 2>&1 &\necho $! > %[1]s\n",
		pidFile, restarts, c.Xray.Bin, c.Xray.ConfDir, dir)), 0o755)
	c.Xray.RestartCmd = restart
	t.Cleanup(func() { _, _ = runRestartCmd(context.Background(), "kill $(cat "+pidFile+")") })
	fakeStamp(t, func() string {
		b, _ := os.ReadFile(pidFile)
		if len(b) == 0 {
			return ""
		}
		return strings.TrimSpace(string(b)) + ":1"
	})
	count := func() int { b, _ := os.ReadFile(restarts); return strings.Count(string(b), "r\n") }

	pa, pb, pc := socksSite(t, "A"), socksSite(t, "B"), socksSite(t, "C")
	a, err := newApp(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.waitSettle)
	node := func(name string, port int) Node {
		tag := "node-" + strings.ToLower(name)
		return Node{Tag: tag, Name: name, Proto: "socks", Address: "127.0.0.1", Port: port, Outbound: map[string]any{
			"tag": tag, "protocol": "socks",
			"settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": port}}}}}
	}
	setNodes := func(nodes ...Node) {
		t.Helper()
		opMu.Lock()
		err := a.apply(nodes, "тест", false)
		opMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if len(a.badNodes) > 0 {
			t.Fatalf("узлы отсеяны: %v", a.badNodes)
		}
		a.waitSettle()
	}
	get := func(host string) string {
		t.Helper()
		resp, err := socksClient(in, 5*time.Second).Get("http://" + host + "/")
		if err != nil {
			return err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return strings.TrimSpace(string(b))
	}
	tagOf := func(name string) (string, int) {
		t.Helper()
		for _, n := range a.w.status().Nodes {
			if n.Name == name {
				return n.Tag, n.TestPort
			}
		}
		t.Fatalf("нет узла %s", name)
		return "", 0
	}

	os.WriteFile(c.path("vpn.txt"), []byte("one.test\n"), 0o600)
	setNodes(node("A", pa), node("B", pb))
	tagB, portB := tagOf("B")
	if err := a.w.pin("", tagB); err != nil {
		t.Fatal(err)
	}
	if x, y := get("one.test"), get("two.test"); x != "B" || y != "DIRECT" {
		log, _ := os.ReadFile(filepath.Join(dir, "xray.log"))
		t.Fatalf("исходное состояние: %q %q\n%s", x, y, tail(string(log), 10))
	}

	slow := make(chan int64, 1)
	go func() {
		resp, err := socksClient(in, 30*time.Second).Get("http://one.test/slow")
		if err != nil {
			slow <- -1
			return
		}
		n, _ := io.Copy(io.Discard, resp.Body)
		slow <- n
	}()
	time.Sleep(500 * time.Millisecond)

	// Список.
	if err := a.saveList(context.Background(), "vpn", "one.test\ntwo.test\n", true); err != nil {
		t.Fatal(err)
	}
	a.waitSettle()
	if x, y := get("one.test"), get("two.test"); x != "B" || y != "B" {
		t.Fatalf("после правки списка: %q %q", x, y)
	}
	// Группа со своим фильтром и списком.
	if err := a.saveGroups([]Group{{ID: "g1", Name: "Г", Filter: "^A$"}}, map[string]string{"g1": "grp.test\n"}, true); err != nil {
		t.Fatal(err)
	}
	a.waitSettle()
	if x, y := get("grp.test"), get("one.test"); x != "A" || y != "B" {
		t.Fatalf("после добавления группы: %q %q", x, y)
	}
	// Узлы: A исчез, C появился в начале; группа переезжает на C.
	if err := a.saveGroups([]Group{{ID: "g1", Name: "Г", Filter: "^[AC]$"}}, nil, true); err != nil {
		t.Fatal(err)
	}
	a.waitSettle()
	setNodes(node("C", pc), node("B", pb))
	if x, y := get("grp.test"), get("one.test"); x != "C" || y != "B" {
		t.Fatalf("после смены узлов: %q %q", x, y)
	}
	if _, p := tagOf("B"); p != portB {
		t.Fatalf("порт B сменился: %d → %d", portB, p)
	}
	if n := <-slow; n != 40 {
		t.Fatalf("открытое соединение оборвалось: %d из 40 байт", n)
	}
	if n := count(); n != 1 {
		t.Fatalf("перезапусков ядра: %d, ожидался один — первый", n)
	}
	if st := a.w.status().Targets[0]; st.Active != tagB || !st.Pinned {
		t.Fatalf("ручной выбор: %+v", st)
	}

	// После обычного перезапуска с теми же файлами маршруты те же.
	opMu.Lock()
	was := xrayStartTime(c)
	if err := restartXray(c); err != nil {
		t.Fatal(err)
	}
	a.scheduleSettle("тест", true, was)
	opMu.Unlock()
	a.waitSettle()
	if x, y, z := get("grp.test"), get("one.test"), get("other.test"); x != "C" || y != "B" || z != "DIRECT" {
		t.Fatalf("после перезапуска: %q %q %q", x, y, z)
	}
}
