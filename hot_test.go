package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func init() {
	// Тесты не должны трогать базу настоящего ядра на машине, где их запускают.
	d, err := os.MkdirTemp("", "xsub-core-test-")
	if err != nil {
		panic(err)
	}
	coreStateFile = filepath.Join(d, "core.json")
}

// fakeCore — «запущенное ядро»: перезапуск — это новая строка в restarts, команды
// api пишутся в журнал. Файл fail с именем команды заставляет её завершиться ошибкой.
type fakeCore struct {
	t   *testing.T
	dir string
}

func (f *fakeCore) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(f.dir, name))
	return string(b)
}
func (f *fakeCore) restarts() int { return strings.Count(f.read("restarts"), "\n") }

// commands — имена команд api с прошлого вызова.
func (f *fakeCore) commands() string {
	s := strings.Join(strings.Fields(f.read("log")), " ")
	os.Remove(filepath.Join(f.dir, "log"))
	return s
}

func newFakeCoreApp(t *testing.T) (*App, *fakeCore) {
	t.Helper()
	unixOnly(t)
	f := &fakeCore{t: t, dir: t.TempDir()}
	bin := filepath.Join(f.dir, "xray")
	script := fmt.Sprintf(`#!/bin/sh
[ "$1" = api ] || exit 0
echo "$2" >> %[1]s/log
[ "$(cat %[1]s/fail 2>/dev/null)" = "$2" ] && { echo boom; exit 1; }
exit 0
`, f.dir)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	c := fastConfig(t)
	c.dir, c.Xray.ConfDir, c.Xray.AssetDir = t.TempDir(), t.TempDir(), t.TempDir()
	c.Xray.Bin = bin
	c.Xray.RestartCmd = "echo r >> " + f.dir + "/restarts"
	c.Watch.StatsFile = ""
	c.Watch.RestartDelaySec = 0
	writeConf(t, c.Xray.ConfDir, map[string]string{
		"04_outbounds.json": `{"outbounds":[{"tag":"direct","protocol":"freedom"}]}`,
	})
	fakeStamp(t, func() string { return fmt.Sprintf("1:%d", f.restarts()) })
	oldDelay := retestDelay
	retestDelay = 0
	a, err := newApp(c)
	if err != nil {
		t.Fatal(err)
	}
	a.w.pr = xrayOverrideProbe{&fakeProbe{load: map[int]error{}, lat: map[int]int{}, online: true}, xrayProbe{c: c}}
	t.Cleanup(func() {
		a.waitSettle()
		retestDelay = oldDelay
	})
	return a, f
}

// xrayOverrideProbe — узлы проверяются понарошку, а закрепление идёт командой ядру.
type xrayOverrideProbe struct {
	*fakeProbe
	x xrayProbe
}

func (p xrayOverrideProbe) realTest(int) error             { return nil }
func (p xrayOverrideProbe) latency(port int) (int, error)  { return port, nil }
func (p xrayOverrideProbe) override(bal, tag string) error { return p.x.override(bal, tag) }

func fakeStamp(t *testing.T, stamp func() string) {
	t.Helper()
	s, st, sb := coreStampOf, coreStarted, coreSameBin
	coreStampOf = func(*Config) string { return stamp() }
	coreStarted = func(string) (time.Time, bool) { return time.Time{}, false }
	coreSameBin = func(*Config, string) bool { return true }
	coreForget()
	t.Cleanup(func() { coreStampOf, coreStarted, coreSameBin = s, st, sb; coreForget() })
}

func socksNode(tag, name string) Node {
	return Node{Tag: tag, Name: name, Outbound: map[string]any{"tag": tag, "protocol": "socks",
		"settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": 1080}}}}}
}

func mustApply(t *testing.T, a *App, nodes []Node, want applyKind) {
	t.Helper()
	opMu.Lock()
	kind, err := a.applyNodes(nodes, "тест", false)
	opMu.Unlock()
	if err != nil || kind != want {
		t.Fatalf("применение: kind=%v err=%v, ожидалось %v", kind, err, want)
	}
	a.waitSettle()
}

func TestHotApplyAvoidsRestart(t *testing.T) {
	a, f := newFakeCoreApp(t)
	na, nb, nc := socksNode("node-a", "A"), socksNode("node-b", "B"), socksNode("node-c", "C")
	mustApply(t, a, []Node{na, nb}, applyRestart) // что загружено в ядро, ещё неизвестно
	if f.restarts() != 1 {
		t.Fatalf("перезапусков %d", f.restarts())
	}
	f.commands()

	// Правка списка: только правила, затем сразу закрепление.
	if err := a.saveList(context.Background(), "vpn", "example.com\n", true); err != nil {
		t.Fatal(err)
	}
	a.waitSettle()
	if got := f.commands(); got != "adrules bo" {
		t.Fatalf("команды ядру: %q", got)
	}
	// Новый узел — в начале списка, прежний исчез: новые есть до смены правил, старый убран после.
	portB := a.w.node("node-b").TestPort
	mustApply(t, a, []Node{nc, nb}, applyHot)
	if got := f.commands(); !strings.HasPrefix(got, "rmi ado adi adrules rmo bo") {
		t.Fatalf("команды ядру: %q", got)
	}
	if p := a.w.node("node-b").TestPort; p != portB {
		t.Fatalf("порт оставшегося узла сменился: %d → %d", portB, p)
	}
	// Тот же тег с другими параметрами.
	nb2 := socksNode("node-b", "B")
	nb2.Outbound["settings"] = map[string]any{"servers": []any{map[string]any{"address": "127.0.0.2", "port": 1080}}}
	mustApply(t, a, []Node{nc, nb2}, applyHot)
	if got := f.commands(); !strings.HasPrefix(got, "rmo ado") || strings.Contains(got, "adrules") {
		t.Fatalf("команды ядру: %q", got)
	}
	if f.restarts() != 1 {
		t.Fatalf("лишние перезапуски: %d", f.restarts())
	}
	// Перезапуск самого xsub базу не теряет.
	corePending = nil
	mustApply(t, a, []Node{nc, nb}, applyHot)
}

func TestHotApplyFallsBackToRestart(t *testing.T) {
	a, f := newFakeCoreApp(t)
	na, nb := socksNode("node-a", "A"), socksNode("node-b", "B")
	mustApply(t, a, []Node{na}, applyRestart)
	mustApply(t, a, []Node{na, nb}, applyHot)

	// API ответил ошибкой.
	os.WriteFile(filepath.Join(f.dir, "fail"), []byte("adrules"), 0o600)
	mustApply(t, a, []Node{nb}, applyRestart)
	os.Remove(filepath.Join(f.dir, "fail"))
	mustApply(t, a, []Node{na, nb}, applyHot)

	// Чужой конфиг ядро читает только при старте.
	writeConf(t, a.c.Xray.ConfDir, map[string]string{"01_log.json": `{"log":{"loglevel":"warning"}}`})
	mustApply(t, a, []Node{nb}, applyRestart)

	// Установлено другое ядро, чем запущено.
	coreSameBin = func(*Config, string) bool { return false }
	mustApply(t, a, []Node{na, nb}, applyRestart)
	coreSameBin = func(*Config, string) bool { return true }

	// Ядро перезапустили без нас, и неизвестно когда.
	os.WriteFile(filepath.Join(f.dir, "restarts"), []byte("r\nr\nr\nr\nr\nr\nr\n"), 0o600)
	mustApply(t, a, []Node{nb}, applyRestart)

	// …а если известно, что позже всех правок, — загружено то, что на диске.
	os.WriteFile(filepath.Join(f.dir, "restarts"), []byte(strings.Repeat("r\n", 20)), 0o600)
	coreStarted = func(string) (time.Time, bool) { return time.Now().Add(time.Minute), true }
	mustApply(t, a, []Node{na, nb}, applyHot)
	os.Remove(coreStateFile)
	coreStarted = func(string) (time.Time, bool) { return time.Now().Add(-time.Minute), true }
	mustApply(t, a, []Node{nb}, applyRestart)
}

func TestHotApplyRefusesChangedGeo(t *testing.T) {
	a, _ := newFakeCoreApp(t)
	geo := filepath.Join(a.c.Xray.AssetDir, "G.dat")
	os.WriteFile(geo, []byte("v1"), 0o600)
	n := []Node{socksNode("node-a", "A")}
	mustApply(t, a, n, applyRestart)
	os.WriteFile(a.c.path("vpn.txt"), []byte("ext:G.dat:cat\n"), 0o600)
	mustApply(t, a, n, applyHot)
	os.WriteFile(geo, []byte("v2 длиннее"), 0o600)
	os.WriteFile(a.c.path("vpn.txt"), []byte("ext:G.dat:cat\nexample.com\n"), 0o600)
	mustApply(t, a, n, applyRestart)
	os.WriteFile(geo, []byte("v3 ещё длиннее"), 0o600)
	os.WriteFile(a.c.path("vpn.txt"), []byte("example.com\n"), 0o600)
	mustApply(t, a, n, applyHot) // на файл больше никто не ссылается
}

// geo-файлы и внешние списки обновились вместе — перезапуск один; ради файла, на
// который никто не ссылается, перезапуска нет.
func TestApplyDownloadsRestartsOnce(t *testing.T) {
	a, f := newFakeCoreApp(t)
	geo := filepath.Join(a.c.Xray.AssetDir, "g.dat")
	os.WriteFile(geo, []byte("v1"), 0o600)
	os.WriteFile(a.c.path("vpn.txt"), []byte("ext:g.dat:cat\n"), 0o600)
	mustApply(t, a, []Node{socksNode("node-a", "A")}, applyRestart)
	down := func(paths []string, lists bool, want int) {
		t.Helper()
		before := f.restarts()
		opMu.Lock()
		a.applyDownloads(paths, lists)
		opMu.Unlock()
		a.waitSettle()
		if got := f.restarts() - before; got != want {
			t.Fatalf("перезапусков %d, ожидалось %d", got, want)
		}
	}
	os.WriteFile(geo, []byte("v2 длиннее"), 0o600)
	os.WriteFile(a.c.path("direct.txt"), []byte("example.org\n"), 0o600) // «обновился внешний список»
	down([]string{geo}, true, 1)
	os.WriteFile(geo, []byte("v3 ещё длиннее"), 0o600)
	down([]string{geo}, true, 1) // списки по содержанию прежние — но файл используется
	down([]string{filepath.Join(a.c.Xray.AssetDir, "other.dat")}, false, 0)
	os.WriteFile(a.c.path("direct.txt"), []byte("example.net\n"), 0o600)
	down(nil, true, 0) // одни списки — на ходу
}

func TestPlanHotRejectsOtherSections(t *testing.T) {
	c := defaultConfig()
	r := []byte(`{"routing":{"domainStrategy":"AsIs","rules":[]}}`)
	x := []byte(`{"api":{"services":["RoutingService"]},"outbounds":[{"tag":"a"}]}`)
	for name, in := range map[string][4]string{
		"api":            {string(r), string(x), string(r), `{"api":{"services":["RoutingService","HandlerService"]},"outbounds":[{"tag":"a"}]}`},
		"observatory":    {string(r), string(x), string(r), `{"api":{"services":["RoutingService"]},"outbounds":[{"tag":"a"}],"observatory":{}}`},
		"domainStrategy": {string(r), string(x), `{"routing":{"domainStrategy":"IPIfNonMatch","rules":[]}}`, string(x)},
		"без тега":       {string(r), string(x), string(r), `{"api":{"services":["RoutingService"]},"outbounds":[{}]}`},
		"нет файла":      {string(r), "", string(r), string(x)},
	} {
		if _, err := planHot(c, []byte(in[0]), []byte(in[1]), []byte(in[2]), []byte(in[3])); err == nil {
			t.Errorf("%s: должно требовать перезапуска", name)
		}
	}
	x2 := []byte(`{"api":{"services":["RoutingService"]},"outbounds":[{"tag":"b"}]}`)
	if p, err := planHot(c, r, x, r, x2); err != nil || p.rules || len(p.addOut) != 1 || len(p.rmOut) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	c.Xray.ManageAPI = false
	if _, err := planHot(c, r, x, r, x2); err == nil {
		t.Fatal("чужая секция api: узлы на ходу менять нельзя")
	}
}

func TestAssignTestPorts(t *testing.T) {
	c := defaultConfig()
	c.Xray.ConfDir = t.TempDir()
	writeConf(t, c.Xray.ConfDir, map[string]string{xsubFile: `{"inbounds":[
		{"tag":"xsub-probe","port":10990},{"tag":"xsub-test-a","port":11000},
		{"tag":"xsub-test-b","port":11001},{"tag":"xsub-test-c","port":11002}]}`})
	nodes := []Node{{Tag: "node-new"}, {Tag: "node-c"}, {Tag: "node-a"}, {Tag: "node-new2"}}
	assignTestPorts(c, 0, nodes)
	var got []int
	for _, n := range nodes {
		got = append(got, n.testPort)
	}
	if !reflect.DeepEqual(got, []int{11001, 11002, 11000, 11003}) {
		t.Fatalf("порты: %v", got)
	}
	// Двенадцать групп занимают пробными входами 10990–11002.
	assignTestPorts(c, 12, nodes)
	for _, n := range nodes {
		if n.testPort <= 11002 {
			t.Fatalf("%s получил порт пробного входа группы: %d", n.Tag, n.testPort)
		}
	}
}

func TestGeoRefs(t *testing.T) {
	got := geoRefs([]byte(`{"domain":["ext:Site_x.dat:cat","geosite:tg","domain:geosite.example"],"ip":["!geoip:ru","ext-ip:my.dat:z"]}`))
	want := map[string]bool{"site_x.dat": true, "geosite.dat": true, "geoip.dat": true, "my.dat": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}

func TestHelperCmd(t *testing.T) {
	for cmd, want := range map[string]bool{
		"xray\x00api\x00bo\x00": true, "xray\x00run\x00-test\x00-confdir\x00/x\x00": true, "xray\x00version\x00": true,
		"/opt/sbin/xray\x00run\x00-confdir\x00/opt/etc/xray/configs\x00": false, "xray\x00": false, "": false,
	} {
		if helperCmd(cmd) != want {
			t.Errorf("%q: %v", cmd, !want)
		}
	}
}

// Неудачное применение возвращает удалённую группу вместе с её списком.
func TestSaveGroupsRollbackKeepsLists(t *testing.T) {
	a, _ := newFakeCoreApp(t)
	gs := []Group{{ID: "g1", Name: "Один", Filter: "A"}, {ID: "g2", Name: "Два", Filter: "A"}}
	mustApply(t, a, []Node{socksNode("node-a", "A")}, applyRestart)
	if err := a.saveGroups(gs, map[string]string{"g1": "one.example\n", "g2": "two.example\n"}, true); err != nil {
		t.Fatal(err)
	}
	a.waitSettle()
	good := a.c.Xray.RestartCmd
	a.c.Xray.RestartCmd = "false"
	coreSameBin = func(*Config, string) bool { return false }
	if err := a.saveGroups([]Group{gs[0], {ID: "g3", Name: "Три", Filter: "A"}}, nil, true); err == nil {
		t.Fatal("применение должно было не удаться")
	}
	if b, _ := os.ReadFile(a.c.path("group-g2.txt")); string(b) != "two.example\n" {
		t.Fatalf("список удалённой группы потерян: %q", b)
	}
	if _, err := os.Stat(a.c.path("group-g3.txt")); err == nil {
		t.Fatal("остался список группы, которой нет")
	}
	a.c.Xray.RestartCmd = good
	if err := a.saveGroups(gs[:1], nil, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.c.path("group-g2.txt")); err == nil {
		t.Fatal("после удачного удаления группы список должен исчезнуть")
	}
}

func TestHealNoticesForeignConfig(t *testing.T) {
	a, f := newFakeCoreApp(t)
	mustApply(t, a, []Node{socksNode("node-a", "A")}, applyRestart)
	heal := func() { a.heal(); a.waitSettle() }
	heal()
	if f.restarts() != 1 {
		t.Fatal("без изменений восстанавливать нечего")
	}
	// Пользователь очистил 04_outbounds.json: тег direct исчез.
	writeConf(t, a.c.Xray.ConfDir, map[string]string{"04_outbounds.json": `{"outbounds":[]}`})
	heal()
	b, _ := os.ReadFile(filepath.Join(a.c.Xray.ConfDir, routingFile))
	if strings.Contains(string(b), `"outboundTag": "direct"`) || !strings.Contains(string(b), ownDirect) {
		t.Fatalf("конфиг ссылается на исчезнувший direct: %s", b)
	}
	if f.restarts() != 2 {
		t.Fatalf("перезапусков %d", f.restarts())
	}
	// Правка, от которой конфиг xsub не зависит, перезапуска не вызывает.
	writeConf(t, a.c.Xray.ConfDir, map[string]string{"01_log.json": `{"log":{}}`})
	heal()
	heal()
	if f.restarts() != 2 {
		t.Fatalf("лишний перезапуск: %d", f.restarts())
	}
}

func TestPinSurvivesRestart(t *testing.T) {
	a, _ := newFakeCoreApp(t)
	nodes := []Node{socksNode("node-a", "A"), socksNode("node-b", "B")}
	mustApply(t, a, nodes, applyRestart)
	if err := a.w.pin("", "node-b"); err != nil {
		t.Fatal(err)
	}
	// Новый процесс xsub: ядро и конфиг прежние.
	b, err := newApp(a.c)
	if err != nil {
		t.Fatal(err)
	}
	b.w.pr = a.w.pr
	t.Cleanup(b.waitSettle)
	mustApply(t, b, nodes, applyNone)
	st := b.w.status().Targets[0]
	if st.Active != "node-b" || !st.Pinned {
		t.Fatalf("ручной выбор потерян: %+v", st)
	}
	if err := b.w.unpin(""); err != nil {
		t.Fatal(err)
	}
	if w := newWatcher(a.c); len(w.pins) != 0 {
		t.Fatalf("снятый выбор остался в файле: %v", w.pins)
	}
}

func TestPinForgottenWithGroup(t *testing.T) {
	c := defaultConfig()
	c.dir, c.Watch.StatsFile = t.TempDir(), ""
	w := newWatcher(c)
	w.pr = &fakeProbe{bo: map[string]string{}}
	nodes := []Node{mkNode("node-a", "A")}
	defs := []TargetDef{{Name: "основной"}, {ID: "g1", Name: "Г", Tags: []string{"node-a"}}}
	w.setNodes(nodes, nil, defs)
	if err := w.pin("g1", "node-a"); err != nil {
		t.Fatal(err)
	}
	w.setNodes(nil, nil, nil) // узлов временно нет — выбор хранится
	if newWatcher(c).pins["g1"] != "node-a" {
		t.Fatal("выбор потерян вместе с узлами")
	}
	w.setNodes(nodes, nil, defs[:1])
	w.setNodes(nodes, nil, defs)
	if w.status().Targets[1].Pinned || len(newWatcher(c).pins) != 0 {
		t.Fatal("новая группа с тем же id унаследовала чужой выбор")
	}
}

// Роутер включили, провайдера ещё нет: ручной выбор не теряется.
func TestRepinKeepsPinWithoutInternet(t *testing.T) {
	old := retestDelay
	retestDelay = 0
	t.Cleanup(func() { retestDelay = old })
	f := &fakeProbe{load: map[int]error{10990: fmt.Errorf("нет сети"), 11000: nil, 11001: nil}, lat: map[int]int{11000: 1, 11001: 2}, bo: map[string]string{}}
	w := newTestWatcher(f, []Node{mkNode("node-a", "A"), mkNode("node-b", "B")}, nil)
	if err := w.pin("", "node-b"); err != nil {
		t.Fatal(err)
	}
	w.repin("тест")
	if got := w.status().Targets[0]; got.Active != "node-b" || !got.Pinned {
		t.Fatalf("без интернета выбор снят: %+v", got)
	}
	f.online = true // сеть есть, а узел не работает — выбираем другой
	w.repin("тест")
	if got := w.status().Targets[0]; got.Active != "node-a" || got.Pinned {
		t.Fatalf("залипший узел не сменён: %+v", got)
	}
}

func TestBackupTestURL(t *testing.T) {
	var ranges []string
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ranges = append(ranges, r.Header.Get("Range"))
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader(strings.Repeat("x", 100_000)))
	}))
	defer ok.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer bad.Close()
	c := defaultConfig()
	p := xrayProbe{c: c}
	if err := p.load(http.DefaultClient, bad.URL); err == nil {
		t.Fatal("403 не должен считаться удачей")
	}
	if err := p.load(http.DefaultClient, ok.URL); err != nil {
		t.Fatal(err)
	}
	if len(ranges) != 1 || ranges[0] != "bytes=0-32767" {
		t.Fatalf("Range: %v", ranges)
	}
	// Запасной адрес по умолчанию — только к стандартному test_url.
	for body, want := range map[string]int{
		`{"password":"x"}`: 1,
		`{"password":"x","watchdog":{"test_url":"https://my.example/f"}}`:                                  0,
		`{"password":"x","watchdog":{"backup_test_urls":[]}}`:                                              0,
		`{"password":"x","watchdog":{"test_url":"https://my.example/f","backup_test_urls":["https://b"]}}`: 1,
	} {
		f := filepath.Join(t.TempDir(), "config.json")
		os.WriteFile(f, []byte(body), 0o600)
		c, err := loadConfig(f)
		if err != nil || len(c.Watch.BackupTestURLs) != want {
			t.Errorf("%s: %v %v", body, c.Watch.BackupTestURLs, err)
		}
	}
}

// Сведения о процессе из /proc — на себе самом.
func TestProcStartedSameBin(t *testing.T) {
	if _, err := os.Stat("/proc/uptime"); err != nil {
		t.Skip("нет /proc")
	}
	comm, _ := os.ReadFile("/proc/self/comm")
	stamp := scanProcStamp(strings.TrimSpace(string(comm)))
	if !strings.Contains(","+stamp, fmt.Sprintf(",%d:", os.Getpid())) {
		t.Fatalf("в отпечатке %q нет своего процесса %d", stamp, os.Getpid())
	}
	at, ok := procStarted(stamp)
	if age := time.Since(at); !ok || age < 0 || age > 10*time.Minute {
		t.Fatalf("время запуска %v (ok=%v)", at, ok)
	}
	exe, _ := os.Executable()
	c := defaultConfig()
	c.Xray.Bin = exe
	self := fmt.Sprintf("%d:1", os.Getpid())
	if !procSameBin(c, self) {
		t.Fatal("свой файл не узнан")
	}
	c.Xray.Bin = "/bin/sh"
	if procSameBin(c, self) {
		t.Fatal("чужой файл принят за свой")
	}
}
