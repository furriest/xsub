package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Проверка на настоящем ядре: XSUB_TEST_XRAY=/путь/к/xray go test -run RealXray.
// Без переменной пропускается. XSUB_XRAY_FLAT=1/0 — какую форму ядро обязано
// потребовать (26.12.22 — плоскую, старые — вложенную).
func realXray(t *testing.T) *Config {
	t.Helper()
	bin := os.Getenv("XSUB_TEST_XRAY")
	if bin == "" {
		t.Skip("нет XSUB_TEST_XRAY")
	}
	c := defaultConfig()
	c.dir = t.TempDir()
	c.Xray.Bin = bin
	c.Xray.ConfDir = t.TempDir()
	c.Xray.AssetDir = t.TempDir()
	c.Watch.StatsFile = ""
	return c
}

func realLinks(t *testing.T) []Node {
	t.Helper()
	vmess := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"VM","add":"vm.example.com","port":"443","id":"`+tUUID+`","aid":"0","scy":"auto","net":"ws","type":"none","host":"vm.example.com","path":"/ws","tls":"tls","sni":"vm.example.com"}`))
	ss := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:secret")) + "@ss.example.com:8388#SS"
	links := []string{
		"vless://" + tUUID + "@nl.example.com:443?encryption=none&security=reality&sni=a.example&pbk=4oPjFhCGYBbtVD2aCoA4x3EULVckDGWQYjvci2tp6Jo&fp=chrome&flow=xtls-rprx-vision#VLESS",
		vmess,
		"trojan://secret@tr.example.com:443?security=tls&sni=tr.example.com#TROJAN",
		ss,
		"socks5://user:pass@203.0.113.5:1080#SOCKS",
		"socks5://203.0.113.6:1080#SOCKS-NOAUTH",
		"http://user:pass@203.0.113.7:3128#HTTP",
		"hysteria2://secret@hy.example.com:443?sni=hy.example.com#HY2",
	}
	var nodes []Node
	for _, l := range links {
		n, err := parseLink(l, nil)
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
		nodes = append(nodes, n)
	}
	return nodes
}

func TestRealXrayNodeForms(t *testing.T) {
	c := realXray(t)
	flat := xrayWantsFlat(c)
	if want := os.Getenv("XSUB_XRAY_FLAT"); want != "" && (want == "1") != flat {
		t.Fatalf("ядро %s: плоская форма=%v, ожидалось %s", c.Xray.Bin, flat, want)
	}
	for _, n := range withOutboundForm(realLinks(t), flat) {
		n.Outbound["tag"] = "t"
		err := testOutbounds(c, []Node{n})
		if err != nil && n.Proto == "hysteria2" && !flat {
			t.Logf("%s: старое ядро без hysteria — в apply такой узел отсеивается", n.Name)
			continue
		}
		if err != nil {
			t.Errorf("%s (%s): ядро не приняло узел: %v\n%s", n.Name, n.Proto, err, mustMarshal(n.Outbound))
		}
	}
}

// Весь 07_xsub.json и 05_routing.json, как их пишет apply, — тем же ядром.
func TestRealXrayGeneratedConfig(t *testing.T) {
	c := realXray(t)
	env, err := scanEnv(c)
	if err != nil {
		t.Fatal(err)
	}
	// Как в apply: validateNodes приводит форму под ядро и отсеивает то, чего оно не знает.
	nodes, bad := validateNodes(c, realLinks(t))
	for _, b := range bad {
		t.Logf("отсеян: %s", b)
	}
	if err := saveGroupsForTest(c, []Group{{ID: "g1", Name: "G", Filter: "SOCKS", Mode: GroupStrict}}); err != nil {
		t.Fatal(err)
	}
	rs, lerrs, err := readRouting(c)
	if err != nil || len(lerrs) > 0 {
		t.Fatalf("readRouting: %v %v", err, lerrs)
	}
	routing, xsub, err := generate(c, env, nodes, nil, rs)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, routingFile), routing, 0o600)
	_ = os.WriteFile(filepath.Join(dir, xsubFile), xsub, 0o600)
	if err := xrayTest(c, dir); err != nil {
		t.Fatalf("ядро не приняло конфиг xsub: %v", err)
	}
}

func saveGroupsForTest(c *Config, gs []Group) error {
	b, err := marshal(gs)
	if err != nil {
		return err
	}
	return os.WriteFile(c.path(groupsFile), b, 0o600)
}

// migrateForeignForTest переводит outbound'ы чужих конфигов (04_outbounds.json
// XKeen) в плоскую форму, если ядро её требует: на роутере это делает
// пользователь по подсказке диагностики, в тесте — за него.
func migrateForeignForTest(t *testing.T, c *Config) {
	t.Helper()
	if !xrayWantsFlat(c) {
		return
	}
	files, _ := filepath.Glob(filepath.Join(c.Xray.ConfDir, "*.json"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var conf map[string]any
		if json.Unmarshal(stripJSONComments(b), &conf) != nil {
			continue
		}
		obs, _ := conf["outbounds"].([]any)
		if len(obs) == 0 {
			continue
		}
		for i, o := range obs {
			if m, _ := o.(map[string]any); m != nil {
				if cp, _, ok := convertOutbound(m, true); ok {
					obs[i] = cp
				}
			}
		}
		if err := os.WriteFile(f, mustMarshal(conf), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// xsub -fix-outbounds: чужой 04_outbounds.json переводится в форму ядра с копией
// исходного; свой 07_xsub.json не трогается; повторный запуск ничего не меняет.
func TestRealXrayFixForeignOutbounds(t *testing.T) {
	c := realXray(t)
	nestedXsub := `{"outbounds":[{"tag":"node-x","protocol":"vless","settings":{"vnext":[{"address":"a.example","port":443,"users":[{"id":"` + tUUID + `","encryption":"none"}]}]}}]}`
	writeConf(t, c.Xray.ConfDir, map[string]string{
		"04_outbounds.json": "// комментарий XKeen\n" + testOutboundsConf,
		xsubFile:            nestedXsub,
	})
	lines, err := fixForeignOutbounds(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(lines)
	if !xrayWantsFlat(c) {
		return // старое ядро: менять нечего, проверено выводом выше
	}
	if old := nestedForeign(c); len(old) != 0 {
		t.Fatalf("после исправления осталась вложенная форма: %v", old)
	}
	dir := t.TempDir()
	b, _ := os.ReadFile(filepath.Join(c.Xray.ConfDir, "04_outbounds.json"))
	_ = os.WriteFile(filepath.Join(dir, "04_outbounds.json"), b, 0o600)
	if err := xrayTest(c, dir); err != nil {
		t.Fatalf("исправленный 04_outbounds.json ядро не приняло: %v", err)
	}
	if x, _ := os.ReadFile(filepath.Join(c.Xray.ConfDir, xsubFile)); string(x) != nestedXsub {
		t.Fatal("07_xsub.json изменён — свои файлы переписывает apply, не эта команда")
	}
	baks, _ := filepath.Glob(c.path("backup/foreign/04_outbounds.json.*"))
	if len(baks) != 1 {
		t.Fatalf("копий исходного файла: %d", len(baks))
	}
	if orig, _ := os.ReadFile(baks[0]); string(orig) != "// комментарий XKeen\n"+testOutboundsConf {
		t.Fatal("копия не совпадает с исходным файлом")
	}
	again, err := fixForeignOutbounds(c)
	if err != nil || len(again) != 1 || len(nestedForeign(c)) != 0 {
		t.Fatalf("повторный запуск: %v %v", again, err)
	}
}
