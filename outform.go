// Форма outbound'ов узлов: вложенная (settings.vnext / settings.servers) или
// плоская (address, port, id… прямо в settings).
//
// Xray 26.12.22 убрал вложенную форму у VLESS, VMess, Trojan, Shadowsocks, SOCKS
// и HTTP: конфиг с ней не загружается вовсе, и после обновления ядра Xray не
// стартовал. Плоскую форму ядра понимают с разных версий (VLESS и VMess раньше,
// SOCKS позже), поэтому по номеру версии её не угадываем: спрашиваем само
// установленное ядро через xray -test. Пока оно принимает вложенную форму, пишем
// вложенную, как всегда; перестало — пишем плоскую. Узлы из подписок приходят в
// любой из двух (панели тоже переходят на плоскую) и приводятся к нужной здесь.

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var outForm = struct {
	mu   sync.Mutex
	key  string // путь, размер и время изменения ядра, для которого решено
	flat bool
}{}

// xrayWantsFlat — установленное ядро не принимает вложенную форму, но принимает плоскую.
// Решение кэшируется до замены файла ядра: каждая проверка — запуск xray -test.
func xrayWantsFlat(c *Config) bool {
	fi, err := os.Stat(c.Xray.Bin)
	if err != nil {
		return false
	}
	key := fmt.Sprintf("%s|%d|%d", c.Xray.Bin, fi.Size(), fi.ModTime().UnixNano())
	outForm.mu.Lock()
	defer outForm.mu.Unlock()
	if outForm.key == key {
		return outForm.flat
	}
	probe := func(settings map[string]any) error {
		ob := map[string]any{"tag": "xsub-form-probe", "protocol": "vless", "settings": settings}
		return testOutbounds(c, []Node{{Outbound: ob}})
	}
	const id = "00000000-0000-4000-8000-000000000001"
	user := map[string]any{"id": id, "encryption": "none"}
	nestedErr := probe(map[string]any{"vnext": []any{map[string]any{"address": "127.0.0.1", "port": 1, "users": []any{user}}}})
	flat := false
	if nestedErr != nil {
		// Вложенную не принял — плоская должна пройти; иначе ядро сломано
		// по другой причине, и менять форму бессмысленно.
		flat = probe(map[string]any{"address": "127.0.0.1", "port": 1, "id": id, "encryption": "none"}) == nil
	}
	outForm.key, outForm.flat = key, flat
	if flat {
		lg.Printf("ядро Xray не принимает вложенную форму outbound (settings.vnext/servers) — узлы пишутся в плоской")
	}
	return flat
}

// nestKey — где во вложенной форме лежат серверы протокола и есть ли у сервера список users.
var nestKey = map[string]struct {
	list  string
	users bool
}{
	"vless":       {"vnext", true},
	"vmess":       {"vnext", true},
	"trojan":      {"servers", false},
	"shadowsocks": {"servers", false},
	"socks":       {"servers", true},
	"http":        {"servers", true},
}

// userKeys — поля, которые во вложенной форме лежат у пользователя (vnext[0].users[0]
// или servers[0].users[0]), а не у сервера и не в самом settings.
var userKeys = map[string][]string{
	"vless": {"id", "encryption", "flow", "level", "email", "seed", "testpre", "testseed"},
	"vmess": {"id", "security", "level", "email", "experiments", "alterId"},
	"socks": {"user", "pass", "level", "email"},
	"http":  {"user", "pass", "level", "email"},
}

// serverKeys — поля сервера во вложенной форме у протоколов без users.
var serverKeys = map[string][]string{
	"trojan":      {"password", "level", "email", "flow"},
	"shadowsocks": {"method", "password", "level", "email", "uot", "UoTVersion"},
}

// withOutboundForm приводит outbound'ы узлов к нужной форме. Исходные карты не
// меняются: узлы делят их с кэшем подписок и состоянием App.
func withOutboundForm(nodes []Node, flat bool) []Node {
	out := make([]Node, len(nodes))
	for i, n := range nodes {
		if ob, warn, ok := convertOutbound(n.Outbound, flat); ok {
			n.Outbound = ob
			if warn != "" && n.Warn == "" {
				n.Warn = warn
			}
		}
		out[i] = n
	}
	return out
}

// convertOutbound возвращает копию ob в нужной форме; ok=false — менять нечего.
func convertOutbound(ob map[string]any, flat bool) (map[string]any, string, bool) {
	proto, _ := ob["protocol"].(string)
	nk, known := nestKey[proto]
	st, _ := ob["settings"].(map[string]any)
	if !known || st == nil {
		return nil, "", false
	}
	_, isNested := st[nk.list]
	if isNested == !flat {
		return nil, "", false
	}
	cp := deepCopy(ob)
	cst := cp["settings"].(map[string]any)
	var warn string
	if flat {
		warn = flattenSettings(cst, nk.list)
		if proto == "trojan" {
			delete(cst, "flow") // у Trojan в плоской форме flow нет
		}
	} else {
		nestSettings(proto, cst, nk.list, nk.users)
	}
	return cp, warn, true
}

// flattenSettings: первый сервер и его первый пользователь — прямо в settings.
func flattenSettings(st map[string]any, list string) string {
	srvs, _ := st[list].([]any)
	delete(st, list)
	if len(srvs) == 0 {
		return ""
	}
	warn := ""
	if len(srvs) > 1 {
		warn = "в узле несколько серверов — используется первый (плоская форма Xray держит один)"
	}
	srv, _ := srvs[0].(map[string]any)
	for k, v := range srv {
		if k != "users" {
			st[k] = v
		}
	}
	if users, _ := srv["users"].([]any); len(users) > 0 {
		if len(users) > 1 && warn == "" {
			warn = "в узле несколько пользователей — используется первый (плоская форма Xray держит одного)"
		}
		if u, _ := users[0].(map[string]any); u != nil {
			for k, v := range u {
				st[k] = v
			}
		}
	}
	return warn
}

// nestSettings — обратное: адрес и порт в сервер, учётные поля — в сервер или пользователя.
func nestSettings(proto string, st map[string]any, list string, withUsers bool) {
	srv := map[string]any{}
	for _, k := range []string{"address", "port"} {
		if v, ok := st[k]; ok {
			srv[k] = v
			delete(st, k)
		}
	}
	if withUsers {
		u := map[string]any{}
		for _, k := range userKeys[proto] {
			if v, ok := st[k]; ok {
				u[k] = v
				delete(st, k)
			}
		}
		if len(u) > 0 {
			srv["users"] = []any{u}
		}
	} else {
		for _, k := range serverKeys[proto] {
			if v, ok := st[k]; ok {
				srv[k] = v
				delete(st, k)
			}
		}
	}
	st[list] = []any{srv}
}

func deepCopy(m map[string]any) map[string]any {
	b, err := json.Marshal(m)
	if err != nil {
		return m
	}
	var out map[string]any
	if json.Unmarshal(b, &out) != nil {
		return m
	}
	return out
}

// fixForeignOutbounds — xsub -fix-outbounds: переводит outbound'ы чужих конфигов
// Xray (04_outbounds.json XKeen и другие) в плоскую форму, если её требует ядро.
// Сам по себе xsub чужие файлы не переписывает: это делается только по команде
// пользователя. Исходный файл сохраняется в backup/, новые outbound'ы перед
// записью проверяются xray -test. Комментарии в переписанном файле теряются —
// они остаются в копии. Возвращает строки отчёта.
func fixForeignOutbounds(c *Config) ([]string, error) {
	if !xrayWantsFlat(c) {
		return []string{"ядро Xray принимает вложенную форму — менять нечего"}, nil
	}
	files, _ := filepath.Glob(filepath.Join(c.Xray.ConfDir, "*.json"))
	var report []string
	for _, f := range files {
		base := filepath.Base(f)
		if base == routingFile || base == xsubFile {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return report, err
		}
		var conf map[string]any
		if json.Unmarshal(stripJSONComments(b), &conf) != nil {
			continue
		}
		obs, _ := conf["outbounds"].([]any)
		var tags []string
		for i, o := range obs {
			m, _ := o.(map[string]any)
			if m == nil {
				continue
			}
			if cp, warn, ok := convertOutbound(m, true); ok {
				obs[i] = cp
				tag, _ := m["tag"].(string)
				if warn != "" {
					tag += " (" + warn + ")"
				}
				tags = append(tags, tag)
			}
		}
		if len(tags) == 0 {
			continue
		}
		out, err := marshal(conf)
		if err != nil {
			return report, err
		}
		// Проверяем один этот файл: остальные (и 07_xsub.json, который xsub ещё
		// не успел переписать) могут быть пока в старой форме.
		tmp, err := os.MkdirTemp("", "xsub-fix-")
		if err != nil {
			return report, err
		}
		_ = os.WriteFile(filepath.Join(tmp, base), out, 0o600)
		err = xrayTest(c, tmp)
		os.RemoveAll(tmp)
		if err != nil {
			return report, fmt.Errorf("%s после перевода не прошёл проверку, файл не изменён: %v", base, err)
		}
		bdir := c.path(filepath.Join("backup", "foreign"))
		if err := os.MkdirAll(bdir, 0o700); err != nil {
			return report, err
		}
		bak := filepath.Join(bdir, base+"."+time.Now().Format("20060102-150405"))
		if err := os.WriteFile(bak, b, 0o600); err != nil {
			return report, err
		}
		if err := writeAtomic(f, out); err != nil {
			return report, err
		}
		report = append(report, fmt.Sprintf("%s: переведены %s; прежний файл — %s", base, strings.Join(tags, ", "), bak))
	}
	if len(report) == 0 {
		report = append(report, "вложенной формы в чужих конфигах нет — менять нечего")
	}
	return report, nil
}
