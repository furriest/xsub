// Применение конфига без перезапуска Xray.
//
// Перезапуск ядра рвёт все соединения домашней сети и стоит десятков секунд, а
// правка списка или фильтра группы меняет только правила и балансировщики. Их,
// как и узлы с проверочными входами, ядро умеет менять на ходу через API.
//
// Файлы конфигов пишутся в любом случае: на ходу меняется то же самое, что ядро
// прочитало бы при старте. Поэтому нужно точно знать, с чем работает запущенное
// ядро («база», coreState): разница считается от неё. База неизвестна, разница
// затрагивает то, что на ходу не меняется, или API ответил ошибкой — обычный
// перезапуск, как раньше.
package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// applyKind — чем закончилось применение конфига.
type applyKind int

const (
	applyNone    applyKind = iota // менять было нечего
	applyHot                      // изменено на ходу через API
	applyRestart                  // ядро перезапущено
)

// coreState — с чем работает запущенное ядро.
type coreState struct {
	Boot    string            `json:"boot"`  // загрузка системы: отпечаток процесса уникален только в её пределах
	Stamp   string            `json:"stamp"` // отпечаток процесса ядра (xrayStartTime)
	ConfDir string            `json:"confdir"`
	Routing string            `json:"routing"` // хэш 05_routing.json
	Xsub    string            `json:"xsub"`    // хэш 07_xsub.json
	Foreign string            `json:"foreign"` // хэш остальных конфигов
	Geo     map[string]string `json:"geo"`     // geo-файлы: размер и время изменения
}

// coreStateFile — в /tmp, то есть в памяти роутера: база имеет смысл, только пока
// живо ядро. Файл нужен, чтобы перезапуск самого xsub её не терял.
var coreStateFile = "/tmp/xsub-core.json"

// corePending — ядро перезапущено с этими файлами, но его новый отпечаток ещё
// неизвестен; corePendingWas — отпечаток до перезапуска. Под opMu.
var (
	corePending    *coreState
	corePendingWas string
)

// Сведения о процессе ядра из /proc. Переменные — чтобы в тестах подставить ядро,
// запущенное там, где /proc нет.
var (
	coreStampOf = func(c *Config) string { return procStamp(filepath.Base(c.Xray.Bin)) }
	coreStarted = procStarted
	coreSameBin = procSameBin
)

func sum(b []byte) string {
	h := sha1.Sum(b)
	return hex.EncodeToString(h[:])
}

func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}

// confFiles — файлы конфигов в папке ядра, по алфавиту. Имена с точки — наши временные.
func confFiles(c *Config) []string {
	var out []string
	entries, _ := os.ReadDir(c.Xray.ConfDir)
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		switch strings.ToLower(filepath.Ext(e.Name())) {
		case ".json", ".jsonc", ".toml", ".yaml", ".yml":
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// foreignSum — отпечаток чужих конфигов: всех, кроме двух файлов xsub.
func foreignSum(c *Config) string {
	h := sha1.New()
	for _, name := range confFiles(c) {
		if name == routingFile || name == xsubFile {
			continue
		}
		b, err := os.ReadFile(filepath.Join(c.Xray.ConfDir, name))
		fmt.Fprintf(h, "%s %d %v\n", name, len(b), err != nil)
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// geoStamps — размер и время изменения geo-файлов. Ненулевой before отбрасывает
// файлы новее него: неизвестно, какую их версию прочитало ядро.
func geoStamps(c *Config, before time.Time) map[string]string {
	out := map[string]string{}
	entries, _ := os.ReadDir(c.Xray.AssetDir)
	for _, e := range entries {
		if !strings.EqualFold(filepath.Ext(e.Name()), ".dat") {
			continue
		}
		fi, err := e.Info()
		if err != nil || (!before.IsZero() && !fi.ModTime().Before(before)) {
			continue
		}
		out[strings.ToLower(e.Name())] = fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixNano())
	}
	return out
}

var geoRefRe = regexp.MustCompile(`(?i)\bext(?:-domain|-ip)?:([^:"\s]+):|\b(geosite|geoip):`)

// geoRefs — имена geo-файлов (в нижнем регистре), на которые ссылается конфиг.
func geoRefs(conf []byte) map[string]bool {
	out := map[string]bool{}
	for _, m := range geoRefRe.FindAllSubmatch(conf, -1) {
		if len(m[1]) > 0 {
			out[strings.ToLower(string(m[1]))] = true
		} else {
			out[strings.ToLower(string(m[2]))+".dat"] = true
		}
	}
	return out
}

// usedGeo — geo-файлы, на которые ссылаются конфиги Xray, свои и чужие.
func usedGeo(c *Config) map[string]bool {
	out := map[string]bool{}
	for _, name := range confFiles(c) {
		b, err := os.ReadFile(filepath.Join(c.Xray.ConfDir, name))
		if err != nil {
			continue
		}
		for g := range geoRefs(stripJSONComments(b)) {
			out[g] = true
		}
	}
	return out
}

// coreSnapshot — состояние «ядро прочитало то, что сейчас на диске».
func coreSnapshot(c *Config, geoBefore time.Time) *coreState {
	r, _ := os.ReadFile(filepath.Join(c.Xray.ConfDir, routingFile))
	x, _ := os.ReadFile(filepath.Join(c.Xray.ConfDir, xsubFile))
	return &coreState{
		Boot: bootID(), ConfDir: c.Xray.ConfDir,
		Routing: sum(r), Xsub: sum(x), Foreign: foreignSum(c), Geo: geoStamps(c, geoBefore),
	}
}

func saveCoreState(s *coreState) {
	b, err := json.Marshal(s)
	if err != nil {
		return
	}
	if err := writeAtomicMode(coreStateFile, b, 0o600); err != nil {
		_ = os.Remove(coreStateFile) // устаревшая база хуже никакой
	}
}

// coreRestarting запоминает, что ядро сейчас перезапустят с файлами, которые уже
// на диске. Вызывать до перезапуска, под opMu.
func coreRestarting(c *Config, was string) {
	corePending, corePendingWas = coreSnapshot(c, time.Time{}), was
	_ = os.Remove(coreStateFile)
}

// coreForget — что загружено в ядро, больше не известно. Под opMu.
func coreForget() {
	corePending, corePendingWas = nil, ""
	_ = os.Remove(coreStateFile)
}

// coreBase — с чем работает запущенное ядро; nil — неизвестно. Под opMu.
func coreBase(c *Config) *coreState {
	stamp := coreStampOf(c)
	if stamp == "" {
		return nil
	}
	if p := corePending; p != nil && p.ConfDir == c.Xray.ConfDir {
		if stamp == corePendingWas {
			return nil // старое ядро ещё не остановилось
		}
		p.Stamp = stamp
		corePending = nil
		saveCoreState(p)
		return p
	}
	var s coreState
	if b, err := os.ReadFile(coreStateFile); err == nil && json.Unmarshal(b, &s) == nil &&
		s.Stamp == stamp && s.Boot == bootID() && s.ConfDir == c.Xray.ConfDir {
		return &s
	}
	// Ядро запускали без нас (загрузка роутера, xkeen -restart). Если с тех пор
	// конфиги не трогали, загружено ровно то, что на диске. Время папки ловит
	// подмену файла переименованием, при которой его собственное время старое.
	started, ok := coreStarted(stamp)
	if !ok {
		return nil
	}
	paths := []string{c.Xray.ConfDir}
	for _, name := range confFiles(c) {
		paths = append(paths, filepath.Join(c.Xray.ConfDir, name))
	}
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil || !fi.ModTime().Add(time.Second).Before(started) {
			return nil
		}
	}
	n := coreSnapshot(c, started)
	n.Stamp = stamp
	saveCoreState(n)
	return n
}

// procStarted — когда запущено ядро с этим отпечатком («pid:такты[,…]»; берётся
// последний процесс). Такты считаются от загрузки системы, сотня в секунду.
func procStarted(stamp string) (time.Time, bool) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return time.Time{}, false
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return time.Time{}, false
	}
	up, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return time.Time{}, false
	}
	// Время загрузки — от текущих часов: сразу после включения роутера они ещё не
	// сверены, и время, записанное в тот момент, ничего бы не значило.
	boot := time.Now().Add(-time.Duration(up * float64(time.Second)))
	var last int64
	for _, m := range strings.Split(stamp, ",") {
		_, ticks, _ := strings.Cut(m, ":")
		n, err := strconv.ParseInt(ticks, 10, 64)
		if err != nil {
			return time.Time{}, false
		}
		last = max(last, n)
	}
	return boot.Add(time.Duration(last) * 10 * time.Millisecond), true
}

// procSameBin — запущен тот же файл ядра, что установлен. Ядро могли обновить, не
// перезапустив: команды API новой версии старому процессу слать нельзя.
func procSameBin(c *Config, stamp string) bool {
	bin, err := os.Stat(c.Xray.Bin)
	if err != nil {
		return false
	}
	for _, m := range strings.Split(stamp, ",") {
		pid, _, _ := strings.Cut(m, ":")
		fi, err := os.Stat("/proc/" + pid + "/exe")
		if err != nil || !os.SameFile(bin, fi) {
			return false
		}
	}
	return true
}

// hotPlan — что поменять в работающем ядре, чтобы оно пришло к новым файлам.
type hotPlan struct {
	rmIn   []string // входы: исчезнувшие и изменённые
	addIn  []any
	swap   []string // изменённые outbound'ы: убрать и тут же добавить новые
	addOut []any
	rules  bool
	rmOut  []string // исчезнувшие outbound'ы: убрать, когда правила на них уже не ссылаются
}

// planHot сравнивает прежние и новые файлы xsub. Ошибка — разницу на ходу не применить.
func planHot(c *Config, oldR, oldX, newR, newX []byte) (*hotPlan, error) {
	var docs [4]map[string]any
	for i, b := range [][]byte{oldR, newR, oldX, newX} {
		if err := json.Unmarshal(stripJSONComments(b), &docs[i]); err != nil {
			return nil, fmt.Errorf("файл не разобран: %v", err)
		}
	}
	p := &hotPlan{rules: !bytes.Equal(oldR, newR)}

	// 05: на ходу меняются только правила и балансировщики.
	or, _ := docs[0]["routing"].(map[string]any)
	nr, _ := docs[1]["routing"].(map[string]any)
	if or == nil || nr == nil {
		return nil, fmt.Errorf("в %s нет routing", routingFile)
	}
	if k := diffKey(or, nr, "rules", "balancers"); k != "" {
		return nil, fmt.Errorf("изменилось routing.%s", k)
	}

	// 07: только входы и outbound'ы.
	if k := diffKey(docs[2], docs[3], "inbounds", "outbounds"); k != "" {
		return nil, fmt.Errorf("изменилась секция %s", k)
	}
	gone, changed, added, err := diffTagged(docs[2]["inbounds"], docs[3]["inbounds"])
	if err != nil {
		return nil, err
	}
	p.rmIn, p.addIn = append(gone, changed...), added
	if p.rmOut, p.swap, p.addOut, err = diffTagged(docs[2]["outbounds"], docs[3]["outbounds"]); err != nil {
		return nil, err
	}
	if !c.Xray.ManageAPI && (len(p.rmIn)+len(p.addIn)+len(p.rmOut)+len(p.swap)+len(p.addOut)) > 0 {
		return nil, fmt.Errorf("секцию api ведёт не xsub — узлы на ходу не меняются")
	}
	return p, nil
}

// diffKey — первый ключ, по которому объекты расходятся, не считая skip.
func diffKey(a, b map[string]any, skip ...string) string {
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	for _, k := range skip {
		delete(keys, k)
	}
	for k := range keys {
		if !reflect.DeepEqual(a[k], b[k]) {
			return k
		}
	}
	return ""
}

// diffTagged сравнивает списки объектов с тегами: исчезнувшие и изменённые — теги,
// added — новые объекты и новые версии изменённых.
func diffTagged(a, b any) (gone, changed []string, added []any, err error) {
	index := func(v any) (map[string]any, []string, error) {
		m := map[string]any{}
		var order []string
		l, _ := v.([]any)
		for _, e := range l {
			o, _ := e.(map[string]any)
			tag := anyStr(o["tag"])
			if _, dup := m[tag]; tag == "" || dup {
				return nil, nil, fmt.Errorf("объект без тега или тег %q повторяется", tag)
			}
			m[tag] = e
			order = append(order, tag)
		}
		return m, order, nil
	}
	am, ao, err := index(a)
	if err != nil {
		return nil, nil, nil, err
	}
	bm, bo, err := index(b)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, tag := range ao {
		if _, ok := bm[tag]; !ok {
			gone = append(gone, tag)
		}
	}
	for _, tag := range bo {
		old, ok := am[tag]
		if ok && reflect.DeepEqual(old, bm[tag]) {
			continue
		}
		if ok {
			changed = append(changed, tag)
		}
		added = append(added, bm[tag])
	}
	return gone, changed, added, nil
}

// hotApply применяет разницу между прежними и новыми файлами к работающему ядру.
// Ошибка означает, что нужен перезапуск: часть изменений могла уже примениться.
// Под opMu; новые файлы уже на диске.
func hotApply(c *Config, base *coreState, oldR, oldX, newR, newX []byte) error {
	if base == nil {
		return fmt.Errorf("неизвестно, с каким конфигом запущено ядро")
	}
	if base.Routing != sum(oldR) || base.Xsub != sum(oldX) {
		return fmt.Errorf("ядро запущено с другими файлами xsub")
	}
	if base.Foreign != foreignSum(c) {
		return fmt.Errorf("изменились другие конфиги Xray")
	}
	if !coreSameBin(c, base.Stamp) {
		return fmt.Errorf("установлено другое ядро, чем запущено")
	}
	// Xray 26.12 держит прочитанные geo-файлы в памяти: обновлённый файл правила на
	// ходу не подхватят, причём молча.
	now := geoStamps(c, time.Time{})
	for g := range geoRefs(newR) {
		if now[g] != base.Geo[g] {
			return fmt.Errorf("обновился %s", g)
		}
	}
	p, err := planHot(c, oldR, oldX, newR, newX)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "xsub-hot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	remove := func(cmd string, tags []string) error {
		if len(tags) == 0 {
			return nil
		}
		return xrayAPI(c, cmd, tags...)
	}
	add := func(cmd, section string, objs []any) error {
		if len(objs) == 0 {
			return nil
		}
		b, err := marshal(map[string]any{section: objs})
		if err != nil {
			return err
		}
		f := filepath.Join(tmp, cmd+".json")
		if err := os.WriteFile(f, b, 0o600); err != nil {
			return err
		}
		return xrayAPI(c, cmd, f)
	}
	// Порядок: к моменту смены правил все новые узлы уже есть, а старые ещё есть —
	// правило с несуществующим outbound'ом обрывает соединения.
	if err := remove("rmi", p.rmIn); err != nil {
		return err
	}
	if err := remove("rmo", p.swap); err != nil {
		return err
	}
	if err := add("ado", "outbounds", p.addOut); err != nil {
		return err
	}
	if err := add("adi", "inbounds", p.addIn); err != nil {
		return err
	}
	if p.rules {
		f := filepath.Join(tmp, "rules.json")
		if err := os.WriteFile(f, newR, 0o600); err != nil {
			return err
		}
		if err := xrayAPI(c, "adrules", f); err != nil {
			return err
		}
	}
	if err := remove("rmo", p.rmOut); err != nil {
		return err
	}
	if coreStampOf(c) != base.Stamp {
		return fmt.Errorf("ядро перезапустилось во время применения")
	}
	next := *base
	next.Routing, next.Xsub = sum(newR), sum(newX)
	saveCoreState(&next)
	return nil
}

// xrayAPI — команда работающему ядру. Таймаут щедрый: на слабом роутере разбор
// больших списков занимает секунды, а по умолчанию xray api ждёт всего три.
func xrayAPI(c *Config, cmd string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	full := append([]string{"api", cmd, "-s", c.Xray.APIListen, "-t", "60"}, args...)
	out, err := runCmd(ctx, xrayEnv(c), c.Xray.Bin, full...)
	if err != nil {
		return fmt.Errorf("xray api %s: %v: %s", cmd, err, strings.TrimSpace(tail(out, 2)))
	}
	return nil
}

// assignTestPorts выдаёт узлам и резервам порты проверочных входов. Узел держит свой
// порт из прежнего 07_xsub.json: иначе появление одного узла в начале подписки
// сдвигало бы порты всех остальных, и на ходу пришлось бы пересоздавать все входы.
func assignTestPorts(c *Config, groups int, lists ...[]Node) {
	base := c.Xray.TestPortBase
	// Пробные входы целей идут подряд от probe_port и при десятке групп доходят
	// до test_port_base.
	used := map[int]bool{}
	for i := 0; i <= groups; i++ {
		used[c.Xray.ProbePort+i] = true
	}
	var doc struct {
		Inbounds []struct {
			Tag  string `json:"tag"`
			Port int    `json:"port"`
		} `json:"inbounds"`
	}
	if b, err := os.ReadFile(filepath.Join(c.Xray.ConfDir, xsubFile)); err == nil {
		_ = json.Unmarshal(b, &doc)
	}
	prev := map[string]int{}
	for _, in := range doc.Inbounds {
		if strings.HasPrefix(in.Tag, testPrefix) {
			prev[in.Tag] = in.Port
		}
	}
	for _, l := range lists {
		for i := range l {
			l[i].testPort = 0
			if p := prev[testTag(l[i])]; p >= base && p <= 65535 && !used[p] {
				l[i].testPort = p
				used[p] = true
			}
		}
	}
	next := base
	for _, l := range lists {
		for i := range l {
			if l[i].testPort != 0 {
				continue
			}
			for used[next] {
				next++
			}
			l[i].testPort = next
			used[next] = true
		}
	}
}

// nodePort — порт проверочного входа узла; i — номер узла вместе с резервами.
func nodePort(c *Config, n Node, i int) int {
	if n.testPort != 0 {
		return n.testPort
	}
	return c.Xray.TestPortBase + i
}
