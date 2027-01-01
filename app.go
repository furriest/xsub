package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type SubState struct {
	Name   string    `json:"name"`
	Nodes  int       `json:"nodes"`
	At     time.Time `json:"at"`
	Err    string    `json:"err"`
	Warns  []string  `json:"warns"`
	Info   *UserInfo `json:"info"`
	Cached bool      `json:"cached"` // узлы взяты из сохранённой копии
	Manual bool      `json:"manual"` // узлы вставлены ссылками — скачивать нечего
}

type App struct {
	c *Config
	w *Watcher
	n *Notifier

	mu        sync.Mutex
	subs      []Subscription
	states    map[string]*SubState // по URL
	nodes     []Node
	fbs       []Node // резервные узлы, принятые Xray
	geoAt     time.Time
	geoErr    string
	applyErr  string
	badNodes  []string
	listWarns []string
	written   [2][]byte // что xsub последний раз записал в 05_routing.json и 07_xsub.json
	foreign   string    // отпечаток чужих конфигов Xray при последнем применении
	xrayGone  int       // сколько проверок подряд ядро не запущено
	latest    string    // последняя версия на GitHub

	upgrading  atomic.Bool // идёт обновление пакета: второе нажатие кнопки не нужно
	refreshing atomic.Bool // идёт обновление подписок: страница следит за флагом в статусе
	// pendingApply — файлы сохранены без применения: конфиг Xray устарел, на
	// странице висит предупреждение с кнопкой «Применить». Снимается любым
	// успешным apply (ручным, обновлением подписок, geo, списков).
	pendingApply atomic.Bool

	// fetchMu — одно скачивание за раз (подписки, geo, внешние списки). Отдельно от opMu:
	// сеть с таймаутами в полторы минуты не должна держать сторож. Порядок захвата
	// всегда fetchMu → opMu, обратный порядок запрещён.
	fetchMu sync.Mutex

	// Фоновый подбор узлов после apply (см. scheduleSettle). settleMu — только
	// эти поля; берётся и под opMu, и без него, сам ничего не ждёт.
	settleMu   sync.Mutex
	settleNext *settleReq // ждёт выполнения; nil — нечего
	settleOn   bool       // горутина подбора запущена
	settleWG   sync.WaitGroup

	kick chan struct{} // внеочередное обновление подписок
}

func newApp(c *Config) (*App, error) {
	subs, err := loadSubs(c)
	if err != nil {
		// Не стартуем из-за битого файла подписок — значит оставить роутер без
		// сторожа: текущий конфиг Xray продолжает работать, ошибка видна в журнале.
		lg.Printf("подписки не загружены (%v) — работаю без них, проверьте %s", err, subsFile)
	}
	a := &App{c: c, w: newWatcher(c), subs: subs, states: map[string]*SubState{}, kick: make(chan struct{}, 1)}
	a.n = newNotifier(c)
	a.w.notify = func(key, text string) {
		if strings.HasPrefix(key, "switch") && !c.Telegram.OnSwitch {
			return
		}
		a.n.send(key, text, 0)
	}
	return a, nil
}

func subKey(u string) string {
	h := sha1.Sum([]byte(u))
	return hex.EncodeToString(h[:])[:12]
}

func (a *App) cachePath(u string) string { return a.c.path(filepath.Join("cache", subKey(u)+".txt")) }

// fetchSub отправляет HWID сразу по настройке подписки, иначе только при
// повторе после ответа без узлов. hwid=true означает успешный запрос с HWID.
func (a *App) fetchSub(ctx context.Context, s Subscription, ua string, sock any, multi bool) ([]byte, http.Header, []Node, []string, bool, error) {
	id := ""
	if s.ForceHWID {
		var err error
		id, err = deviceHWID(a.c)
		if err != nil {
			return nil, nil, nil, nil, false, fmt.Errorf("не удалось получить или сохранить HWID устройства: %w", err)
		}
	}
	b, h, err := fetchURLHeaders(ctx, a.c, s.URL, subHeaders(ua, id), 8<<20)
	if err != nil {
		return nil, nil, nil, nil, false, err
	}
	n, w := a.parseSub(s, b, sock, multi)
	if len(n) > 0 || s.ForceHWID {
		return b, h, n, w, s.ForceHWID && len(n) > 0, nil
	}
	if id, _ := deviceHWID(a.c); id != "" {
		if b2, h2, err2 := fetchURLHeaders(ctx, a.c, s.URL, subHeaders(ua, id), 8<<20); err2 == nil {
			if n2, w2 := a.parseSub(s, b2, sock, multi); len(n2) > 0 {
				lg.Printf("подписка «%s»: панель выдаёт узлы только с HWID — отправлен HWID роутера", s.Name)
				return b2, h2, n2, w2, true, nil
			}
		}
	}
	return b, h, n, w, false, nil
}

func (a *App) parseSub(s Subscription, raw []byte, sockopt any, multi bool) ([]Node, []string) {
	o := parseOpts{sub: s.Name, sockopt: sockopt, maxNodes: a.c.MaxNodes}
	if s.Exclude != "" {
		o.exclude, _ = regexp.Compile(s.Exclude)
	}
	if s.Include != "" {
		o.include, _ = regexp.Compile(s.Include)
	}
	nodes, warns := parseSubscription(string(raw), o)
	if multi {
		for i := range nodes {
			nodes[i].Name = s.Name + " · " + nodes[i].Name
		}
	}
	return nodes, warns
}

func (a *App) sockopt() any {
	env, err := scanEnv(a.c)
	if err != nil {
		return nil
	}
	return env.Sockopt(a.c)
}

// xrayBootPolls — сколько секунд ждать запуска ядра после перезапуска.
// Переменная, чтобы тесты не ждали реальные двадцать секунд.
var xrayBootPolls = 20

// settleReq — что сделать после apply: дождаться перезапущенного ядра и
// закрепить узлы заново (restart) и выбрать узлы целям, у которых их нет.
type settleReq struct {
	reason  string
	restart bool
	was     string // отпечаток ядра до перезапуска
}

// scheduleSettle ставит подбор узлов после apply в фон. Под opMu.
//
// Раньше он шёл в самом apply, то есть в HTTP-запросе сохранения: ожидание
// ядра, повторное закрепление, а для цели, чей узел больше не подходит
// (сменили фильтр группы), — полный выбор с замерами. При большинстве
// недоступных узлов каждый стоит таймаута, и сохранение тянулось минутами.
// Теперь запрос возвращается, как только конфиг проверен и ядро перезапущено;
// ход подбора виден в статусе (settling). Повторные apply, пришедшие, пока
// подбор не начался, сливаются в один.
func (a *App) scheduleSettle(reason string, restart bool, was string) {
	a.settleMu.Lock()
	defer a.settleMu.Unlock()
	r := a.settleNext
	if r == nil {
		r = &settleReq{}
		a.settleNext = r
	}
	r.reason = reason
	if restart {
		r.restart, r.was = true, was
	}
	// Тик сторожа, пока идёт подбор, пропускается: он увидел бы перезапуск
	// ядра и стал бы закреплять узлы параллельно с подбором.
	a.w.settling.Store(true)
	if a.settleOn {
		return
	}
	a.settleOn = true
	a.settleWG.Add(1)
	go a.settleLoop()
}

func (a *App) settleLoop() {
	defer a.settleWG.Done()
	for {
		a.settleMu.Lock()
		r := a.settleNext
		a.settleNext = nil
		if r == nil {
			a.settleOn = false
			a.w.settling.Store(false)
			a.settleMu.Unlock()
			return
		}
		a.settleMu.Unlock()
		safely("подборе узлов", func() { a.settle(r) })
	}
}

// waitSettle ждёт окончания фонового подбора узлов (для тестов).
func (a *App) waitSettle() { a.settleWG.Wait() }

// settle — сам подбор. Ожидание ядра идёт без opMu: на это время другие
// изменения настроек не стоят в очереди.
func (a *App) settle(r *settleReq) {
	if r.restart {
		a.waitXray(r.was)
	}
	opMu.Lock()
	defer opMu.Unlock()
	a.settleMu.Lock()
	again := a.settleNext != nil && a.settleNext.restart
	a.settleMu.Unlock()
	if again {
		return // пока ждали, ядро перезапустили снова — закрепит следующий проход
	}
	if r.restart {
		coreBase(a.c) // новое ядро поднялось — запомнить, с чем оно запущено
	}
	// Узлы ещё не закреплялись: xsub перезапустился, а ядро и конфиг прежние.
	// Сохранённый ручной выбор нужно вернуть и в этом случае.
	a.w.mu.Lock()
	unpinned := a.w.xrayStart == ""
	a.w.mu.Unlock()
	if r.restart || (unpinned && xrayStartTime(a.c) != "") {
		a.w.repin(r.reason)
	}
	a.w.selectMissing(r.reason)
}

// waitXray ждёт перезапущенное ядро: was — его отпечаток до перезапуска.
func (a *App) waitXray(was string) {
	// Ждём смены штампа, а не просто «ядро запущено»: xkeen -restart держит
	// старое ядро живым заметное время, и проверки против него получают
	// connection refused или потерянное закрепление.
	for i := 0; i < xrayBootPolls; i++ {
		if st := xrayStartTime(a.c); st != "" && st != was {
			break
		}
		time.Sleep(time.Second)
	}
	// Входы ядра поднимаются не одновременно: проверки, поспешившие в эту гонку,
	// получают connection refused и портят статистику. Пробный вход есть, только
	// когда есть цели — без узлов ждать нечего.
	if len(a.w.allTargets()) > 0 {
		a.w.probeReady(30)
	}
	time.Sleep(time.Duration(a.c.Watch.RestartDelaySec) * time.Second)
}

// apply — применить узлы и списки. Под opMu.
// Пока xsub ни разу не управлял Xray и узлов нет, конфиги не трогаем.
func (a *App) apply(nodes []Node, reason string, force bool) error {
	_, err := a.applyNodes(nodes, reason, force)
	return err
}

// applyNodes — то же, что apply, но сообщает и то, как изменения дошли до ядра.
func (a *App) applyNodes(nodes []Node, reason string, force bool) (applyKind, error) {
	// До чтения: правка, сделанная во время применения, будет замечена позже.
	foreign := foreignSum(a.c)
	a.mu.Lock()
	a.foreign = foreign
	a.mu.Unlock()
	env, err := scanEnv(a.c)
	if err != nil {
		return applyNone, err
	}
	fbs, fbWarns := fallbackNodes(a.c, env.Sockopt(a.c))
	if !force && len(nodes) == 0 && len(fbs) == 0 && !managed(a.c) {
		a.mu.Lock()
		a.nodes, a.fbs = nil, nil
		a.mu.Unlock()
		a.w.setNodes(nil, nil, nil)
		a.pendingApply.Store(false) // применять нечего и нечего было
		return applyNone, nil
	}
	good, bad := validateNodes(a.c, append(append([]Node(nil), nodes...), fbs...))
	bad = append(fbWarns, bad...)
	for _, b := range bad {
		lg.Printf("%s", b)
	}
	a.mu.Lock()
	a.badNodes = bad
	a.mu.Unlock()
	nodes, fbs = nil, nil
	for _, n := range good {
		if isFallbackTag(n.Tag) {
			fbs = append(fbs, n)
		} else {
			nodes = append(nodes, n)
		}
	}
	groups, _ := loadGroups(a.c)
	assignTestPorts(a.c, len(groups), nodes, fbs)
	was := xrayStartTime(a.c) // до перезапуска: по смене отпечатка settle узнает новое ядро
	kind, err := applyConfig(a.c, env, nodes, fbs, reason)
	a.mu.Lock()
	if err != nil {
		a.applyErr = err.Error()
	} else {
		a.applyErr = ""
		a.nodes, a.fbs = nodes, fbs
	}
	a.mu.Unlock()
	if err != nil {
		lg.Printf("конфиг не применён (%s): %v", reason, err)
		return applyNone, err
	}
	a.pendingApply.Store(false) // конфиг теперь отражает сохранённые файлы
	a.rememberWritten()
	a.w.setNodes(nodes, fbs, targetDefs(a.c, nodes, groups))
	if kind == applyHot {
		a.w.reassert()
	}
	if rs, _, err := readRouting(a.c); err == nil {
		a.mu.Lock()
		a.listWarns = rs.Warnings
		a.mu.Unlock()
	}
	a.scheduleSettle(reason, kind == applyRestart && len(nodes) > 0, was)
	return kind, nil
}

// rememberWritten запоминает содержимое файлов xsub, чтобы заметить, если их кто-то заменит.
func (a *App) rememberWritten() {
	r, _ := os.ReadFile(filepath.Join(a.c.Xray.ConfDir, routingFile))
	x, _ := os.ReadFile(filepath.Join(a.c.Xray.ConfDir, xsubFile))
	a.mu.Lock()
	a.written = [2][]byte{r, x}
	a.mu.Unlock()
}

// startup: geo-файлы, внешние списки, узлы из кэша, применение, выбор узлов.
func (a *App) startup() {
	a.updateGeo(context.Background(), false)
	nodes := a.collect(context.Background(), false) // только сохранённые копии, без сети
	a.mu.Lock()
	haveSubs := len(a.subs) > 0
	a.mu.Unlock()
	// Сохранённых копий нет, а подписки есть — их сейчас скачает subLoop; лишний перезапуск Xray не нужен.
	if len(nodes) > 0 || !haveSubs {
		opMu.Lock()
		defer opMu.Unlock()
		_ = a.apply(nodes, "запуск", false)
	}
}

// collect собирает узлы всех подписок: fetch=true — скачивает, иначе берёт сохранённые копии.
// Если подписка не скачалась, используется её сохранённая копия. Тело подписки
// парсится один раз: Clash YAML на мегабайты на mipsel — лишние секунды CPU.
func (a *App) collect(ctx context.Context, fetch bool) []Node {
	a.mu.Lock()
	subs := append([]Subscription(nil), a.subs...)
	a.mu.Unlock()
	sock := a.sockopt()
	multi := len(subs) > 1
	var all []Node
	seen := map[string]bool{}
	newStates := map[string]*SubState{}
	for _, s := range subs {
		a.mu.Lock()
		prev := a.states[s.key()]
		a.mu.Unlock()
		st := &SubState{Name: s.Name}
		if prev != nil {
			st.At, st.Info = prev.At, prev.Info
		}
		var nodes []Node
		var warns []string
		if s.manual() {
			// Вставленные ссылки: ни сети, ни сохранённой копии — разбираем как есть.
			nodes, warns = a.parseSub(s, []byte(s.Links), sock, multi)
			if len(nodes) == 0 {
				st.Err = "в ссылках нет подходящих узлов (проверьте ссылки и фильтры)"
			}
			st.Manual = true
			all, st.Nodes = addNodes(all, seen, nodes)
			st.Warns = warns
			newStates[s.key()] = st
			continue
		}
		infoPath := strings.TrimSuffix(a.cachePath(s.URL), ".txt") + ".info"
		fresh := false
		if fetch {
			ua := firstNonEmpty(s.UserAgent, a.c.UserAgent)
			// := здесь был бы ловушкой: nodes/warns объявлены снаружи, а := внутри
			// блока создал бы теневые переменные — узлы потерялись бы по пути в apply.
			b, h, got, gw, _, err := a.fetchSub(ctx, s, ua, sock, multi)
			nodes, warns = got, gw
			if err != nil {
				st.Err = err.Error()
				lg.Printf("подписка «%s» не обновлена: %v", s.Name, err)
			} else {
				if len(nodes) == 0 {
					st.Err = "в ответе нет подходящих узлов (проверьте ссылку, фильтры и user_agent)"
					for _, x := range warns {
						if strings.HasPrefix(x, "пропущено информационных записей") {
							st.Err = fmt.Sprintf("панель прислала только служебные записи вместо узлов: проверьте user_agent; с HWID тоже не вышло — возможно, исчерпан лимит устройств (HWID роутера в файле %s)", a.c.path("hwid"))
							break
						}
					}
					st.Warns = warns
					lg.Printf("подписка «%s» не обновлена: %s", s.Name, st.Err)
					nodes = nil
				} else {
					fresh = true
					st.At = time.Now()
					st.Info = parseUserInfo(h)
					_ = os.MkdirAll(a.c.path("cache"), 0o700)
					writeIfChanged(a.cachePath(s.URL), b)
					if st.Info != nil {
						if ib, err := json.Marshal(st.Info); err == nil {
							writeIfChanged(infoPath, ib)
						}
					}
				}
			}
		}
		if !fresh && nodes == nil {
			if b, err := os.ReadFile(a.cachePath(s.URL)); err == nil {
				st.Cached = true
				if st.At.IsZero() {
					if fi, err := os.Stat(a.cachePath(s.URL)); err == nil {
						st.At = fi.ModTime()
					}
				}
				if st.Info == nil {
					if ib, err := os.ReadFile(infoPath); err == nil {
						var ui UserInfo
						if json.Unmarshal(ib, &ui) == nil {
							st.Info = &ui
						}
					}
				}
				nodes, warns = a.parseSub(s, b, sock, multi)
			}
		}
		st.Warns = append(st.Warns, warns...)
		all, st.Nodes = addNodes(all, seen, nodes)
		newStates[s.URL] = st
	}
	a.mu.Lock()
	a.states = newStates
	a.mu.Unlock()
	return all
}

// addNodes добавляет к all узлы, которых ещё не было (по тегу); возвращает, сколько добавлено.
func addNodes(all []Node, seen map[string]bool, nodes []Node) ([]Node, int) {
	added := 0
	for _, n := range nodes {
		if seen[n.Tag] {
			continue
		}
		seen[n.Tag] = true
		all = append(all, n)
		added++
	}
	return all, added
}

// refreshSubs скачивает все подписки и применяет. Возвращает true, если какая-то не скачалась.
func (a *App) refreshSubs(ctx context.Context) (failed bool) {
	a.fetchMu.Lock()
	defer a.fetchMu.Unlock()
	a.refreshing.Store(true)
	defer a.refreshing.Store(false)
	nodes := a.collect(ctx, true) // сеть: до полутора минут на подписку, сторож в это время работает
	a.mu.Lock()
	for _, st := range a.states {
		if st.Err != "" {
			failed = true
		}
	}
	a.mu.Unlock()
	opMu.Lock()
	err := a.apply(nodes, "обновление подписок", false)
	opMu.Unlock()
	if err != nil {
		return true
	}
	a.checkSubLimits()
	return failed
}

// subLoop обновляет подписки по расписанию; после неудачи — повтор через 10 минут.
func (a *App) subLoop(ctx context.Context) {
	for {
		failed := true
		safely("обновлении подписок", func() { failed = a.refreshSubs(ctx) })
		d := time.Duration(a.c.SubIntervalHours) * time.Hour
		if failed {
			d = 10 * time.Minute
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-a.kick:
			t.Stop()
		}
	}
}

func (a *App) kickRefresh() {
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// checkSubLimits — уведомления о сроке действия и трафике подписок.
func (a *App) checkSubLimits() {
	tg := a.c.Telegram
	a.mu.Lock()
	type item struct {
		key, name string
		ui        UserInfo
	}
	var items []item
	for _, s := range a.subs {
		if st := a.states[s.key()]; st != nil && st.Info != nil {
			items = append(items, item{s.key(), s.Name, *st.Info})
		}
	}
	a.mu.Unlock()
	for _, it := range items {
		if it.ui.Expire > 0 && tg.ExpireDays > 0 {
			left := time.Until(time.Unix(it.ui.Expire, 0))
			if left < time.Duration(tg.ExpireDays)*24*time.Hour {
				msg := fmt.Sprintf("подписка «%s» заканчивается %s", it.name, time.Unix(it.ui.Expire, 0).Format("02.01.2006"))
				if left <= 0 {
					msg = fmt.Sprintf("подписка «%s» закончилась", it.name)
				}
				a.n.send("expire"+it.key, msg, 24*time.Hour)
			}
		}
		if it.ui.Total > 0 && tg.TrafficPct > 0 {
			used := it.ui.Upload + it.ui.Download
			if used*100 >= it.ui.Total*int64(tg.TrafficPct) {
				a.n.send("traffic"+it.key, fmt.Sprintf("подписка «%s»: израсходовано %.1f из %.1f ГБ",
					it.name, float64(used)/(1<<30), float64(it.ui.Total)/(1<<30)), 24*time.Hour)
			}
		}
	}
}

// saveSubs сохраняет список подписок с веб-страницы и запускает их обновление.
func (a *App) saveSubs(subs []Subscription) error {
	for i := range subs {
		subs[i].Name = strings.TrimSpace(subs[i].Name)
		subs[i].URL = strings.TrimSpace(subs[i].URL)
		subs[i].Links = strings.TrimSpace(subs[i].Links)
		subs[i].IntervalHours = 0
		if subs[i].Name == "" {
			subs[i].Name = fmt.Sprintf("Подписка %d", i+1)
		}
	}
	if err := validateSubs(subs); err != nil {
		return err
	}
	if err := saveSubsFile(a.c, subs); err != nil {
		return err
	}
	a.mu.Lock()
	a.subs = subs
	a.mu.Unlock()
	lg.Printf("список подписок сохранён: %d", len(subs))
	a.kickRefresh()
	return nil
}

// listFile — имя файла списка по его имени на странице: vpn, direct или id группы.
func (a *App) listFile(name string) (string, error) {
	switch name {
	case "vpn", "direct":
		return name + ".txt", nil
	}
	gs, _ := loadGroups(a.c)
	for _, g := range gs {
		if g.ID == name {
			return groupListName(g.ID), nil
		}
	}
	return "", fmt.Errorf("нет списка %s", name)
}

// saveList сохраняет список. apply=false откладывает применение конфига —
// страница покажет предупреждение «есть неприменённое», применить можно
// позже одной кнопкой. При ошибке применения возвращает старый файл.
func (a *App) saveList(ctx context.Context, name, text string, apply bool) error {
	file, err := a.listFile(name)
	if err != nil {
		return err
	}
	_, remotes, errs := parseListFull(text)
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "\n"))
	}
	// Новые внешние списки скачиваем сразу, чтобы они попали в конфиг, — но до opMu.
	a.fetchMu.Lock()
	var rerrs []string
	for _, u := range remotes {
		if _, err := os.Stat(remotePath(a.c, u)); err != nil {
			if err := fetchRemote(ctx, a.c, u); err != nil {
				rerrs = append(rerrs, fmt.Sprintf("%s: %v", u, err))
			}
		}
	}
	a.fetchMu.Unlock()
	if len(rerrs) > 0 {
		return fmt.Errorf("не удалось скачать внешний список:\n%s", strings.Join(rerrs, "\n"))
	}
	opMu.Lock()
	defer opMu.Unlock()
	p := a.c.path(file)
	old, _ := os.ReadFile(p)
	if err := writeAtomicMode(p, []byte(text), 0o600); err != nil {
		return err
	}
	if !apply {
		a.pendingApply.Store(true)
		lg.Printf("сохранён %s (без применения)", file)
		return nil
	}
	a.mu.Lock()
	nodes := a.nodes
	a.mu.Unlock()
	if err := a.apply(nodes, "изменён "+file, false); err != nil {
		_ = writeAtomicMode(p, old, 0o600)
		return err
	}
	lg.Printf("сохранён %s", file)
	return nil
}

// applySaved применяет сохранённые файлы к текущим узлам — кнопка «Применить»
// для изменений, сохранённых без применения.
func (a *App) applySaved() error {
	a.mu.Lock()
	nodes := a.nodes
	a.mu.Unlock()
	opMu.Lock()
	defer opMu.Unlock()
	return a.apply(nodes, "применение сохранённого", false)
}

// saveRouteDefault запоминает маршрут по умолчанию («direct»/«vpn» — куда идёт
// трафик вне списков и групп) и применяет конфиг Xray.
func (a *App) saveRouteDefault(v string) error {
	if v != "direct" && v != "vpn" {
		return fmt.Errorf("маршрут по умолчанию: «direct» или «vpn»")
	}
	b, err := marshal(map[string]any{"default": v})
	if err != nil {
		return err
	}
	if err := writeStateFile(a.c.path(routeDefFile), b); err != nil {
		return err
	}
	opMu.Lock()
	defer opMu.Unlock()
	a.mu.Lock()
	nodes := a.nodes
	a.mu.Unlock()
	return a.apply(nodes, "измён маршрут по умолчанию", false)
}

// saveGroups сохраняет группы (в заданном порядке — он же порядок правил) и,
// если переданы, содержимое их списков; при ошибке возвращает прежнее состояние.
// apply=false откладывает применение конфига — см. saveList.
func (a *App) saveGroups(gs []Group, lists map[string]string, apply bool) error {
	for i := range gs {
		gs[i].Name = strings.TrimSpace(gs[i].Name)
		if gs[i].ID == "" {
			gs[i].ID = newGroupID(gs)
		}
	}
	if err := validateGroups(gs); err != nil {
		return err
	}
	// Выбранный группой резерв должен существовать: иначе опечатка в теге
	// прячется до отказа всех узлов группы.
	needFB := false
	for _, g := range gs {
		if g.Fallback != "" {
			needFB = true
			break
		}
	}
	if needFB {
		fbNow, _ := fallbackNodes(a.c, nil) // теги резервов от sockopt не зависят
		tags := map[string]bool{}
		for _, n := range fbNow {
			tags[n.Tag] = true
		}
		for _, g := range gs {
			if g.Fallback != "" && !tags[g.Fallback] {
				return fmt.Errorf("группа «%s»: нет резервного узла %s", g.Name, g.Fallback)
			}
		}
	}
	// Содержимое списков проверяем до любых записей: сохранение не должно
	// оставить конфиг с битым списком.
	keep := map[string]bool{}
	for _, g := range gs {
		keep[g.ID] = true
	}
	for id, text := range lists {
		if !keep[id] {
			return fmt.Errorf("список %s не принадлежит ни одной группе", id)
		}
		_, remotes, errs := parseListFull(text)
		if len(errs) > 0 {
			return fmt.Errorf("список группы «%s»:\n%s", id, strings.Join(errs, "\n"))
		}
		// Новые внешние списки подгружаем сразу, чтобы попали в конфиг.
		a.fetchMu.Lock()
		var rerrs []string
		for _, u := range remotes {
			if _, err := os.Stat(remotePath(a.c, u)); err != nil {
				if err := fetchRemote(context.Background(), a.c, u); err != nil {
					rerrs = append(rerrs, fmt.Sprintf("%s: %v", u, err))
				}
			}
		}
		a.fetchMu.Unlock()
		if len(rerrs) > 0 {
			return fmt.Errorf("не удалось скачать внешний список:\n%s", strings.Join(rerrs, "\n"))
		}
	}
	opMu.Lock()
	defer opMu.Unlock()
	old, _ := loadGroups(a.c)
	oldLists := map[string][]byte{}
	for id := range lists {
		oldLists[id], _ = os.ReadFile(a.c.path(groupListName(id)))
	}
	b, _ := marshal(gs)
	if err := writeStateFile(a.c.path(groupsFile), b); err != nil {
		return err
	}
	var created []string // пустые списки новых групп: при откате убрать
	for _, g := range gs {
		if _, ok := lists[g.ID]; ok {
			continue // содержимое пришло в запросе
		}
		if _, err := os.Stat(a.c.path(groupListName(g.ID))); err != nil {
			_ = os.WriteFile(a.c.path(groupListName(g.ID)), []byte("# Домены этой группы, формат как в vpn.txt\n"), 0o600)
			created = append(created, g.ID)
		}
	}
	for id, text := range lists {
		if err := writeAtomicMode(a.c.path(groupListName(id)), []byte(text), 0o600); err != nil {
			_ = writeStateFile(a.c.path(groupsFile), mustMarshal(old))
			return err
		}
	}
	// Списки удалённых групп стираем, только когда откат уже невозможен: иначе
	// группа после неудачного применения вернулась бы с пустым списком.
	dropLists := func() {
		for _, g := range old {
			if !keep[g.ID] {
				_ = os.Remove(a.c.path(groupListName(g.ID)))
			}
		}
	}
	if !apply {
		dropLists()
		a.pendingApply.Store(true)
		lg.Printf("группы сохранены: %d (без применения)", len(gs))
		return nil
	}
	a.mu.Lock()
	nodes := a.nodes
	a.mu.Unlock()
	if err := a.apply(nodes, "изменены группы", false); err != nil {
		_ = writeStateFile(a.c.path(groupsFile), mustMarshal(old))
		for id, ob := range oldLists {
			if ob == nil {
				_ = os.Remove(a.c.path(groupListName(id)))
			} else {
				_ = writeAtomicMode(a.c.path(groupListName(id)), ob, 0o600)
			}
		}
		for _, id := range created {
			_ = os.Remove(a.c.path(groupListName(id)))
		}
		return err
	}
	dropLists()
	lg.Printf("группы сохранены: %d", len(gs))
	return nil
}

func mustMarshal(v any) []byte {
	b, _ := marshal(v)
	return b
}

func newGroupID(gs []Group) string {
	used := map[string]bool{}
	for _, g := range gs {
		used[g.ID] = true
	}
	for i := 1; ; i++ {
		id := fmt.Sprintf("g%d", i)
		if !used[id] {
			return id
		}
	}
}

// updateGeo скачивает geo-файлы и внешние списки (force=false — только отсутствующие)
// и применяет всё одним разом: раз в сутки обновляется и то и другое, и применять
// по отдельности значило бы перезапустить Xray дважды подряд. Скачивание идёт без
// opMu, под ним только применение.
func (a *App) updateGeo(ctx context.Context, force bool) {
	a.fetchMu.Lock()
	defer a.fetchMu.Unlock()
	geo := a.fetchGeoFiles(ctx, force)
	lists := a.fetchRemotes(ctx, force)
	if len(geo) == 0 && !lists {
		return
	}
	opMu.Lock()
	defer opMu.Unlock()
	a.applyDownloads(geo, lists)
}

// fetchRemotes обновляет внешние списки; true — что-то изменилось. Под fetchMu.
func (a *App) fetchRemotes(ctx context.Context, force bool) (changed bool) {
	rs, _, err := readRouting(a.c)
	if err != nil {
		return false
	}
	for _, u := range rs.Remotes {
		p := remotePath(a.c, u)
		old, oerr := os.ReadFile(p)
		if !force && oerr == nil {
			continue
		}
		if err := fetchRemote(ctx, a.c, u); err != nil {
			lg.Printf("внешний список %s не обновлён: %v", u, err)
			continue
		}
		if nb, _ := os.ReadFile(p); !bytes.Equal(old, nb) {
			changed = true
		}
	}
	return changed
}

// fetchGeoFiles качает geo-файлы и возвращает пути изменившихся; прежняя версия
// остаётся рядом в .bak. Под fetchMu.
func (a *App) fetchGeoFiles(ctx context.Context, force bool) (changed []string) {
	var errs []string
	for _, g := range a.c.Geo.Files {
		p := filepath.Join(a.c.Xray.AssetDir, g.Name)
		old, oerr := os.ReadFile(p)
		if !force && oerr == nil {
			continue
		}
		b, _, err := fetchURL(ctx, a.c, g.URL, "", 200<<20)
		if err == nil && len(b) < 1024 {
			err = fmt.Errorf("слишком маленький файл (%d байт)", len(b))
		}
		if err != nil {
			errs = append(errs, g.Name+": "+err.Error())
			continue
		}
		if bytes.Equal(old, b) {
			continue
		}
		if oerr == nil {
			_ = os.WriteFile(p+".bak", old, 0o644)
		}
		if err := writeAtomic(p, b); err != nil {
			errs = append(errs, g.Name+": "+err.Error())
			continue
		}
		changed = append(changed, p)
	}
	geoAtErrs := strings.Join(errs, "; ")
	a.mu.Lock()
	a.geoAt = time.Now()
	a.geoErr = geoAtErrs
	a.mu.Unlock()
	if len(errs) > 0 {
		lg.Printf("geo-файлы: %s", geoAtErrs)
	}
	if len(changed) > 0 {
		geoCache.reset() // файлы реально заменены — кэш категорий больше про них врёт
	}
	return changed
}

// applyDownloads применяет скачанное: geo — пути изменившихся geo-файлов, lists —
// изменились внешние списки. Ядро перезапускается не больше одного раза, а ради
// geo-файлов — только если на них ссылается хоть один конфиг. Под opMu.
func (a *App) applyDownloads(geo []string, lists bool) {
	inUse := func() bool {
		used := usedGeo(a.c)
		for _, p := range geo {
			if used[strings.ToLower(filepath.Base(p))] {
				return true
			}
		}
		return false
	}
	if inUse() && xrayStartTime(a.c) != "" {
		if err := xrayTest(a.c, a.c.Xray.ConfDir); err != nil {
			lg.Printf("новые geo-файлы не прошли проверку, возвращаю старые: %v", err)
			for _, p := range geo {
				if b, e := os.ReadFile(p + ".bak"); e == nil {
					_ = writeAtomic(p, b)
				}
			}
			geoCache.reset()
			geo = nil
		}
	}
	kind := applyNone
	if lists && managed(a.c) {
		a.mu.Lock()
		nodes := a.nodes
		a.mu.Unlock()
		kind, _ = a.applyNodes(nodes, "обновлены внешние списки", false) // ошибка уже в журнале
	}
	// Конфиг, который ссылается на обновлённый файл, на ходу не применяется
	// (см. hotApply), так что после applyRestart новые файлы уже прочитаны.
	if len(geo) == 0 || kind == applyRestart || xrayStartTime(a.c) == "" {
		return
	}
	if !inUse() {
		lg.Printf("geo-файлы обновлены: %d — конфиги на них не ссылаются, Xray не перезапускаю", len(geo))
		return
	}
	lg.Printf("geo-файлы обновлены: %d — перезапускаю Xray", len(geo))
	was := xrayStartTime(a.c)
	coreRestarting(a.c, was)
	if err := restartXray(a.c); err != nil {
		coreForget()
		lg.Printf("ошибка перезапуска: %v", err)
		return
	}
	if len(a.w.allTargets()) > 0 {
		a.scheduleSettle("после обновления geo", true, was)
	}
}

// healLoop — самовосстановление: файлы xsub подменили или ядро Xray пропало.
func (a *App) healLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		safely("самовосстановлении", a.heal)
	}
}

func (a *App) heal() {
	if !managed(a.c) {
		return
	}
	opMu.Lock()
	defer opMu.Unlock()
	// 1. Конфиги, которые записал xsub, заменили (обновление XKeen, ручная правка, другая панель).
	r, _ := os.ReadFile(filepath.Join(a.c.Xray.ConfDir, routingFile))
	x, _ := os.ReadFile(filepath.Join(a.c.Xray.ConfDir, xsubFile))
	a.mu.Lock()
	w, foreign := a.written, a.foreign
	nodes := a.nodes
	a.mu.Unlock()
	if w[0] != nil && (!bytes.Equal(r, w[0]) || !bytes.Equal(x, w[1])) {
		a.w.say("heal", "heal", "файлы конфигурации Xray изменены не xsub — восстанавливаю")
		_ = a.apply(nodes, "восстановление конфига", false)
		return
	}
	// 2. Изменились остальные конфиги. Конфиг xsub на них опирается (тег прямого
	// outbound'а, метка sockopt, входы): если из 04_outbounds.json исчез direct,
	// правила ссылались бы на несуществующий outbound. Одна попытка на изменение —
	// следующую apply сделает, когда файлы поменяются снова.
	if w[0] != nil && foreign != "" && foreignSum(a.c) != foreign {
		lg.Printf("изменились другие конфиги Xray — проверяю, подходит ли к ним конфиг xsub")
		if err := a.apply(nodes, "изменились другие конфиги Xray", false); err != nil {
			a.w.say("heal", "heal", fmt.Sprintf("другие конфиги Xray изменены, и конфиг xsub к ним не подошёл: %v", err))
		}
		return
	}
	// 3. Ядро Xray не запущено (упало или XKeen остановился). Если запущен mihomo — это выбор пользователя.
	if !a.c.Watch.RestartXray || xrayStartTime(a.c) != "" {
		a.mu.Lock()
		a.xrayGone = 0
		a.mu.Unlock()
		return
	}
	if procStamp("mihomo") != "" {
		return
	}
	a.mu.Lock()
	a.xrayGone++
	gone := a.xrayGone
	a.mu.Unlock()
	if gone < 3 {
		return // ждём 3 минуты: XKeen мог перезапускаться
	}
	a.w.say("heal", "heal", "ядро Xray не запущено уже 3 минуты — перезапускаю XKeen")
	a.mu.Lock()
	a.xrayGone = 0
	a.mu.Unlock()
	// Ядро могли обновить, и прежний конфиг ему уже не годится (Xray 26.12.22
	// не стартовал на вложенной форме outbound). Сначала пересобираем конфиг под
	// установленное ядро: если он изменился, apply уже перезапустил XKeen сам.
	if kind, err := a.applyNodes(nodes, "ядро Xray не запущено", false); err == nil && kind == applyRestart {
		return
	}
	if err := restartXray(a.c); err != nil {
		lg.Printf("перезапуск не удался: %v", err)
		return
	}
	a.scheduleSettle("после перезапуска Xray", true, "") // ядра не было: подойдёт любой отпечаток
}

func every(ctx context.Context, what string, d time.Duration, f func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			safely(what, f)
		}
	}
}

// startedAt — время запуска процесса. По его смене страница узнаёт, что xsub
// перезапустился (после настроек, восстановления или обновления), и перезагружается.
var startedAt = time.Now()

type AppStatus struct {
	Status
	Version      string         `json:"version"`
	Started      time.Time      `json:"started"`
	Host         string         `json:"host"` // имя устройства — в заголовке страницы
	Latest       string         `json:"latest"`
	Refreshing   bool           `json:"refreshing"`    // идёт обновление подписок
	Settling     bool           `json:"settling"`      // после применения конфига подбираются узлы
	PendingApply bool           `json:"pending_apply"` // есть сохранённое, но не применённое
	Server       bool           `json:"server"`        // серверный режим (Docker): обновление — новым образом
	Subs         []SubStatusOut `json:"subs"`
	Groups       []Group        `json:"groups"`
	GeoAt        time.Time      `json:"geo_at"`
	GeoErr       string         `json:"geo_err"`
	ApplyErr     string         `json:"apply_err"`
	BadNodes     []string       `json:"bad_nodes"`
	ListWarns    []string       `json:"list_warns"`
	Managed      bool           `json:"managed"`
	Events       []Event        `json:"events"`
	Log          []string       `json:"log"`
}

type SubStatusOut struct {
	Subscription
	State *SubState `json:"state"`
}

func (a *App) status() AppStatus {
	s := AppStatus{Status: a.w.status(), Version: version, Started: startedAt, Host: hostName, Managed: managed(a.c), Refreshing: a.refreshing.Load(), Settling: a.w.settling.Load(), PendingApply: a.pendingApply.Load(), Server: serverMode}
	s.Groups, _ = loadGroups(a.c)
	a.mu.Lock()
	for _, sub := range a.subs {
		s.Subs = append(s.Subs, SubStatusOut{Subscription: sub, State: a.states[sub.key()]})
	}
	s.GeoAt, s.GeoErr, s.ApplyErr = a.geoAt, a.geoErr, a.applyErr
	s.BadNodes, s.ListWarns, s.Latest = a.badNodes, a.listWarns, a.latest
	a.mu.Unlock()
	s.Events = events.list()
	s.Log = lg.Tail(80)
	return s
}

// writeIfChanged не трогает файл, если содержимое не изменилось (бережём флеш-память).
func writeIfChanged(path string, b []byte) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, b) {
		return
	}
	_ = writeAtomicMode(path, b, 0o600)
}
