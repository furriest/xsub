// Пробы: проверка узла загрузкой, замер задержки, состояние ядра Xray.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// prober — то, чем сторож проверяет узлы и управляет ими: загрузка через локальный
// вход Xray, замер задержки, доступность интернета, закрепление балансировщика
// через API. За интерфейсом прячется настоящее ядро — в тестах его подменяет
// фейк, и выбор узла гоняется без сети и без Xray.
type prober interface {
	realTest(port int) error
	latency(port int) (int, error)
	internetOK() bool
	override(balancer, tag string) error
	probeReady(secs int)
}

// xrayProbe — пробы через настоящее ядро Xray.
type xrayProbe struct{ c *Config }

func (w *Watcher) realTest(port int) error       { return w.pr.realTest(port) }
func (w *Watcher) latency(port int) (int, error) { return w.pr.latency(port) }
func (w *Watcher) internetOK() bool              { return w.pr.internetOK() }
func (w *Watcher) probeReady(secs int)           { w.pr.probeReady(secs) }

func socksClient(port int, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", port)}),
		DisableKeepAlives: true,
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// realTest — реальная загрузка через локальный вход Xray плюс открытие адресов из check_urls.
func (x xrayProbe) realTest(port int) error {
	cl := socksClient(port, time.Duration(x.c.Watch.TimeoutSec)*time.Second)
	if err := x.load(cl, x.c.Watch.TestURL); err != nil && !x.loadBackup(port) {
		return err // причина — от основного адреса
	}
	for _, u := range x.c.Watch.CheckURLs {
		resp, err := cl.Get(u)
		if err != nil {
			return fmt.Errorf("%s не открывается: %s", hostOf(u), shortErr(err))
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
		resp.Body.Close()
	}
	return nil
}

// load качает с адреса test_bytes байт. Лишнее не запрашиваем (Range): запасной
// адрес — обычный файл на мегабайты. Сервер вправе ответить и целиком (200).
func (x xrayProbe) load(cl *http.Client, u string) error {
	want := x.c.Watch.TestBytes
	req, err := http.NewRequest(http.MethodGet, withBytes(u, want), nil)
	if err != nil {
		return err
	}
	if !strings.Contains(u, "{bytes}") {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", want-1))
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	n, copyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, want))
	if n < want {
		if copyErr == nil {
			copyErr = fmt.Errorf("получено %d из %d байт", n, want)
		}
		return fmt.Errorf("обрыв на %d байтах: %v", n, copyErr)
	}
	return nil
}

// loadBackup — проходит ли загрузка с запасного адреса. Отказ одного сайта (сбой,
// блокировка адреса узла) иначе выглядел бы как отказ всех узлов сразу. Таймаут
// короткий: у мёртвого узла это второе ожидание подряд.
func (x xrayProbe) loadBackup(port int) bool {
	for _, u := range x.c.Watch.BackupTestURLs {
		if x.load(socksClient(port, time.Duration(x.c.Watch.LatencyTimeoutSec)*time.Second), u) == nil {
			return true
		}
	}
	return false
}

func withBytes(u string, n int64) string {
	return strings.ReplaceAll(u, "{bytes}", strconv.FormatInt(n, 10))
}

// testURL подставляет размер проверки в адрес ({bytes}).
func testURL(c *Config) string { return withBytes(c.Watch.TestURL, c.Watch.TestBytes) }

func hostOf(u string) string {
	if p, err := url.Parse(u); err == nil && p.Host != "" {
		return p.Host
	}
	return u
}

// latency меряет задержку до заголовков ответа. Основной адрес — latency_url,
// но если он через узел не открывается (панели режут часть VPN-выходов, и
// Google не исключение), меряем по test_url: узел с проходящей проверкой
// загрузки не должен получать прочерк из-за блокировки одного измерительного
// адреса.
//
// Запасной адрес берём, только если первый не открылся по вине адреса (ответ
// с ошибкой, сброс соединения). Таймаут — признак мёртвого узла, а не
// блокировки: второй запрос лишь удвоил бы ожидание, а при большинстве
// недоступных узлов подписки это и растягивало выбор узла на минуты.
func (x xrayProbe) latency(port int) (int, error) {
	ms, err := x.latencyOf(port, x.c.Watch.LatencyURL)
	if err == nil || isTimeout(err) {
		return ms, err
	}
	return x.latencyOf(port, testURL(x.c))
}

// isTimeout — запрос не уложился в таймаут клиента (а не получил отказ).
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Задержку меряем с таймаутом короче проверки загрузкой: узел, которому
// на один заголовок нужно больше latency_timeout_sec, выбирать всё равно незачем,
// а у недоступного узла каждый замер обходится в полный таймаут.
func (x xrayProbe) latencyOf(port int, u string) (int, error) {
	cl := socksClient(port, time.Duration(x.c.Watch.LatencyTimeoutSec)*time.Second)
	start := time.Now()
	resp, err := cl.Get(u)
	if err != nil {
		return -1, err
	}
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return -1, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return int(time.Since(start).Milliseconds()), nil
}

func (x xrayProbe) internetOK() bool {
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for _, u := range x.c.Watch.DirectURLs {
		if resp, err := cl.Get(u); err == nil {
			resp.Body.Close()
			return true
		}
	}
	return false
}

// probeReady ждёт, пока на пробном входе ядра начнёт отвечать TCP. Сразу после
// старта Xray входы поднимаются не одновременно, и проверки, поспешившие в эту
// гонку, получают connection refused и портят статистику узлов. Дольше secs
// секунд не ждём: лучше пара лишних неудач, чем вечный простой сторожа.
func (x xrayProbe) probeReady(secs int) {
	addr := fmt.Sprintf("127.0.0.1:%d", x.c.Xray.ProbePort)
	deadline := time.Now().Add(time.Duration(secs) * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		if !time.Now().Before(deadline) {
			lg.Printf("пробный вход %s не ответил за %d с — проверки пойдут втёмную", addr, secs)
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// override закрепляет балансировщик за узлом (tag="" — снять закрепление).
func (x xrayProbe) override(balancer, tag string) error {
	args := []string{"api", "bo", "-s", x.c.Xray.APIListen, "-b", balancer}
	if tag == "" {
		args = append(args, "-r")
	} else {
		args = append(args, tag)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := runCmd(ctx, nil, x.c.Xray.Bin, args...)
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(tail(out, 2)))
	}
	return nil
}

// setNoNet запоминает, есть ли связь с интернетом. Возвращает true, если состояние
// изменилось: сообщить об этом нужно один раз, а не каждый тик.
func (w *Watcher) setNoNet(down bool) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.noNet == down {
		return false
	}
	w.noNet = down
	return true
}

// measure обновляет задержку узла. Текст ошибки не трогает: он остаётся от проверки
// загрузкой, которая и решает, рабочий узел или нет.
func (w *Watcher) measure(n *NodeState) {
	ms, _ := w.latency(n.TestPort)
	w.mu.Lock()
	n.LatencyMs, n.CheckedAt = ms, time.Now()
	w.mu.Unlock()
}

// probeParallel — сколько замеров задержки идёт одновременно. Недоступный узел
// процессор не занимает, он просто ждёт таймаут, поэтому параллельность важнее
// всего именно при многих мёртвых узлах; восьми хватает, чтобы не душить
// слабый роутер рукопожатиями TLS.
const probeParallel = 8

// checkAll меряет задержку всех узлов и резервов (кнопка «Проверить»).
func (w *Watcher) checkAll() {
	w.mu.Lock()
	nodes := append(append([]*NodeState(nil), w.nodes...), w.fbs...)
	w.mu.Unlock()
	w.measureAll(nodes)
}

// latencyFresh — замер задержки моложе этого срока при выборе узла не повторяется.
const latencyFresh = 2 * time.Minute

// measureStale меряет задержку узлов цели, у которых замер старше latencyFresh.
// Резервы не меряются: их задержка в выборе не участвует. Несколько целей,
// выбирающих узел подряд (repin после перезапуска), так не гоняют один и тот же
// полный обход по разу на цель.
func (w *Watcher) measureStale(t *Target) {
	now := time.Now()
	w.mu.Lock()
	var nodes []*NodeState
	for _, n := range w.nodes {
		if t.has(n.Tag) && (n.CheckedAt.IsZero() || now.Sub(n.CheckedAt) >= latencyFresh) {
			nodes = append(nodes, n)
		}
	}
	w.mu.Unlock()
	w.measureAll(nodes)
}

// measureAll меряет задержку узлов параллельно, по probeParallel сразу.
func (w *Watcher) measureAll(nodes []*NodeState) {
	sem := make(chan struct{}, probeParallel)
	var wg sync.WaitGroup
	for _, n := range nodes {
		wg.Add(1)
		sem <- struct{}{}
		go safely("замере задержки", func() {
			defer wg.Done()
			defer func() { <-sem }()
			ms, err := w.latency(n.TestPort)
			w.mu.Lock()
			n.LatencyMs, n.CheckedAt = ms, time.Now()
			if err != nil {
				n.LastErr = shortErr(err)
			} else if !strings.HasPrefix(n.LastErr, "залип") {
				n.LastErr = ""
			}
			w.mu.Unlock()
		})
	}
	wg.Wait()
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 && len(s) > 120 {
		s = s[i+2:]
	}
	return s
}

// xrayStartTime — отпечаток запущенных процессов ядра (меняется при перезапуске).
func xrayStartTime(c *Config) string { return coreStampOf(c) }

// Отпечаток считается обходом всего /proc — на роутере это пара сотен чтений.
// Его спрашивают тик сторожа, самовосстановление и каждый опрос статуса
// веб-страницей (раз в десять секунд на вкладку), поэтому результат кэшируется.
// Срок маленький: по смене отпечатка сторож узнаёт о перезапуске ядра.
const procStampTTL = 2 * time.Second

var procStamps = struct {
	mu  sync.Mutex
	val map[string]string
	at  map[string]time.Time
}{val: map[string]string{}, at: map[string]time.Time{}}

func procStamp(name string) string {
	procStamps.mu.Lock()
	defer procStamps.mu.Unlock()
	if t, ok := procStamps.at[name]; ok && time.Since(t) < procStampTTL {
		return procStamps.val[name]
	}
	v := scanProcStamp(name)
	procStamps.val[name], procStamps.at[name] = v, time.Now()
	return v
}

// forgetProcStamps сбрасывает кэш: ядро только что перезапустили.
func forgetProcStamps() {
	procStamps.mu.Lock()
	defer procStamps.mu.Unlock()
	clear(procStamps.at)
}

// helperCmd — процесс ядра запущен ради одной команды (xray api, xray version,
// xray run -test), трафик он не обслуживает. Попав в отпечаток, такой процесс
// выглядел бы как перезапуск ядра.
func helperCmd(cmdline string) bool {
	args := strings.Split(strings.TrimRight(cmdline, "\x00"), "\x00")
	if len(args) > 1 && (args[1] == "api" || args[1] == "version") {
		return true
	}
	return slices.Contains(args, "-test") || slices.Contains(args, "--test")
}

func scanProcStamp(name string) string {
	if len(name) > 15 {
		name = name[:15] // /proc/*/comm обрезается до 15 символов
	}
	var marks []string
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		comm, err := os.ReadFile(d + "/comm")
		if err != nil || strings.TrimSpace(string(comm)) != name {
			continue
		}
		if cl, err := os.ReadFile(d + "/cmdline"); err == nil && helperCmd(string(cl)) {
			continue
		}
		st, err := os.ReadFile(d + "/stat")
		if err != nil {
			continue
		}
		s := string(st)
		if i := strings.LastIndex(s, ")"); i > 0 {
			f := strings.Fields(s[i+1:])
			if len(f) > 19 {
				marks = append(marks, filepath.Base(d)+":"+f[19])
			}
		}
	}
	sort.Strings(marks)
	return strings.Join(marks, ",")
}
