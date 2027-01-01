// Выбор узла для цели: ранжирование, переключение, резервы, ручной выбор.

package main

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// rank: сначала не помеченные «залип», затем по надёжности (история проверок),
// затем по задержке; узлы без измеренной задержки — в самый конец.
func rank(cands []*NodeState, now time.Time) {
	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		ab, bb := now.Before(a.BadUntil), now.Before(b.BadUntil)
		if ab != bb {
			return !ab
		}
		if ta, tb := a.Stats.tier(), b.Stats.tier(); ta != tb {
			return ta < tb
		}
		return latencyOrMax(a.LatencyMs) < latencyOrMax(b.LatencyMs)
	})
}

// latencyOrMax: неизмеренная или несостоявшаяся замер задержка (0 и -1) считается
// бесконечной — такой узел выбирается последним, но не исключается из выбора:
// рабочесть решает проверка загрузкой, а задержка важна только для порядка перебора.
func latencyOrMax(ms int) int {
	if ms <= 0 {
		return math.MaxInt
	}
	return ms
}

// latencyLabel — «123 мс» или текст для выбранного узла без измеренной задержки.
func latencyLabel(ms int) string {
	if ms <= 0 {
		return "задержка не измерена"
	}
	return fmt.Sprintf("%d мс", ms)
}

// selectNode подбирает рабочий узел для цели. Вызывать под opMu.
func (w *Watcher) selectNode(t *Target, reason string) {
	defer w.syncPins() // автовыбор снимает ручной
	w.mu.Lock()
	t.lastSelect = time.Now()
	w.mu.Unlock()
	w.measureStale(t)

	w.mu.Lock()
	var cands []*NodeState
	for _, n := range w.nodes {
		if t.has(n.Tag) {
			cands = append(cands, n)
		}
	}
	rank(cands, time.Now())
	cands = tryOrder(cands, w.c.Watch.MaxTry)
	prev := t.Active
	w.mu.Unlock()

	result := w.loadTests(cands)
	tried := 0
	for i, n := range cands {
		tried = i + 1
		if result(i) != nil {
			continue
		}
		if err := w.override(t.Balancer, n.Tag); err != nil {
			lg.Printf("не удалось переключить балансировщик %s: %v", t.Balancer, err)
			return
		}
		w.mu.Lock()
		wasDown := t.Down
		t.Active, t.Pinned, t.Fails, t.LastOK, t.Down = n.Tag, false, 0, time.Now(), false
		n.BadUntil, n.LastErr = time.Time{}, ""
		w.mu.Unlock()
		switch {
		case isFallbackTag(prev):
			w.say("up"+t.ID, "up", fmt.Sprintf("%s%s: узлы подписки снова работают — выбран «%s»", reason, t.where(), n.Name))
		case wasDown:
			w.say("up"+t.ID, "up", fmt.Sprintf("%s%s: связь восстановлена через «%s»", reason, t.where(), n.Name))
		case prev != "" && prev != n.Tag:
			w.say("switch"+t.ID, "switch", fmt.Sprintf("%s%s: переключено на «%s» (%s)", reason, t.where(), n.Name, latencyLabel(n.LatencyMs)))
		case prev != n.Tag:
			w.say("", "info", fmt.Sprintf("%s%s: выбран «%s» (%s, проверено узлов: %d)", reason, t.where(), n.Name, latencyLabel(n.LatencyMs), tried))
		}
		return
	}
	if t.Strict {
		// Строгая группа без резервов: неживые узлы — блокировка трафика.
		if err := w.override(t.Balancer, blockTag); err != nil {
			lg.Printf("не удалось заблокировать балансировщик %s: %v", t.Balancer, err)
			return
		}
		w.mu.Lock()
		wasDown := t.Down
		t.Active, t.Pinned, t.Fails, t.Down, t.LastOK = blockTag, false, 0, true, time.Now()
		w.mu.Unlock()
		if !wasDown {
			w.say("down"+t.ID, "down", fmt.Sprintf("%s%s: все узлы группы недоступны (проверено: %d) — трафик группы блокируется, резервы не подставляются (строгий режим)", reason, t.where(), tried))
		}
		return
	}
	if t.NoFallback && prev != "" {
		// Резерв не используется: остаёмся на последнем работавшем узле —
		// он может ожить, а следующая проверка сама выберет живой, если появится.
		// Балансировщик не трогаем: закрепление за prev стоит и дальше направляет
		// трафик через него.
		w.mu.Lock()
		wasDown := t.Down
		t.Down, t.Fails = true, 0
		name := w.nodeName(prev)
		w.mu.Unlock()
		if !wasDown {
			w.say("down"+t.ID, "down", fmt.Sprintf("%s%s: все узлы группы недоступны — остаюсь на «%s» (резерв не используется)", reason, t.where(), name))
		}
		return
	}
	if w.tryFallbacks(t, prev, reason, tried) {
		return
	}
	_ = w.override(t.Balancer, "")
	w.mu.Lock()
	wasDown := t.Down
	t.Active, t.Pinned, t.Down = "", false, true
	w.mu.Unlock()
	if !wasDown || isFallbackTag(prev) {
		w.say("down"+t.ID, "down", fmt.Sprintf("%s%s: рабочих узлов не нашлось (проверено: %d) — трафик идёт через автовыбор Xray", reason, t.where(), tried))
	}
}

// muteTries — сколько узлов без измеренной задержки пробовать загрузкой. Задержка
// у них только что не измерилась, и почти всегда это мёртвые узлы: каждый стоит
// полный timeout_sec. Совсем не пробовать нельзя — бывает, что через узел не
// открывается только адрес замера, а загрузка проходит.
const muteTries = 3

// selectParallel — сколько кандидатов проверяется загрузкой одновременно.
const selectParallel = 3

// tryOrder — порядок проверки загрузкой: сначала узлы с измеренной задержкой
// (в порядке rank), за ними не больше muteTries «немых», всего не больше maxTry. Под w.mu.
func tryOrder(cands []*NodeState, maxTry int) []*NodeState {
	var live, mute []*NodeState
	for _, n := range cands {
		if n.LatencyMs > 0 {
			live = append(live, n)
		} else {
			mute = append(mute, n)
		}
	}
	if len(mute) > muteTries {
		mute = mute[:muteTries]
	}
	out := append(live, mute...)
	if len(out) > maxTry {
		out = out[:maxTry]
	}
	return out
}

// loadTests готовит проверку узлов загрузкой скользящим окном по selectParallel:
// result(i) — итог i-го узла; читать по порядку. Перед ожиданием i-го запущены
// он и следующие за ним в пределах окна — мёртвые узлы ждут свои таймауты
// одновременно, а не друг за другом, а при первом же рабочем лишних проверок
// не больше окна. Незапущенные не запускаются вовсе; запущенные, но не
// дочитанные, доигрывают в фоне и пишут статистику.
func (w *Watcher) loadTests(nodes []*NodeState) (result func(i int) error) {
	chans := make([]chan error, len(nodes))
	started := 0
	start := func() {
		n, ch := nodes[started], make(chan error, 1)
		chans[started] = ch
		started++
		go func() {
			err := errors.New("проверка прервалась")
			safely("проверке узла", func() { err = w.realTest(n.TestPort) })
			w.record(n.Tag, err == nil)
			// Пометку «залип» не затираем: узел в окно мог попасть попутно,
			// а причина, по которой он отложен, важнее свежей неудачи.
			if err != nil {
				w.mu.Lock()
				if !strings.HasPrefix(n.LastErr, "залип") {
					n.LastErr = "загрузка: " + shortErr(err)
				}
				w.mu.Unlock()
			}
			ch <- err
		}()
	}
	return func(i int) error {
		for started < len(nodes) && started < i+selectParallel {
			start()
		}
		return <-chans[i]
	}
}

// tryFallbacks — ни один узел подписок не работает: пробуем резервы по порядку.
func (w *Watcher) tryFallbacks(t *Target, prev, reason string, tried int) bool {
	w.mu.Lock()
	fbs := append([]*NodeState(nil), w.fbs...)
	w.mu.Unlock()
	for _, n := range fbs {
		err := w.realTest(n.TestPort)
		w.record(n.Tag, err == nil)
		if err != nil {
			w.mu.Lock()
			n.LastErr = "загрузка: " + shortErr(err)
			w.mu.Unlock()
			continue
		}
		if err := w.override(t.Balancer, n.Tag); err != nil {
			lg.Printf("не удалось переключить балансировщик %s: %v", t.Balancer, err)
			continue
		}
		w.mu.Lock()
		t.Active, t.Pinned, t.Fails, t.LastOK, t.Down = n.Tag, false, 0, time.Now(), false
		n.BadUntil, n.LastErr = time.Time{}, ""
		w.mu.Unlock()
		if prev != n.Tag {
			if isFallbackTag(prev) {
				w.say("switch"+t.ID, "switch", fmt.Sprintf("%s%s: переключено на резерв «%s»", reason, t.where(), n.Name))
			} else {
				w.say("down"+t.ID, "down", fmt.Sprintf("%s%s: рабочих узлов подписок не нашлось (проверено: %d) — работаю через резерв «%s»", reason, t.where(), tried, n.Name))
			}
		}
		return true
	}
	return false
}

// faster ищет узел, ради скорости которого стоит переключиться: проверка загрузкой
// на нём прошла, надёжность не хуже текущего, а задержка меньше на switch_faster_ms
// и больше. Резервы не рассматриваются — они только на случай, когда не работает
// ничего. Под w.mu.
func (w *Watcher) faster(t *Target) *NodeState {
	gain := w.c.Watch.SwitchFasterMs
	if gain <= 0 || t.Pinned || t.Active == "" || isFallbackTag(t.Active) {
		return nil
	}
	cur := w.find(t.Active)
	if cur == nil || cur.LatencyMs <= 0 {
		return nil
	}
	now, best := time.Now(), cur
	for _, n := range w.nodes {
		if n.Tag == cur.Tag || !t.has(n.Tag) || n.LatencyMs <= 0 || now.Before(n.BadUntil) {
			continue
		}
		// Последняя проверка загрузкой удачна; для нового узла (LastFail нулевой) тоже подходит.
		if !(n.Stats.LastFail.IsZero() || n.Stats.LastOK.After(n.Stats.LastFail)) || n.Stats.tier() > cur.Stats.tier() {
			continue
		}
		if cur.LatencyMs-n.LatencyMs >= gain && n.LatencyMs < best.LatencyMs {
			best = n
		}
	}
	if best == cur {
		return nil
	}
	return best
}

// latencyPair — задержки двух узлов, измеренные в одну очередь: по два замера
// с чередованием, берётся лучший у каждого. Хранимые задержки сняты в разные
// моменты (активный — на тике, запасной — на фоновом цикле до получаса назад),
// и сравнение «померянного под нагрузкой» с «померянным в тишине» давало
// ложные переходы. Съёмка в один момент сокращает общий шум роутера и канала,
// оставляя честную разницу маршрутов. Первый замер узла обязан пройти;
// провал второго терпим — берём первый.
func (w *Watcher) latencyPair(a, b *NodeState) (int, int, error) {
	a1, err := w.latency(a.TestPort)
	if err != nil {
		return -1, -1, err
	}
	b1, err := w.latency(b.TestPort)
	if err != nil {
		return -1, -1, err
	}
	if a2, err := w.latency(a.TestPort); err == nil && a2 < a1 {
		a1 = a2
	}
	if b2, err := w.latency(b.TestPort); err == nil && b2 < b1 {
		b1 = b2
	}
	return a1, b1, nil
}

// switchFaster переводит цели на заметно более быстрые узлы. Под opMu.
// Чаще раза за цикл фоновых проверок не переключает: решение принимается по задержкам,
// которые туда и записываются, и за цикл каждый запасной успевает обновить свою.
// Кандидат из faster() отобран по хранимым задержкам; перед переключением обоих
// перемеряем в одну очередь и переключаемся, только если свежая разница всё ещё
// не меньше gain. Не вышел замер — пропускаем цикл: по старым числам решать
// уже нельзя, следующая попытка через цикл.
func (w *Watcher) switchFaster() {
	cycle := time.Duration(w.c.Watch.BackgroundCycleMin) * time.Minute
	if cycle <= 0 || w.c.Watch.SwitchFasterMs <= 0 {
		return
	}
	for _, t := range w.allTargets() {
		w.mu.Lock()
		var cand *NodeState
		if time.Since(t.lastSelect) >= cycle {
			cand = w.faster(t)
		}
		w.mu.Unlock()
		if cand == nil {
			continue
		}
		cur := w.node(t.Active)
		if cur == nil {
			continue
		}
		// Свежий замер обоих перед решением: хранимые задержки сняты в разные
		// моменты и общий шум (процессор роутера, загрузка канала) превращался
		// в ложную разницу. Записываем новые значения — страница покажет
		// честные цифры, по которым решалось.
		curMs, candMs, err := w.latencyPair(cur, cand)
		if err != nil {
			lg.Printf("узел быстрее%s: замер перед переключением не вышел (%v) — откладываю до следующего цикла", t.where(), shortErr(err))
			continue
		}
		now := time.Now()
		w.mu.Lock()
		cur.LatencyMs, cur.CheckedAt = curMs, now
		cand.LatencyMs, cand.CheckedAt = candMs, now
		w.mu.Unlock()
		if curMs-candMs < w.c.Watch.SwitchFasterMs {
			lg.Printf("узел быстрее%s: свежий замер не подтвердил (%d мс против %d у «%s») — остаюсь на «%s»",
				t.where(), candMs, curMs, cur.Name, cur.Name)
			continue
		}
		from, fromMs, toMs := cur.Name, curMs, candMs
		// Задержка у кандидата могла устареть на цикл — проверяем его дважды прямо сейчас.
		allOK := true
		for range 2 {
			if err := w.realTest(cand.TestPort); err != nil {
				allOK = false
				w.record(cand.Tag, false)
				w.mu.Lock()
				cand.LastErr = "загрузка: " + shortErr(err)
				w.mu.Unlock()
				break
			}
			w.record(cand.Tag, true)
		}
		if !allOK {
			continue
		}
		if err := w.override(t.Balancer, cand.Tag); err != nil {
			lg.Printf("не удалось переключить балансировщик %s: %v", t.Balancer, err)
			continue
		}
		now = time.Now()
		w.mu.Lock()
		t.Active, t.Pinned, t.Fails, t.LastOK, t.Down, t.lastSelect = cand.Tag, false, 0, now, false, now
		cand.BadUntil, cand.LastErr = time.Time{}, ""
		w.mu.Unlock()
		w.say("switch"+t.ID, "switch", fmt.Sprintf("узел быстрее%s: переключено на «%s» (%d мс вместо %d у «%s»)", t.where(), cand.Name, toMs, fromMs, from))
	}
}

// override закрепляет балансировщик за узлом (tag="" — снять закрепление).
func (w *Watcher) override(balancer, tag string) error {
	if err := w.pr.override(balancer, tag); err != nil {
		return err
	}
	start := xrayStartTime(w.c)
	w.mu.Lock()
	w.xrayStart = start
	w.mu.Unlock()
	return nil
}

// pin — ручной выбор узла с веб-страницы.
func (w *Watcher) pin(targetID, tag string) error {
	w.mu.Lock()
	t := w.target(targetID)
	n := w.find(tag)
	ok := t != nil && n != nil && t.allows(tag)
	w.mu.Unlock()
	if !ok {
		return fmt.Errorf("нет такого узла в этой группе")
	}
	if t.Strict && isFallbackTag(tag) {
		return fmt.Errorf("строгая группа не принимает резервы: при отказе всех узлов её трафик блокируется")
	}
	if t.NoFallback && isFallbackTag(tag) {
		return fmt.Errorf("у группы резерв отключён: при отказе всех узлов она остаётся на последнем работавшем")
	}
	if err := w.override(t.Balancer, tag); err != nil {
		return err
	}
	w.mu.Lock()
	t.Active, t.Pinned, t.Fails, t.Down = tag, true, 0, false
	n.BadUntil, n.LastErr = time.Time{}, ""
	w.mu.Unlock()
	w.syncPins()
	w.say("", "info", fmt.Sprintf("вручную выбран «%s»%s", n.Name, t.where()))
	return nil
}

// unpin снимает ручной выбор цели — дальше она работает в автовыборе.
func (w *Watcher) unpin(targetID string) error {
	w.mu.Lock()
	t := w.target(targetID)
	if t == nil || !t.Pinned {
		w.mu.Unlock()
		return fmt.Errorf("эта цель не выбрана вручную")
	}
	t.Pinned = false
	w.mu.Unlock()
	lg.Printf("снят ручной выбор%s — автовыбор", t.where())
	w.selectNode(t, "снятие ручного выбора")
	return nil
}

// reselect — автовыбор для всех целей. Под opMu.
func (w *Watcher) reselect(reason string) {
	for _, t := range w.allTargets() {
		w.selectNode(t, reason)
	}
}

// selectMissing — выбрать узлы для целей, у которых их ещё нет. Под opMu.
func (w *Watcher) selectMissing(reason string) {
	for _, t := range w.allTargets() {
		w.mu.Lock()
		need := t.Active == "" && time.Since(t.lastSelect) > time.Minute
		w.mu.Unlock()
		if need {
			w.selectNode(t, reason)
		}
	}
}

// repin закрепляет выбранные узлы заново (после перезапуска Xray закрепления сбрасываются).
// Цели, чей узел закрепить не удалось или он не работает, получают новый узел.
func (w *Watcher) repin(reason string) {
	for _, t := range w.allTargets() {
		w.mu.Lock()
		active, pinned := t.Active, t.Pinned
		w.mu.Unlock()
		if active != "" && w.override(t.Balancer, active) == nil {
			time.Sleep(retestDelay)
			if w.realTest(t.ProbePort) == nil {
				continue
			}
			// Роутер только что включили, связи с провайдером ещё нет: узел не
			// виноват, и выбор (особенно ручной) терять не за что. Тик проверит снова.
			if !w.internetOK() {
				continue
			}
			// Ручной выбор одной неудачной проверкой не снимаем.
			if pinned && w.realTest(t.ProbePort) == nil {
				continue
			}
		}
		w.selectNode(t, reason)
	}
}

// reassert возвращает закрепления сразу после смены правил на ходу: вместе с
// правилами ядро пересоздаёт балансировщики. Под opMu.
func (w *Watcher) reassert() {
	failed := false
	for _, t := range w.allTargets() {
		w.mu.Lock()
		active := t.Active
		w.mu.Unlock()
		if active == "" {
			continue
		}
		if err := w.override(t.Balancer, active); err != nil {
			lg.Printf("не удалось закрепить узел%s: %v", t.where(), err)
			failed = true
		}
	}
	if failed {
		w.mu.Lock()
		w.xrayStart = "" // как после перезапуска: закрепит подбор или ближайший тик
		w.mu.Unlock()
	}
}
