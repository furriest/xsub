// Ручной выбор узла, переживающий перезапуск xsub и роутера.
package main

import (
	"maps"
	"os"
)

// pinsFile — {id цели: тег узла}; у основной цели id пустой. Лежит рядом с
// остальными настройками, пишется только при изменении выбора.
const pinsFile = "pins.json"

func (w *Watcher) loadPins() {
	w.pins = map[string]string{}
	if w.c.dir == "" {
		return
	}
	pins := map[string]string{}
	if _, err := readStateFile(w.c.path(pinsFile), &pins); err != nil {
		if !os.IsNotExist(err) {
			lg.Printf("ручной выбор узлов не прочитан: %v", err)
		}
		return
	}
	if pins != nil {
		w.pins = pins
	}
}

// syncPins приводит файл к текущему выбору. Цели без узлов сейчас не показаны
// (подписка ещё не скачана) — их выбор не трогаем.
func (w *Watcher) syncPins() {
	w.mu.Lock()
	next := maps.Clone(w.pins)
	for _, t := range w.targets {
		if t.Pinned {
			next[t.ID] = t.Active
		} else {
			delete(next, t.ID)
		}
	}
	same := maps.Equal(next, w.pins) && !w.pinsDirty
	w.pins, w.pinsDirty = next, false
	w.mu.Unlock()
	if same || w.c.dir == "" {
		return
	}
	if err := writeAtomicMode(w.c.path(pinsFile), mustMarshal(next), 0o600); err != nil {
		lg.Printf("ручной выбор узлов не сохранён: %v", err)
		w.mu.Lock()
		w.pinsDirty = true // попробуем ещё раз при следующем выборе узла
		w.mu.Unlock()
	}
}

// restorePin возвращает цели, появившейся впервые за этот запуск, сохранённый
// выбор. В ядре узел закрепит подбор после применения конфига. Под w.mu.
func (w *Watcher) restorePin(t *Target) {
	tag := w.pins[t.ID]
	if tag == "" || w.find(tag) == nil || !t.allows(tag) {
		return
	}
	if isFallbackTag(tag) && (t.Strict || t.NoFallback) {
		return
	}
	t.Active, t.Pinned = tag, true
}
