package main

import (
	"encoding/json"
	"reflect"
	"testing"
)

func obJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Пары «вложенная ↔ плоская» по каждому протоколу, которого коснулся Xray 26.12.22.
var formPairs = []struct{ name, nested, flat string }{
	{"vless",
		`{"protocol":"vless","settings":{"vnext":[{"address":"a.example","port":443,"users":[{"id":"U","encryption":"none","flow":"xtls-rprx-vision"}]}]}}`,
		`{"protocol":"vless","settings":{"address":"a.example","port":443,"id":"U","encryption":"none","flow":"xtls-rprx-vision"}}`},
	{"vmess",
		`{"protocol":"vmess","settings":{"vnext":[{"address":"a.example","port":443,"users":[{"id":"U","security":"auto"}]}]}}`,
		`{"protocol":"vmess","settings":{"address":"a.example","port":443,"id":"U","security":"auto"}}`},
	{"trojan",
		`{"protocol":"trojan","settings":{"servers":[{"address":"a.example","port":443,"password":"P"}]}}`,
		`{"protocol":"trojan","settings":{"address":"a.example","port":443,"password":"P"}}`},
	{"shadowsocks",
		`{"protocol":"shadowsocks","settings":{"servers":[{"address":"a.example","port":8388,"method":"aes-128-gcm","password":"P"}]}}`,
		`{"protocol":"shadowsocks","settings":{"address":"a.example","port":8388,"method":"aes-128-gcm","password":"P"}}`},
	{"socks",
		`{"protocol":"socks","settings":{"servers":[{"address":"1.2.3.4","port":1080,"users":[{"user":"u","pass":"p"}]}]}}`,
		`{"protocol":"socks","settings":{"address":"1.2.3.4","port":1080,"user":"u","pass":"p"}}`},
	{"socks без пароля",
		`{"protocol":"socks","settings":{"servers":[{"address":"1.2.3.4","port":1080}]}}`,
		`{"protocol":"socks","settings":{"address":"1.2.3.4","port":1080}}`},
	{"http",
		`{"protocol":"http","settings":{"servers":[{"address":"1.2.3.4","port":3128,"users":[{"user":"u","pass":"p"}]}]}}`,
		`{"protocol":"http","settings":{"address":"1.2.3.4","port":3128,"user":"u","pass":"p"}}`},
}

func TestConvertOutboundBothWays(t *testing.T) {
	for _, p := range formPairs {
		nested, flat := obJSON(t, p.nested), obJSON(t, p.flat)
		got, _, ok := convertOutbound(nested, true)
		if !ok || !reflect.DeepEqual(got, flat) {
			t.Errorf("%s → плоская:\n got %s\nwant %s", p.name, mustMarshal(got), mustMarshal(flat))
		}
		back, _, ok := convertOutbound(flat, false)
		if !ok || !reflect.DeepEqual(back, nested) {
			t.Errorf("%s → вложенная:\n got %s\nwant %s", p.name, mustMarshal(back), mustMarshal(nested))
		}
		// Уже в нужной форме — не трогается.
		if _, _, ok := convertOutbound(flat, true); ok {
			t.Errorf("%s: плоская форма преобразована повторно", p.name)
		}
		if _, _, ok := convertOutbound(nested, false); ok {
			t.Errorf("%s: вложенная форма преобразована повторно", p.name)
		}
		// Исходные карты общие с кэшем подписок — менять их нельзя.
		if !reflect.DeepEqual(nested, obJSON(t, p.nested)) || !reflect.DeepEqual(flat, obJSON(t, p.flat)) {
			t.Errorf("%s: исходный outbound изменён", p.name)
		}
	}
}

func TestConvertOutboundEdgeCases(t *testing.T) {
	// Протоколы, которых изменение не коснулось, не трогаются.
	for _, s := range []string{
		`{"protocol":"wireguard","settings":{"peers":[{"endpoint":"a:1"}]}}`,
		`{"protocol":"hysteria","settings":{"version":2,"address":"a","port":443}}`,
		`{"protocol":"freedom"}`,
	} {
		if _, _, ok := convertOutbound(obJSON(t, s), true); ok {
			t.Errorf("преобразован посторонний outbound: %s", s)
		}
	}
	// Несколько серверов: берётся первый, с предупреждением.
	two := obJSON(t, `{"protocol":"trojan","settings":{"servers":[{"address":"a","port":1,"password":"x"},{"address":"b","port":2,"password":"y"}]}}`)
	got, warn, ok := convertOutbound(two, true)
	st, _ := got["settings"].(map[string]any)
	if !ok || warn == "" || st["address"] != "a" {
		t.Fatalf("несколько серверов: %s, warn=%q", mustMarshal(got), warn)
	}
	// У Trojan в плоской форме нет flow.
	tf := obJSON(t, `{"protocol":"trojan","settings":{"servers":[{"address":"a","port":1,"password":"x","flow":"xtls-rprx-direct"}]}}`)
	got, _, _ = convertOutbound(tf, true)
	if _, has := got["settings"].(map[string]any)["flow"]; has {
		t.Error("у Trojan в плоской форме остался flow")
	}
}

// Тег узла считается и по учётным данным: панель, перешедшая на плоскую форму,
// не должна превратить узлы в «новые» с пустой историей.
func TestNodeCredentialBothForms(t *testing.T) {
	for _, p := range formPairs {
		a, b := nodeCredential(obJSON(t, p.nested)), nodeCredential(obJSON(t, p.flat))
		if a != b {
			t.Errorf("%s: учётные данные расходятся: %q и %q", p.name, a, b)
		}
	}
}

func TestWithOutboundFormKeepsSource(t *testing.T) {
	src := obJSON(t, formPairs[0].nested)
	nodes := []Node{{Tag: "n", Outbound: src}}
	out := withOutboundForm(nodes, true)
	if _, nested := out[0].Outbound["settings"].(map[string]any)["vnext"]; nested {
		t.Fatal("узел не приведён к плоской форме")
	}
	if _, nested := nodes[0].Outbound["settings"].(map[string]any)["vnext"]; !nested {
		t.Fatal("исходный узел изменён")
	}
}
