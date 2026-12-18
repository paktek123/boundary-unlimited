// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"sort"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/paktek123/hadd/internal/notify/sender"
)

// notifierKeys are the only keys a notifier block accepts. There is no TLS
// option at all: every sender uses the guarded https dialer.
var notifierKeys = map[string]bool{"type": true, "url": true, "secret": true, "events": true}

// emailNotifierKeys are the only keys an email notifier block accepts. There
// is no plaintext, skip_verify or inline password key: tls_mode is mandatory
// and the password is only a reference (env:// or absolute file://).
var emailNotifierKeys = map[string]bool{
	"type": true, "events": true, "host": true, "port": true, "tls_mode": true,
	"from": true, "to": true, "username": true, "password": true, "controller_address": true,
}

// parseNotifiers parses the `notifier "<name>" { type, url, secret, events }` blocks.
// Unknown keys fail the load (so skip_verify or TLS options cannot be set).
// Errors never contain the url or secret values.
func parseNotifiers(root *ast.ObjectList) ([]sender.Destination, error) {
	var out []sender.Destination
	for _, item := range root.Filter("notifier").Items {
		if len(item.Keys) != 1 {
			return nil, fmt.Errorf(`"notifier" blocks need exactly one label: notifier "<name>" { ... }`)
		}
		name := fmt.Sprint(item.Keys[0].Token.Value())
		obj, ok := item.Val.(*ast.ObjectType)
		if !ok {
			return nil, fmt.Errorf(`notifier %q is not a block`, name)
		}
		isEmail := false
		if t, ok := stringKey(obj, "type"); ok && t == sender.TypeEmail {
			isEmail = true
		}
		allowed := notifierKeys
		if isEmail {
			allowed = emailNotifierKeys
		}
		var unknown []string
		for _, kv := range obj.List.Items {
			k := "?"
			if len(kv.Keys) > 0 {
				k = fmt.Sprint(kv.Keys[0].Token.Value())
			}
			if len(kv.Keys) != 1 || !allowed[k] {
				unknown = append(unknown, k)
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			return nil, fmt.Errorf("notifier %q: unknown or unsupported keys %v", name, unknown)
		}
		if isEmail {
			d, err := parseEmailNotifier(name, obj, item.Val)
			if err != nil {
				return nil, err
			}
			for _, p := range out {
				if p.Name == d.Name {
					return nil, fmt.Errorf("duplicate notifier %q", d.Name)
				}
			}
			out = append(out, d)
			continue
		}
		var raw struct {
			Type   string `hcl:"type"`
			URL    string `hcl:"url"`
			Secret string `hcl:"secret"`
			// Events is an optional allow-list of notification kinds. The
			// fan-out enforces it per destination (notify.NewKindFilter).
			Events []string `hcl:"events"`
		}
		if err := hcl.DecodeObject(&raw, item.Val); err != nil {
			return nil, fmt.Errorf("notifier %q: invalid block", name)
		}
		if hasKey(obj, "events") && len(raw.Events) == 0 {
			// An explicit empty list is ambiguous (none or all); refuse it.
			return nil, fmt.Errorf("notifier %q: events must not be empty; omit it to receive all kinds", name)
		}
		d := sender.Destination{Name: name, Type: raw.Type, URL: raw.URL, SecretRef: raw.Secret, Kinds: raw.Events}
		if err := d.Validate(); err != nil {
			return nil, err
		}
		for _, p := range out {
			if p.Name == d.Name {
				return nil, fmt.Errorf("duplicate notifier %q", d.Name)
			}
		}
		out = append(out, d)
	}
	return out, nil
}

func hasKey(obj *ast.ObjectType, key string) bool {
	for _, kv := range obj.List.Items {
		if len(kv.Keys) == 1 && fmt.Sprint(kv.Keys[0].Token.Value()) == key {
			return true
		}
	}
	return false
}

// stringKey returns the value of a plain string key of obj.
func stringKey(obj *ast.ObjectType, key string) (string, bool) {
	for _, kv := range obj.List.Items {
		if len(kv.Keys) == 1 && fmt.Sprint(kv.Keys[0].Token.Value()) == key {
			if lit, ok := kv.Val.(*ast.LiteralType); ok {
				return fmt.Sprint(lit.Token.Value()), true
			}
		}
	}
	return "", false
}

// parseEmailNotifier parses one email notifier block. Errors never contain
// addresses, hosts or password references.
func parseEmailNotifier(name string, obj *ast.ObjectType, val ast.Node) (sender.Destination, error) {
	var raw struct {
		Type       string   `hcl:"type"`
		Events     []string `hcl:"events"`
		Host       string   `hcl:"host"`
		Port       int      `hcl:"port"`
		TLSMode    string   `hcl:"tls_mode"`
		From       string   `hcl:"from"`
		To         []string `hcl:"to"`
		Username   string   `hcl:"username"`
		Password   string   `hcl:"password"`
		Controller string   `hcl:"controller_address"`
	}
	if err := hcl.DecodeObject(&raw, val); err != nil {
		return sender.Destination{}, fmt.Errorf("notifier %q: invalid block", name)
	}
	if hasKey(obj, "events") && len(raw.Events) == 0 {
		return sender.Destination{}, fmt.Errorf("notifier %q: events must not be empty; omit it to receive all kinds", name)
	}
	d := sender.Destination{
		Name: name, Type: sender.TypeEmail, Kinds: raw.Events,
		Email: &sender.EmailConfig{
			Host: raw.Host, Port: raw.Port, TLSMode: raw.TLSMode, From: raw.From, To: raw.To,
			Username: raw.Username, PasswordRef: raw.Password, ControllerAddr: raw.Controller,
		},
	}
	if err := d.Validate(); err != nil {
		return sender.Destination{}, err
	}
	return d, nil
}
