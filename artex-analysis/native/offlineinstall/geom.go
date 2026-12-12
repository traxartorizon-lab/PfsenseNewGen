// SPDX-License-Identifier: AGPL-3.0-only
// Package offlineinstall currently provides read-only inventory and planning.
// It contains no disk writer, formatter, partitioner or installation action.
package offlineinstall

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
)

var ErrInventory = errors.New("offline_inventory_incomplete_or_unsafe")

const maxXML = 2 << 20

type node struct {
	name     string
	attrs    map[string]string
	text     string
	children []*node
}

// The kernel XML has no DTD, namespaces, processing instructions or arbitrary
// mixed content. Enforce bounds before constructing any topology objects.
func parseXML(data []byte) (*node, error) {
	if len(data) == 0 || len(data) > maxXML {
		return nil, ErrInventory
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	var stack []*node
	var root *node
	count := 0
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, ErrInventory
		}
		switch v := t.(type) {
		case xml.StartElement:
			count++
			if count > 32768 || len(stack) >= 16 || v.Name.Space != "" || len(v.Name.Local) > 64 || len(v.Attr) > 1 {
				return nil, ErrInventory
			}
			n := &node{name: v.Name.Local, attrs: map[string]string{}}
			for _, a := range v.Attr {
				if a.Name.Space != "" || (a.Name.Local != "id" && a.Name.Local != "ref") || !idPattern.MatchString(a.Value) {
					return nil, ErrInventory
				}
				n.attrs[a.Name.Local] = a.Value
			}
			if len(stack) == 0 {
				if root != nil {
					return nil, ErrInventory
				}
				root = n
			} else {
				p := stack[len(stack)-1]
				p.children = append(p.children, n)
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, ErrInventory
			}
			n := stack[len(stack)-1]
			if len(n.children) > 0 && strings.TrimSpace(n.text) != "" {
				return nil, ErrInventory
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 {
				if strings.TrimSpace(string(v)) != "" {
					return nil, ErrInventory
				}
				continue
			}
			n := stack[len(stack)-1]
			if len(n.text)+len(v) > 4096 {
				return nil, ErrInventory
			}
			n.text += string(v)
		default:
			return nil, ErrInventory
		}
	}
	if root == nil || len(stack) != 0 || root.name != "mesh" || len(root.attrs) != 0 {
		return nil, ErrInventory
	}
	return root, nil
}

var idPattern = regexp.MustCompile(`^0x[0-9a-f]{1,16}$`)
var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/+\-]{0,127}$`)
var classPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,31}$`)
var modePattern = regexp.MustCompile(`^r[0-9]{1,7}w[0-9]{1,7}e[0-9]{1,7}$`)

func children(n *node, allowed string) (map[string][]*node, error) {
	m := map[string][]*node{}
	for _, c := range n.children {
		if !strings.Contains("|"+allowed+"|", "|"+c.name+"|") {
			return nil, ErrInventory
		}
		m[c.name] = append(m[c.name], c)
	}
	return m, nil
}
func scalar(m map[string][]*node, key string, required bool) (string, error) {
	x := m[key]
	if len(x) == 0 && !required {
		return "", nil
	}
	if len(x) != 1 || len(x[0].attrs) != 0 || len(x[0].children) != 0 {
		return "", ErrInventory
	}
	return strings.TrimSpace(x[0].text), nil
}
func ref(m map[string][]*node, key string) (string, error) {
	x := m[key]
	if len(x) != 1 || len(x[0].attrs) != 1 || x[0].attrs["ref"] == "" || len(x[0].children) != 0 || strings.TrimSpace(x[0].text) != "" {
		return "", ErrInventory
	}
	return x[0].attrs["ref"], nil
}
func config(m map[string][]*node) (map[string]string, error) {
	r := map[string]string{}
	if len(m["config"]) == 0 {
		return r, nil
	}
	if len(m["config"]) != 1 {
		return nil, ErrInventory
	}
	n := m["config"][0]
	if len(n.attrs) != 0 || strings.TrimSpace(n.text) != "" {
		return nil, ErrInventory
	}
	for _, c := range n.children {
		if len(c.attrs) != 0 || len(c.children) != 0 || !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`).MatchString(c.name) {
			return nil, ErrInventory
		}
		if _, ok := r[c.name]; ok {
			return nil, ErrInventory
		}
		r[c.name] = strings.TrimSpace(c.text)
	}
	return r, nil
}
func integer(s string) (uint64, error) {
	if s == "" || len(s) > 20 || strings.Trim(s, "0123456789") != "" {
		return 0, ErrInventory
	}
	v, e := strconv.ParseUint(s, 10, 64)
	if e != nil {
		return 0, ErrInventory
	}
	return v, nil
}

type provider struct {
	id, name, geom, mode, serial string
	aliases                      []string
	bytes, sector                uint64
}
type geom struct {
	id, class, name                 string
	providers, parents, parentModes []string
}
type topology struct {
	providers map[string]*provider
	geoms     map[string]*geom
	names     map[string]string
}

func graph(data []byte) (*topology, error) {
	root, err := parseXML(data)
	if err != nil {
		return nil, err
	}
	t := &topology{providers: map[string]*provider{}, geoms: map[string]*geom{}, names: map[string]string{}}
	ids := map[string]bool{}
	classes := map[string]bool{}
	claim := func(n *node) bool {
		id := n.attrs["id"]
		if len(n.attrs) != 1 || id == "" || id == "0x0" || ids[id] {
			return false
		}
		ids[id] = true
		return true
	}
	for _, c := range root.children {
		if c.name != "class" || !claim(c) || len(classes) >= 128 {
			return nil, ErrInventory
		}
		cm, e := children(c, "name|geom")
		if e != nil {
			return nil, e
		}
		cn, e := scalar(cm, "name", true)
		if e != nil || !classPattern.MatchString(cn) || classes[cn] {
			return nil, ErrInventory
		}
		classes[cn] = true
		for _, gn := range cm["geom"] {
			if !claim(gn) || len(t.geoms) >= 4096 {
				return nil, ErrInventory
			}
			gm, e := children(gn, "class|name|rank|config|consumer|provider")
			if e != nil {
				return nil, e
			}
			cr, e := ref(gm, "class")
			if e != nil || cr != c.attrs["id"] {
				return nil, ErrInventory
			}
			name, e := scalar(gm, "name", true)
			if e != nil || !namePattern.MatchString(name) {
				return nil, ErrInventory
			}
			rank, e := scalar(gm, "rank", true)
			if e != nil {
				return nil, e
			}
			if v, e := integer(rank); e != nil || v > 4096 {
				return nil, ErrInventory
			}
			if _, e = config(gm); e != nil {
				return nil, e
			}
			g := &geom{id: gn.attrs["id"], class: cn, name: name}
			t.geoms[g.id] = g
			for _, pn := range gm["provider"] {
				if !claim(pn) || len(t.providers) >= 4096 {
					return nil, ErrInventory
				}
				pm, e := children(pn, "geom|mode|name|alias|mediasize|sectorsize|stripesize|stripeoffset|config")
				if e != nil {
					return nil, e
				}
				pr, e := ref(pm, "geom")
				if e != nil || pr != g.id {
					return nil, ErrInventory
				}
				p := &provider{id: pn.attrs["id"], geom: g.id}
				p.name, e = scalar(pm, "name", true)
				if e != nil || !namePattern.MatchString(p.name) {
					return nil, ErrInventory
				}
				p.mode, e = scalar(pm, "mode", true)
				if e != nil || !modePattern.MatchString(p.mode) {
					return nil, ErrInventory
				}
				for _, field := range []string{"mediasize", "sectorsize", "stripesize", "stripeoffset"} {
					s, e := scalar(pm, field, true)
					if e != nil {
						return nil, e
					}
					v, e := integer(s)
					if e != nil {
						return nil, e
					}
					if field == "mediasize" {
						p.bytes = v
					}
					if field == "sectorsize" {
						p.sector = v
					}
				}
				if p.sector == 0 || p.sector > 65536 || p.sector&(p.sector-1) != 0 || p.bytes == 0 || p.bytes%p.sector != 0 {
					return nil, ErrInventory
				}
				cfg, e := config(pm)
				if e != nil {
					return nil, e
				}
				p.serial = cfg["ident"]
				for _, a := range pm["alias"] {
					if len(a.attrs) != 0 || len(a.children) != 0 || !namePattern.MatchString(strings.TrimSpace(a.text)) {
						return nil, ErrInventory
					}
					p.aliases = append(p.aliases, strings.TrimSpace(a.text))
				}
				for _, name := range append([]string{p.name}, p.aliases...) {
					if _, exists := t.names[name]; exists {
						return nil, ErrInventory
					}
					t.names[name] = p.id
				}
				t.providers[p.id] = p
				g.providers = append(g.providers, p.id)
			}
			for _, co := range gm["consumer"] {
				if !claim(co) {
					return nil, ErrInventory
				}
				m, e := children(co, "geom|provider|mode|config")
				if e != nil {
					return nil, e
				}
				gr, e := ref(m, "geom")
				if e != nil || gr != g.id {
					return nil, ErrInventory
				}
				parent, e := ref(m, "provider")
				if e != nil {
					return nil, e
				}
				mode, e := scalar(m, "mode", true)
				if e != nil || !modePattern.MatchString(mode) {
					return nil, ErrInventory
				}
				if _, e = config(m); e != nil {
					return nil, e
				}
				g.parents = append(g.parents, parent)
				g.parentModes = append(g.parentModes, mode)
			}
		}
	}
	// Every edge must resolve and the dependency graph must be acyclic. A
	// partially detached consumer or unknown provider invalidates all plans.
	seen, active := map[string]bool{}, map[string]bool{}
	var visit func(string, int) error
	visit = func(id string, depth int) error {
		if depth > 64 || active[id] {
			return ErrInventory
		}
		if seen[id] {
			return nil
		}
		g := t.geoms[id]
		active[id] = true
		for _, pid := range g.parents {
			p := t.providers[pid]
			if p == nil {
				return ErrInventory
			}
			if e := visit(p.geom, depth+1); e != nil {
				return e
			}
		}
		delete(active, id)
		seen[id] = true
		return nil
	}
	for id := range t.geoms {
		if visit(id, 0) != nil {
			return nil, ErrInventory
		}
	}
	return t, nil
}
