// SPDX-License-Identifier: AGPL-3.0-only
package safejson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrInvalid = errors.New("invalid_json")
var rawType = reflect.TypeOf(json.RawMessage{})
var timeType = reflect.TypeOf(time.Time{})

// Validate rejects duplicates, invalid UTF-8, trailing values and excessive
// nesting before a typed decoder can overwrite or allocate a full object graph.
func Validate(data []byte, max int) error {
	if max <= 0 || max > 1048576 || len(data) == 0 || len(data) > max || !utf8.Valid(data) {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 16 {
			return ErrInvalid
		}
		token, err := d.Token()
		if err != nil {
			return ErrInvalid
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				keyToken, err := d.Token()
				key, ok := keyToken.(string)
				if err != nil || !ok || seen[key] {
					return ErrInvalid
				}
				seen[key] = true
				if walk(depth+1) != nil {
					return ErrInvalid
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim('}') {
				return ErrInvalid
			}
		case '[':
			for d.More() {
				if walk(depth+1) != nil {
					return ErrInvalid
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim(']') {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
		return nil
	}
	if walk(0) != nil {
		return ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrInvalid
	}
	return nil
}

// Decode permits unknown metadata only when requested, while still refusing
// case aliases of fields consumed by the typed schema. RawMessage is validated
// as JSON here; its semantic interpretation belongs to the caller.
func Decode(data []byte, target any, max int, allowUnknown bool) error {
	if Validate(data, max) != nil {
		return ErrInvalid
	}
	typ := reflect.TypeOf(target)
	if typ == nil || typ.Kind() != reflect.Pointer || reflect.ValueOf(target).IsNil() {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var value any
	if d.Decode(&value) != nil {
		return ErrInvalid
	}
	if shape(value, typ.Elem(), allowUnknown, 0) != nil {
		return ErrInvalid
	}
	d = json.NewDecoder(bytes.NewReader(data))
	if !allowUnknown {
		d.DisallowUnknownFields()
	}
	if d.Decode(target) != nil {
		return ErrInvalid
	}
	if d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}

func shape(value any, typ reflect.Type, allowUnknown bool, depth int) error {
	if depth > 16 {
		return ErrInvalid
	}
	if typ == rawType {
		return nil
	}
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
		if typ == rawType {
			return nil
		}
	}
	if typ == timeType {
		text, ok := value.(string)
		if !ok || len(text) > 35 {
			return ErrInvalid
		}
		_, err := time.Parse(time.RFC3339Nano, text)
		if err != nil {
			return ErrInvalid
		}
		return nil
	}
	if value == nil {
		return ErrInvalid
	}
	switch typ.Kind() {
	case reflect.Struct:
		object, ok := value.(map[string]any)
		if !ok {
			return ErrInvalid
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			tag := strings.Split(f.Tag.Get("json"), ",")[0]
			if f.PkgPath == "" && tag != "" && tag != "-" {
				fields[tag] = f.Type
			}
		}
		for key, v := range object {
			field, ok := fields[key]
			if !ok {
				for known := range fields {
					if strings.EqualFold(key, known) {
						return ErrInvalid
					}
				}
				if !allowUnknown {
					return ErrInvalid
				}
				continue
			}
			if shape(v, field, allowUnknown, depth+1) != nil {
				return ErrInvalid
			}
		}
	case reflect.Map:
		object, ok := value.(map[string]any)
		if !ok || typ.Key().Kind() != reflect.String {
			return ErrInvalid
		}
		for _, v := range object {
			if shape(v, typ.Elem(), allowUnknown, depth+1) != nil {
				return ErrInvalid
			}
		}
	case reflect.Slice:
		array, ok := value.([]any)
		if !ok {
			return ErrInvalid
		}
		for _, v := range array {
			if shape(v, typ.Elem(), allowUnknown, depth+1) != nil {
				return ErrInvalid
			}
		}
	case reflect.String:
		if _, ok := value.(string); !ok {
			return ErrInvalid
		}
	case reflect.Bool:
		if _, ok := value.(bool); !ok {
			return ErrInvalid
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if _, ok := value.(json.Number); !ok {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}
