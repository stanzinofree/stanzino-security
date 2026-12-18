package f2b

import (
	"errors"
	"fmt"
	"strings"
)

// parsePyList parses the Python list literals `fail2ban-client -d` prints:
// nested lists of quoted strings, numbers, True/False/None. Scalars that are
// not strings are returned as their literal text ("3", "True").
func parsePyList(s string) ([]any, error) {
	p := &pyParser{s: s}
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	l, ok := v.([]any)
	if !ok {
		return nil, errors.New("not a list")
	}
	return l, nil
}

type pyParser struct {
	s string
	i int
}

func (p *pyParser) skipSpace() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *pyParser) value() (any, error) {
	p.skipSpace()
	if p.i >= len(p.s) {
		return nil, errors.New("unexpected end")
	}
	switch c := p.s[p.i]; c {
	case '[':
		return p.list()
	case '\'', '"':
		return p.str(c)
	}
	start := p.i
	for p.i < len(p.s) && !strings.ContainsRune(",] ", rune(p.s[p.i])) {
		p.i++
	}
	if start == p.i {
		return nil, fmt.Errorf("unexpected %q at %d", p.s[p.i], p.i)
	}
	return p.s[start:p.i], nil
}

func (p *pyParser) list() ([]any, error) {
	p.i++ // [
	out := []any{}
	for {
		p.skipSpace()
		if p.i < len(p.s) && p.s[p.i] == ']' {
			p.i++
			return out, nil
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.skipSpace()
		if p.i >= len(p.s) {
			return nil, errors.New("unterminated list")
		}
		if p.s[p.i] == ',' {
			p.i++
		}
	}
}

func (p *pyParser) str(quote byte) (string, error) {
	p.i++
	var b strings.Builder
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == quote:
			p.i++
			return b.String(), nil
		case c == '\\' && p.i+1 < len(p.s):
			p.i++
			switch e := p.s[p.i]; e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case '\\', '\'', '"':
				b.WriteByte(e)
			default: // \x.., \u....: kept verbatim, we never act on these bytes
				b.WriteByte('\\')
				b.WriteByte(e)
			}
		default:
			b.WriteByte(c)
		}
		p.i++
	}
	return "", errors.New("unterminated string")
}
