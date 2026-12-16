package eml

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/mail"
	"regexp"
	"strings"
)

type Message struct {
	Raw                  []byte
	Headers              mail.Header
	Body                 []byte
	From                 *mail.Address
	ReturnPath           string
	MessageID            string
	Subject              string
	Date                 string
	Received             []ReceivedHop
	AuthResults          []string
	DKIMHeaders          []string
	ARCHeaders           []string
	ARCSeals             []string
	ARCMessageSignatures []string
	ARCAuthResults       []string
}

type ReceivedHop struct {
	Raw  string
	From string
	By   string
	IP   net.IP
	With string
}

func Parse(raw []byte) (*Message, error) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("mail.ReadMessage: %w", err)
	}

	body, _ := readAll(m.Body)

	msg := &Message{
		Raw:     raw,
		Headers: m.Header,
		Body:    body,
	}

	if from := m.Header.Get("From"); from != "" {
		if addr, err := mail.ParseAddress(from); err == nil {
			msg.From = addr
		}
	}

	msg.ReturnPath = strings.Trim(m.Header.Get("Return-Path"), "<>")
	msg.MessageID = m.Header.Get("Message-ID")
	msg.Subject = m.Header.Get("Subject")
	msg.Date = m.Header.Get("Date")

	for _, h := range m.Header["Received"] {
		msg.Received = append(msg.Received, parseReceived(h))
	}
	msg.AuthResults = m.Header["Authentication-Results"]
	msg.DKIMHeaders = m.Header["Dkim-Signature"]
	msg.ARCSeals = append(msg.ARCSeals, m.Header["Arc-Seal"]...)
	msg.ARCMessageSignatures = append(msg.ARCMessageSignatures, m.Header["Arc-Message-Signature"]...)
	msg.ARCAuthResults = append(msg.ARCAuthResults, m.Header["Arc-Authentication-Results"]...)
	msg.ARCHeaders = append(msg.ARCHeaders, msg.ARCSeals...)
	msg.ARCHeaders = append(msg.ARCHeaders, msg.ARCMessageSignatures...)
	msg.ARCHeaders = append(msg.ARCHeaders, msg.ARCAuthResults...)

	return msg, nil
}

func readAll(r interface {
	Read([]byte) (int, error)
}) ([]byte, error) {
	var buf bytes.Buffer
	s := bufio.NewReader(r)
	_, err := buf.ReadFrom(s)
	return buf.Bytes(), err
}

var (
	reFrom = regexp.MustCompile(`(?i)from\s+([^\s;]+)`)
	reBy   = regexp.MustCompile(`(?i)\sby\s+([^\s;]+)`)
	reWith = regexp.MustCompile(`(?i)\swith\s+([^\s;]+)`)
	reIP   = regexp.MustCompile(`\[([0-9a-fA-F:.]+)\]`)
)

func parseReceived(raw string) ReceivedHop {
	hop := ReceivedHop{Raw: raw}
	if m := reFrom.FindStringSubmatch(raw); len(m) == 2 {
		hop.From = m[1]
	}
	if m := reBy.FindStringSubmatch(raw); len(m) == 2 {
		hop.By = m[1]
	}
	if m := reWith.FindStringSubmatch(raw); len(m) == 2 {
		hop.With = m[1]
	}
	if m := reIP.FindStringSubmatch(raw); len(m) == 2 {
		hop.IP = net.ParseIP(m[1])
	}
	return hop
}

// OriginIP returns the IP of the outermost sender (last Received hop in header order, first chronologically).
func (m *Message) OriginIP() net.IP {
	for i := len(m.Received) - 1; i >= 0; i-- {
		// IsGlobalUnicast drops loopback, link-local (fe80::/10, 169.254/16) and multicast.
		if ip := m.Received[i].IP; ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			return ip
		}
	}
	return nil
}

// FromDomain returns domain part of From header.
func (m *Message) FromDomain() string {
	if m.From == nil {
		return ""
	}
	at := strings.LastIndex(m.From.Address, "@")
	if at < 0 {
		return ""
	}
	return strings.ToLower(m.From.Address[at+1:])
}

// ReturnPathDomain returns domain used for SPF (MAIL FROM).
func (m *Message) ReturnPathDomain() string {
	if m.ReturnPath == "" {
		return ""
	}
	at := strings.LastIndex(m.ReturnPath, "@")
	if at < 0 {
		return ""
	}
	return strings.ToLower(m.ReturnPath[at+1:])
}
