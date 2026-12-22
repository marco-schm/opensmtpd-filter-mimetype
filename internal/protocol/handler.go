package protocol

import (
	"bufio"
	"fmt"
	"strings"

	"github.com/marco-schm/opensmtpd-filter-mimetype/internal/logging"
	"github.com/marco-schm/opensmtpd-filter-mimetype/internal/mail"
	"github.com/marco-schm/opensmtpd-filter-mimetype/internal/session"
)

type ProtocolHandler struct {
	SessionManager  *session.Manager
	AllowedMime     map[string]bool
	HeaderSize      int
	MaxInspectBytes int
	Writer          *bufio.Writer
	CheckFunc       func(string, map[string]bool, int) string
}

func NewProtocolHandler(sessMgr *session.Manager, allowed map[string]bool, headerSize, maxInspectBytes int, w *bufio.Writer) *ProtocolHandler {
	return &ProtocolHandler{
		SessionManager:  sessMgr,
		AllowedMime:     allowed,
		HeaderSize:      headerSize,
		MaxInspectBytes: maxInspectBytes,
		Writer:          w,
		CheckFunc:       mail.CheckMail,
	}
}

func (p *ProtocolHandler) HandleDataLine(sid, token, line string) {
	s := p.SessionManager.GetOrCreate(sid)
	// Buffer the unescaped form for analysis (the terminating dot is not
	// part of the message), but echo the line back unchanged so the
	// dot-escaping of the filter protocol is preserved. Like smtpd, remove
	// one leading dot even if the client did not escape the line.
	if line != "." {
		stored := strings.TrimPrefix(line, ".")
		if p.MaxInspectBytes > 0 && s.Data.Len()+len(stored)+1 > p.MaxInspectBytes {
			s.Truncated = true
		} else {
			s.Data.WriteString(stored)
			s.Data.WriteByte('\n')
		}
	}
	p.produceOutput("filter-dataline", sid, token, "%s", line)
}

func (p *ProtocolHandler) HandleCommit(sid, token string) {
	s := p.SessionManager.GetOrCreate(sid)
	var reason string
	if s.Truncated {
		// The tail of the message was never buffered, so it cannot be
		// inspected: reject instead of letting it through unchecked.
		logging.Warn("[%s] Message exceeds max_inspect_bytes (%d), rejected.", sid, p.MaxInspectBytes)
		reason = "Message too large for inspection"
	} else {
		reason = p.check(s.Data.String())
	}
	if reason == "" {
		p.produceOutput("filter-result", sid, token, "proceed")
	} else {
		p.produceOutput("filter-result", sid, token, "reject|550 Policy violation: %s", reason)
	}

	p.SessionManager.Delete(sid)
}

// check runs CheckFunc and rejects the mail if it panics. Without a result
// smtpd would wait forever. The panic value may contain mail content and is
// therefore not logged.
func (p *ProtocolHandler) check(rawMail string) (reason string) {
	defer func() {
		if recover() != nil {
			logging.Warn("Unexpected failure while checking a message, rejected.")
			reason = "Message could not be inspected"
		}
	}()
	return p.CheckFunc(rawMail, p.AllowedMime, p.HeaderSize)
}

// HandleTxReset drops any buffered message data when a transaction ends
// (RSET, rollback or after commit), so a follow-up mail in the same
// connection is not analyzed together with leftovers of the previous one.
func (p *ProtocolHandler) HandleTxReset(sid string) {
	p.SessionManager.Delete(sid)
	logging.Debug("[%s] Transaction reset, message buffer cleared.", sid)
}

func (p *ProtocolHandler) HandleDisconnect(sid string) {
	p.SessionManager.Delete(sid)
	logging.Debug("[%s] Session cleaned up.", sid)
}

func (p *ProtocolHandler) produceOutput(msgType, sid, token, format string, a ...interface{}) {
	payload := fmt.Sprintf(format, a...)
	fmt.Fprintf(p.Writer, "%s|%s|%s|%s\n", msgType, sid, token, payload)
	if err := p.Writer.Flush(); err != nil {
		logging.Warn("Failed to write to stdout: %v", err)
	}
}
