package stream

import (
	"bytes"
	"math"
	"unicode/utf8"
)

// bom is the U+FEFF byte order mark ignored once at the very start of the body
// (2.14).
var bom = []byte{0xef, 0xbb, 0xbf}

// field is one SSE field line (2.10).
type field struct {
	name  string
	value []byte
}

// event is one complete SSE event: its field lines and the index of the byte
// that completed its terminating blank line, counted in body bytes after the
// BOM was stripped (2.6, 4.5; the reference maps end-1 to an arrival time).
type event struct {
	fields []field
	end    int
}

// sseParser turns body chunks into complete SSE events (2.6-2.14). It keeps its
// partial state across feeds and accepts any split. It bounds the bytes it
// retains: once one event grows past the budget it sets exceeded and drops its
// field lines, so a hostile body cannot exhaust memory (2.17).
type sseParser struct {
	decided   bool
	prefix    []byte
	skipped   int // BOM bytes stripped from the stream
	offset    int // bytes consumed from the body, the stripped BOM included
	line      []byte
	pendingCR bool
	fields    []field
	size      int64 // field-line bytes of the event being assembled
	lineSize  int64 // the part of size that belongs to the unfinished line
	dataSize  int64 // bytes of the joined data value so far
	limit     int64
	dataLimit int64 // bounds the joined data value; 0 means no bound
	exceeded  bool
	emit      func(event) error // the last feed's sink, so reset can end a lone CR
}

// maxEventBytes bounds the wire size of one event: its data value plus at most
// one `data: ` prefix and terminator per byte, plus the constant lines. The cap
// of 2.17 is on the data value, not on the bytes the event occupies.
func maxEventBytes(frameMaxBytes int64) int64 {
	const overhead = 4096
	if frameMaxBytes > (math.MaxInt64-overhead)/8 {
		return math.MaxInt64
	}
	return 8*frameMaxBytes + overhead
}

// newSSEParser returns a parser that accepts at most limit wire bytes per event;
// limit <= 0 means no budget.
func newSSEParser(limit int64) *sseParser { return &sseParser{limit: limit} }

// feed consumes one body chunk and emits every event it completes, in order.
// An error from emit stops the feed and is returned.
func (p *sseParser) feed(chunk []byte, emit func(event) error) error {
	p.emit = emit
	for _, b := range chunk {
		if !p.decided {
			p.prefix = append(p.prefix, b)
			// 2.14: keep buffering while the bytes so far are a BOM prefix.
			if len(p.prefix) < len(bom) && bytes.Equal(p.prefix, bom[:len(p.prefix)]) {
				p.offset++
				continue
			}
			p.decided = true
			body := p.prefix
			p.prefix = nil
			if bytes.Equal(body, bom) {
				p.skipped = len(bom)
				p.offset++
				continue
			}
			for _, pb := range body {
				if err := p.put(pb, emit); err != nil {
					return err
				}
			}
			continue
		}
		if err := p.put(b, emit); err != nil {
			return err
		}
	}
	return nil
}

// put advances the line machine by one body byte; p.offset is the byte's index
// in the unstripped body.
func (p *sseParser) put(b byte, emit func(event) error) error {
	if p.exceeded {
		// Stop retaining: the verifier aborts on the first such feed.
		p.offset++
		return nil
	}
	if p.pendingCR {
		// The pending CR was a lone terminator unless this byte is its LF.
		p.pendingCR = false
		p.offset++ // the resolved CR now counts
		if b == '\n' {
			end := p.offset - p.skipped // CRLF completes at this LF
			p.offset++
			return p.endLine(end, emit)
		}
		if err := p.endLine(p.offset-1-p.skipped, emit); err != nil {
			return err
		}
		if p.exceeded {
			return nil
		}
	}
	switch b {
	case '\r':
		// Do not end the line yet: the next byte tells a lone CR from a CRLF.
		p.pendingCR = true
		p.add(1)
	case '\n':
		p.add(1)
		end := p.offset - p.skipped
		p.offset++
		return p.endLine(end, emit)
	default:
		p.line = append(p.line, b)
		p.add(1)
		// One line can carry no more than the data value and its own framing.
		if p.dataLimit > 0 && p.dataSize+int64(len(p.line)) > p.dataLimit+maxEventOverhead {
			p.exceed()
		}
		p.offset++
	}
	return nil
}

// endLine finishes the buffered line; end is the stripped index of the byte
// that terminated it.
func (p *sseParser) endLine(end int, emit func(event) error) error {
	line, lineSize := p.line, p.lineSize
	p.line, p.lineSize = nil, 0
	if p.exceeded {
		return nil
	}
	if len(line) == 0 {
		// A blank line closes the event only after a field line.
		if len(p.fields) == 0 {
			p.size = 0
			return nil
		}
		ev := event{fields: p.fields, end: end}
		p.fields = nil
		p.size, p.dataSize = 0, 0
		return emit(ev)
	}
	if line[0] == ':' {
		p.size -= lineSize
		return nil // 2.12: a comment belongs to no event
	}
	name := line
	var value []byte
	if i := bytes.IndexByte(line, ':'); i >= 0 {
		name = line[:i]
		value = line[i+1:]
		if len(value) > 0 && value[0] == ' ' {
			value = value[1:] // one leading SP only
		}
	}
	p.retain(string(name), value)
	return nil
}

// retain adds one field line to the event. The data lines become one joined
// value (2.10), and only as many other lines are kept as parseFrame needs to
// refuse a repeated or malformed one, so memory follows the data value and not
// the number of lines.
func (p *sseParser) retain(name string, value []byte) {
	if p.limit <= 0 {
		p.fields = append(p.fields, field{name: name, value: append([]byte(nil), value...)})
		return
	}
	keep := true
	switch name {
	case "data":
		for i := range p.fields {
			if p.fields[i].name == "data" {
				p.fields[i].value = append(append(p.fields[i].value, '\n'), value...)
				p.countData(int64(len(value)) + 1)
				return
			}
		}
		p.countData(int64(len(value)))
	case "event", "jack", "id", "retry":
		same := 0
		for _, f := range p.fields {
			if f.name == name {
				same++
			}
		}
		keep = same < 2
	default:
		if utf8.Valid(value) {
			// 2.13: ignored, but the first line makes the event exist (2.6).
			keep = len(p.fields) == 0
			break
		}
		// 2.10: one invalid value is enough to refuse the frame.
		for _, f := range p.fields {
			keep = keep && utf8.Valid(f.value)
		}
	}
	if keep && !p.exceeded {
		p.fields = append(p.fields, field{name: name, value: append([]byte(nil), value...)})
	}
}

// countData charges n bytes of the joined data value (2.17).
func (p *sseParser) countData(n int64) {
	p.dataSize += n
	if p.dataLimit > 0 && p.dataSize > p.dataLimit {
		p.exceed()
	}
}

// add charges n retained bytes and stops retaining once the budget is passed.
func (p *sseParser) add(n int64) {
	p.size += n
	p.lineSize += n
	if p.limit > 0 && p.size > p.limit {
		p.exceed()
	}
}

func (p *sseParser) exceed() {
	p.exceeded = true
	p.line = nil
	p.fields = nil
}

// reset discards the unfinished line and event, but first ends a pending lone
// CR, which did terminate its line and possibly its event (2.14).
func (p *sseParser) reset() {
	if p.pendingCR {
		p.pendingCR = false
		end := p.offset - p.skipped
		p.offset++
		if !p.exceeded && p.emit != nil {
			_ = p.endLine(end, p.emit) // any error is already recorded by emit
		}
	}
	p.line = nil
	p.fields = nil
	p.size, p.lineSize, p.dataSize = 0, 0, 0
	p.pendingCR = false
	p.emit = nil
}

// stripped returns the number of body bytes consumed after the BOM was
// stripped; it is the length of the offset space Arrival indexes.
func (p *sseParser) stripped() int { return p.offset - p.skipped }
