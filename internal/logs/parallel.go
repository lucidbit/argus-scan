package logs

import (
	"reflect"
	"runtime"
	"strings"
	"sync"
)

// Parsing is the costliest part of reading. Workers parse batches of lines
// while one consumer handles the results in input order, so counts, line
// numbers and the order of requests stay those of a serial read.
// A batch ends at parseBatchLines lines or parseBatchBytes of text, so
// long lines do not multiply the memory that queued batches hold.
const (
	parseBatchLines = 1024
	parseBatchBytes = 1 << 20
	maxParseWorkers = 4
)

// parsedLine is one line read and parsed.
type parsedLine struct {
	request Request
	format  string
	line    int
	start   int64
}

// parseBatch is a run of lines parsed in order from one parser state. A
// header line can change the state for the lines after it, which is why
// the consumer checks that each batch started from the state the batches
// before it left.
type parseBatch struct {
	start, end Parser
	bytes      int
	text       []string
	out        []parsedLine
	done       chan struct{}
}

func (b *parseBatch) parse() {
	p := b.start
	for i, text := range b.text {
		b.out[i].request, b.out[i].format = p.Parse(text)
	}
	b.end = p
}

// changesState tells whether parsing a line can change the parser: a W3C or
// IIS directive, the header of a pipe-delimited log, or what may be the
// header of a CSV or TSV export. Such a line is parsed in order with the
// live parser, so the batches after it start from the state it sets. A
// line this misses costs only a second, serial parse of the batches after
// it.
var changesState = func(text string) bool {
	text = strings.TrimSpace(text)
	return strings.HasPrefix(text, "#") || pipeHeader(text) || mayBeDelimitedHeader(text)
}

// mayBeDelimitedHeader reports a line whose first comma- or tab-separated
// value could be a column name. A record starts with a time or an address,
// and the first bytes of most lines rule out a name.
func mayBeDelimitedHeader(text string) bool {
	end := strings.IndexAny(text, ",\t")
	if end <= 0 || end > 72 {
		return false
	}
	first := text[:end]
	if !nameStart(first[0]) || strings.ContainsAny(first, "/:") {
		return false
	}
	name, _ := normalizeColumn(first)
	return columnName.MatchString(name)
}

// nameStart reports a byte that can start a column name, possibly quoted.
func nameStart(c byte) bool {
	return 'a' <= c|0x20 && c|0x20 <= 'z' || c == '_' || c == '@' || c == '"'
}

// parsePipeline parses lines on workers and hands the results to handle in
// input order. Feed lines with add, then call finish. On one core it parses
// each line as it comes, since workers would only take turns.
type parsePipeline struct {
	parser  *Parser
	serial  func(parsedLine) error
	jobs    chan *parseBatch
	ordered chan *parseBatch
	stop    chan struct{}
	current *parseBatch
	workers sync.WaitGroup
	handled sync.WaitGroup
	failed  error
	once    sync.Once
	// reparsed counts the batches parsed again from the state in force.
	reparsed int
}

func newParsePipeline(parser *Parser, handle func(parsedLine) error) *parsePipeline {
	if runtime.GOMAXPROCS(0) == 1 {
		return &parsePipeline{parser: parser, serial: handle}
	}
	n := min(maxParseWorkers, runtime.GOMAXPROCS(0)-1)
	// Two batches a worker keep the workers busy. More only hold memory.
	p := &parsePipeline{parser: parser, jobs: make(chan *parseBatch, 2*n), ordered: make(chan *parseBatch, 2*n), stop: make(chan struct{})}
	for range n {
		p.workers.Add(1)
		go func() {
			defer p.workers.Done()
			for b := range p.jobs {
				b.parse()
				close(b.done)
			}
		}()
	}
	state := *parser
	p.handled.Add(1)
	go func() {
		defer p.handled.Done()
		for b := range p.ordered {
			// After a failure, a batch may never reach a worker. Drain
			// without waiting for it.
			if p.failed != nil {
				continue
			}
			<-b.done
			if !reflect.DeepEqual(b.start, state) {
				b.start = state
				b.parse()
				p.reparsed++
			}
			state = b.end
			for i := range b.out {
				if err := handle(b.out[i]); err != nil {
					p.failed = err
					p.once.Do(func() { close(p.stop) })
					break
				}
			}
		}
	}()
	return p
}

// add queues one line. It returns an error once the consumer has failed.
func (p *parsePipeline) add(text string, line int, start int64) error {
	if p.serial != nil {
		if p.failed == nil {
			r, format := p.parser.Parse(text)
			p.failed = p.serial(parsedLine{r, format, line, start})
		}
		return p.failed
	}
	if changesState(text) {
		// Parse it here, in order, with the live parser. Later batches copy
		// the state it sets.
		if err := p.flush(); err != nil {
			return err
		}
		b := &parseBatch{start: *p.parser, text: []string{text}, out: []parsedLine{{line: line, start: start}}, done: make(chan struct{})}
		b.out[0].request, b.out[0].format = p.parser.Parse(text)
		b.end = *p.parser
		close(b.done)
		return p.send(b, false)
	}
	if p.current == nil {
		p.current = &parseBatch{start: *p.parser, text: make([]string, 0, parseBatchLines), out: make([]parsedLine, 0, parseBatchLines), done: make(chan struct{})}
	}
	p.current.text = append(p.current.text, text)
	p.current.out = append(p.current.out, parsedLine{line: line, start: start})
	if p.current.bytes += len(text); len(p.current.text) == parseBatchLines || p.current.bytes >= parseBatchBytes {
		return p.flush()
	}
	return nil
}

func (p *parsePipeline) flush() error {
	b := p.current
	if b == nil {
		return nil
	}
	p.current = nil
	return p.send(b, true)
}

// send queues a batch for the consumer, and for a worker unless it is
// already parsed. The consumer receives batches in the order sent.
func (p *parsePipeline) send(b *parseBatch, parse bool) error {
	select {
	case p.ordered <- b:
	case <-p.stop:
		return p.failed
	}
	if parse {
		select {
		case p.jobs <- b:
		case <-p.stop:
			return p.failed
		}
	}
	return nil
}

// finish handles the remaining lines and stops the workers. It returns the
// consumer's error, if any.
func (p *parsePipeline) finish() error {
	if p.serial != nil {
		return p.failed
	}
	err := p.flush()
	close(p.ordered)
	close(p.jobs)
	p.handled.Wait()
	p.workers.Wait()
	if p.failed != nil {
		return p.failed
	}
	return err
}
