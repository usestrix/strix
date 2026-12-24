package main

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const (
	waiting    = 32       // exchanges that wait for each of the two steps
	batchSize  = 500      // entries stored in one transaction
	batchBytes = 32 << 20 // from which on no more are added to it
	busyTries  = 6        // of ten seconds each, while another process writes
)

// The same tables as in strix/tools/proxy/history_store.py; a test there compares them.
const schema = `
CREATE TABLE IF NOT EXISTS exchanges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    source TEXT NOT NULL,
    protocol TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    is_tls INTEGER NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL,
    ext TEXT NOT NULL,
    error TEXT,
    status INTEGER,
    answered_at REAL,
    roundtrip_ms INTEGER,
    response_length INTEGER,
    request_raw BLOB NOT NULL,
    response_raw BLOB
);
CREATE INDEX IF NOT EXISTS exchanges_by_time ON exchanges (
    created_at, id, status, method, response_length, roundtrip_ms, source, protocol
);
CREATE INDEX IF NOT EXISTS exchanges_by_host ON exchanges (
    host COLLATE NOCASE, created_at, id, status, method, response_length, roundtrip_ms,
    source, protocol
);
CREATE TABLE IF NOT EXISTS scopes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    allowlist TEXT NOT NULL,
    denylist TEXT NOT NULL
);
`

const insert = `INSERT INTO exchanges (created_at, source, protocol, host, port, is_tls, method,
path, query, ext, error, status, answered_at, roundtrip_ms, response_length, request_raw, response_raw)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`

// Places of columns in insert.
const (
	columnSource   = 1
	columnError    = 10
	columnResponse = 16
)

type querier interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// insertRow stores one entry and returns its id.
func insertRow(db querier, row []any) (int64, error) {
	done, err := db.Exec(insert, row...)
	for try := 1; try < busyTries && isBusy(err); try++ {
		done, err = db.Exec(insert, row...)
	}
	if err != nil {
		return 0, err
	}
	return done.LastInsertId()
}

type finished struct {
	host  string
	port  int
	isTLS bool
	*exchange
}

// recorder writes finished exchanges to the history. Full queues make the traffic wait:
// slower traffic is better than lost traffic.
type recorder struct {
	db       *sql.DB
	finished chan finished
	rows     chan []any
	stored   chan struct{}

	mu       sync.Mutex
	sessions map[*session]struct{}
	stopped  bool
}

// openHistory opens the file, and makes it and its tables when they are missing.
func openHistory(path string) (*sql.DB, error) {
	// It holds real credentials. SQLite gives its side files the rights of this one.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err = f.Chmod(0o600); err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	pragmas := url.Values{"_pragma": {"busy_timeout(10000)", "journal_mode(WAL)", "synchronous(NORMAL)"}, "_txlock": {"immediate"}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Opaque: url.PathEscape(path), RawQuery: pragmas.Encode()}).String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	// SQLite does not wait when two processes set up a new file at once.
	for range 50 {
		if _, err = db.Exec(schema); !isBusy(err) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func openRecorder(path string) (*recorder, error) {
	db, err := openHistory(path)
	if err != nil {
		return nil, err
	}
	r := &recorder{
		db: db, finished: make(chan finished, waiting), rows: make(chan []any, waiting),
		stored: make(chan struct{}), sessions: map[*session]struct{}{},
	}
	var readers sync.WaitGroup
	for range runtime.NumCPU() {
		readers.Go(func() {
			for e := range r.finished {
				r.rows <- e.safeRow()
			}
		})
	}
	go func() { readers.Wait(); close(r.rows) }()
	go r.write()
	return r, nil
}

func (r *recorder) session(host string, port int, isTLS bool) *session {
	s := &session{host: host, port: port, isTLS: isTLS, out: r, answered: make(chan struct{}, 1)}
	s.reader = &http1{s: s}
	r.mu.Lock()
	defer r.mu.Unlock()
	s.over = r.stopped
	r.sessions[s] = struct{}{}
	return s
}

func (r *recorder) forget(s *session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.sessions, s)
}

// close records what is unfinished and waits until everything is stored.
func (r *recorder) close(limit time.Duration) {
	r.mu.Lock()
	r.stopped = true
	open := make([]*session, 0, len(r.sessions))
	for s := range r.sessions {
		open = append(open, s)
	}
	r.mu.Unlock()
	go func() { // it waits when the disk is slow
		for _, s := range open {
			s.end(false, noteStopped)
		}
		close(r.finished)
	}()
	select {
	case <-r.stored:
		if err := r.db.Close(); err != nil {
			log.Printf("Could not close the history: %v", err)
		}
	case <-time.After(limit):
		log.Print("The history could not be written in time")
	}
}

func (r *recorder) write() {
	defer close(r.stored)
	batch := make([][]any, 0, batchSize)
	for row := range r.rows {
		batch = append(batch[:0], row)
		size := weight(row)
	fill:
		for len(batch) < batchSize && size < batchBytes {
			select {
			case next, ok := <-r.rows:
				if !ok {
					break fill
				}
				batch = append(batch, next)
				size += weight(next)
			default:
				break fill
			}
		}
		err := r.store(batch)
		for try := 1; try < busyTries && isBusy(err); try++ {
			err = r.store(batch)
		}
		if isBusy(err) {
			log.Printf("Could not record %d requests: %v", len(batch), err)
		} else if err != nil {
			// One bad entry must not cost the others.
			for i := range batch {
				if err := r.store(batch[i : i+1]); err != nil {
					log.Printf("Could not record a request: %v", err)
				}
			}
		}
	}
}

// weight is about the size of an entry in memory.
func weight(row []any) int {
	size := 0
	for _, value := range row {
		if b, ok := value.([]byte); ok {
			size += len(b)
		}
	}
	return size
}

func isBusy(err error) bool {
	var problem *sqlite.Error
	return errors.As(err, &problem) && problem.Code()&0xff == sqlite3.SQLITE_BUSY
}

func (r *recorder) store(batch [][]any) error {
	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after the commit
	stmt, err := tx.Prepare(insert)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, row := range batch {
		if _, err = stmt.Exec(row...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// safeRow gives up the answer when it cannot be read, not the entry and not the proxy.
func (e finished) safeRow() (row []any) {
	defer func() {
		if problem := recover(); problem != nil {
			log.Printf("Could not read an answer of %s: %v", e.host, problem)
			e.answer, e.trailer = kept{}, nil
			e.notes = append(e.notes, "the body of the answer could not be read")
			row = e.row()
		}
	}()
	return e.row()
}

// row is the exchange as the history holds it. The request is what was sent; the answer
// is without the framing of chunks and without compression, so that it can be searched.
func (e finished) row() []any {
	notes := e.notes
	if e.request.cut {
		notes = append(notes, cutNote("request body"))
	}
	path, query, _ := strings.Cut(e.path, "?")
	path = text(path)
	var status, answered, roundtrip, length, answer any
	if !e.answerStart.IsZero() {
		body, whole := unpacked(e.answer.data, e.encoding)
		if e.answer.cut || !whole {
			notes = append(notes, "only the beginning of the response body was recorded")
		}
		head := e.answerHead
		if len(e.trailer) > 0 && bytes.HasSuffix(head, []byte("\r\n")) {
			head = append(append(bytes.Clone(head[:len(head)-2]), e.trailer...), "\r\n"...)
		}
		raw := append(bytes.Clone(head), body...)
		if raw == nil {
			raw = []byte{}
		}
		status, answered, length, answer = e.status, seconds(e.answerEnd), len(raw), raw
		if !e.requestEnd.IsZero() {
			roundtrip = max(0, e.answerStart.Sub(e.requestEnd).Milliseconds())
		}
	}
	var problem any
	if len(notes) > 0 {
		problem = text(strings.Join(notes, "; "))
	}
	request := append(append([]byte{}, e.head...), e.request.data...)
	return []any{
		seconds(e.created), "proxy", e.protocol, text(strings.Trim(e.host, "[]")), e.port, e.isTLS,
		text(e.method), path, text(query), extension(path), problem,
		status, answered, roundtrip, length, request, answer,
	}
}

func seconds(t time.Time) float64 { return float64(t.UnixMicro()) / 1e6 }

// text makes any bytes readable. Bytes that are no UTF-8 are shown as \xff.
func text(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var out strings.Builder
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && n == 1 {
			fmt.Fprintf(&out, `\x%02x`, s[0])
		} else {
			out.WriteString(s[:n])
		}
		s = s[n:]
	}
	return out.String()
}

// extension is the part of the file name after its last dot, as in history_store.py.
func extension(path string) string {
	name := strings.TrimRight(path, "/")
	name = strings.TrimLeft(name[strings.LastIndexByte(name, '/')+1:], ".")
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return ""
}
