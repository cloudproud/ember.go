package ember

import (
	"cmp"
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"math"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/cloudproud/ember.go/emberpb"
)

// Access says whether the client observes who may do what (Config.Access).
type Access uint8

const (
	// AccessOn, the zero value, observes it unless EMBER_ACCESS says otherwise.
	AccessOn Access = iota
	// AccessOff observes nothing of it.
	AccessOff
)

// Dialect is the SQL dialect of a statement.
type Dialect uint8

const (
	// DialectStandard is standard SQL, as PostgreSQL and SQLite read it.
	DialectStandard Dialect = iota
	// DialectMySQL is the dialect of MySQL and MariaDB.
	DialectMySQL
)

// Statement is an SQL statement a service ran and what came back
// (RecordStatement).
type Statement struct {
	// Text is the SQL as sent, with its placeholders.
	Text    string
	Dialect Dialect
	// Args are the values sent beside Text, in the order of its placeholders.
	// One for a :name is a sql.NamedArg.
	Args []any
	// Count is how many rows came back, or were created, changed or deleted. It
	// is at least len(Rows). A change that counts none did nothing.
	Count int64
	// Columns names the columns of Rows, all that the statement selects and in its
	// order, by which two of one name are told apart.
	Columns []string
	// Rows are the rows that came back, each with a value per column. The first
	// 12 count.
	Rows [][]any
}

// SetPerson records whose request ctx is of: the service's own record of the
// signed-in person, such as the row its database returned, with columns like
// id, role and organisation_id. With it Ember learns who may do what with which
// records. The last call wins and nil forgets. The record's id is also the
// request's principal unless SetPrincipal names one; without an id, nobody is
// signed in.
//
// Integers, booleans, texts and UUIDs ([16]byte) count, whatever their type is
// called; of anything else, a float included, only that it is there. The record
// is read at once and none of its methods are called. No value of it leaves the
// host, except the id as the principal. Call it from handlers or middleware that
// Middleware wraps; outside such a request, and with Config.Access off, it does
// nothing.
func SetPerson(ctx context.Context, record map[string]any) {
	if a := accessOf(ctx); a != nil {
		a.setPerson(record)
	}
}

// Claim records that the service asked its own code whether the signed-in
// person may do name, such as "update-order", what that said, and the table of
// the record it was about ("" for none). It is optional and never clears a
// request: the check may be what is wrong. A request keeps 32 different claims.
// Outside a request Middleware captures it does nothing.
func Claim(ctx context.Context, name string, allowed bool, kind string) {
	if a := accessOf(ctx); a != nil {
		a.claim(claim{name: name, kind: kind, allowed: allowed})
	}
}

// RecordStatement records a statement that ran for the request whose context is
// ctx, for a database library WrapConnector and WrapDriver do not reach. Call it
// once the statement succeeded. It reads s before it returns. Outside a request
// Middleware captures it does nothing.
func RecordStatement(ctx context.Context, s Statement) {
	a := accessOf(ctx)
	if a == nil {
		return
	}
	args := make([]driver.NamedValue, len(s.Args))
	for i, v := range s.Args {
		if named, ok := v.(sql.NamedArg); ok {
			args[i].Name, v = named.Name, named.Value
		}
		args[i].Value = v
	}
	st := a.statement(s.Text, s.Dialect, args, s.Columns, uint64(max(s.Count, int64(len(s.Rows)), 0)))
	if st == nil {
		return
	}
	var cells []byte
	for _, row := range s.Rows[:min(len(s.Rows), maxRows)] {
		if len(row) != len(s.Columns) {
			// A later RETURNING id must not slide into this row's position.
			a.mu.Lock()
			a.partial = true
			a.mu.Unlock()
			break
		}
		cells = appendCells(cells[:0], row)
		a.add(st, 0, cells)
	}
}

// Bounds of Event.access (docs/contract.md, "Access").
const (
	maxStatements  = 64
	maxReads       = 48 // of the statements, so that later changes still fit
	maxRows        = 12
	maxClaims      = 32
	maxClaimName   = 128
	maxAccessBytes = 64 << 10
	maxArgs        = 1024 // per statement; the producer looks at no more
	maxCellText    = 64   // a longer text can only be "something"
)

// something stands for every value of which only its presence counts.
const something = "…"

// Field numbers of Access and the messages in it (proto/ember/v1/access.proto).
const (
	accessWho        protowire.Number = 1
	accessStatements protowire.Number = 2
	accessClaims     protowire.Number = 3
	accessPartial    protowire.Number = 4

	statementText  protowire.Number = 1
	statementMySQL protowire.Number = 2
	statementBound protowire.Number = 3
	statementNames protowire.Number = 4
	statementCount protowire.Number = 5
	statementRows  protowire.Number = 6

	rowsColumns protowire.Number = 1
	rowsCells   protowire.Number = 2

	cellTruth  protowire.Number = 1
	cellNumber protowire.Number = 2
	cellText   protowire.Number = 3
)

// access collects what the database gave and changed for one request, and for
// whom. Values are copied as encoded cells, which takes one growing buffer per
// statement instead of an allocation per value.
type access struct {
	ignored map[string]bool // Config.FrameworkTables, lowercase; shared, never written

	mu         sync.Mutex
	closed     bool // the request ended: a statement or its rows can outlive it
	partial    bool
	id         string // of the person, "" when nobody is signed in
	person     []byte // encoded Rows
	statements []*statement
	reads      int
	claims     []claim
}

type statement struct {
	text         string
	mysql, write bool
	bound, names []byte // encoded fields of Statement
	count        uint64
	columns      []byte // encoded fields of Rows
	cells        []byte // encoded fields of Rows
	rows         int
}

type claim struct {
	name, kind string
	allowed    bool
}

func accessOf(ctx context.Context) *access {
	if s, ok := ctx.Value(requestStateKey{}).(*requestState); ok {
		return s.access
	}
	return nil
}

func (a *access) setPerson(record map[string]any) {
	names := make([]string, 0, len(record))
	for name := range record {
		names = append(names, name)
	}
	// The id first and what is empty last: the producer reads a limited number of
	// columns.
	slices.SortFunc(names, func(a, b string) int {
		if x, y := strings.EqualFold(a, "id"), strings.EqualFold(b, "id"); x != y {
			if x {
				return -1
			}
			return 1
		}
		return cmp.Compare(a, b)
	})
	id := ""
	if len(names) > 0 && strings.EqualFold(names[0], "id") {
		switch v := plain(record[names[0]]).(type) {
		case int64:
			id = strconv.FormatInt(v, 10)
		case string:
			id = validUTF8(v)
		case []byte:
			id = validUTF8(string(v))
		}
	}
	var columns, cells []byte
	for _, empty := range []bool{false, true} {
		for _, name := range names {
			v := plain(record[name])
			is := v == nil
			switch v := v.(type) {
			case unknown: // only something, which says nothing about who this is
				continue
			case string:
				if !isShort(v) {
					continue
				}
				is = v == ""
			case []byte:
				if !isShort(v) {
					continue
				}
				is = len(v) == 0
			}
			if is == empty {
				columns = appendString(columns, rowsColumns, validUTF8(name))
				cells = appendCell(cells, rowsCells, v)
			}
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.closed {
		a.id, a.person = id, append(columns, cells...)
	}
}

func (a *access) claim(c claim) {
	if c.name == "" || len(c.name) > maxClaimName || len(c.kind) > maxClaimName {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.closed || slices.Contains(a.claims, c):
	case len(a.claims) == maxClaims:
		a.partial = true
	default:
		a.claims = append(a.claims, c)
	}
}

// statement notes a statement that ran, and returns what add takes; nil when it
// is left out.
func (a *access) statement(text string, dialect Dialect, args []driver.NamedValue, columns []string, count uint64) *statement {
	verb, write, ok := recordStatement(text, dialect)
	// What a WITH names first says little of the rest. It is noted for the names
	// it gives to hidden columns, which the producer then hides of the person.
	if !ok || !isWith(verb) && a.ignores(verb) {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	if len(a.statements) == maxStatements || !write && a.reads == maxReads || len(text) > maxAccessBytes {
		a.partial = true
		return nil
	}
	st := &statement{text: validUTF8(text), mysql: dialect == DialectMySQL, write: write, count: count}
	if len(args) > maxArgs {
		args, a.partial = args[:maxArgs], true
	}
	// The producer counts only '?' to index positional bindings. Put them first, in order, even when a
	// :name came before one. Keep the driver's arguments untouched.
	named := slices.ContainsFunc(args, func(arg driver.NamedValue) bool { return arg.Name != "" })
	for _, arg := range args {
		if arg.Name == "" {
			st.bound = appendCell(st.bound, statementBound, arg.Value)
			if named {
				st.names = appendString(st.names, statementNames, "")
			}
		}
	}
	if named {
		for _, arg := range args {
			if arg.Name != "" {
				st.bound = appendCell(st.bound, statementBound, arg.Value)
				st.names = appendString(st.names, statementNames, validUTF8(arg.Name))
			}
		}
	}
	st.columns = make([]byte, 0, 16*len(columns))
	for _, name := range columns {
		st.columns = appendString(st.columns, rowsColumns, validUTF8(name))
	}
	a.statements = append(a.statements, st)
	if !write {
		a.reads++
	}
	return st
}

// add notes that n more rows came back for st, and the encoded cells of one, nil
// when they are not known.
func (a *access) add(st *statement, n uint64, cells []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	st.count += n
	if cells == nil || st.rows == maxRows {
		return
	}
	if st.rows == 1 {
		st.cells = slices.Grow(st.cells, (maxRows-1)*len(cells)) // more rows are likely, of about this size
	}
	st.cells = append(st.cells, cells...)
	st.rows++
}

// signedIn returns the id of the person, "" when nobody is signed in.
func (a *access) signedIn() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.id
}

// take ends the collection and returns what was collected, nil when nobody is
// signed in or the route is not known.
func (a *access) take(known bool) *emberpb.Access {
	a.mu.Lock()
	defer a.mu.Unlock()
	statements := a.statements
	a.closed, a.statements = true, nil
	if a.id == "" || !known {
		return nil
	}
	left := maxAccessBytes - sizeField(len(a.person)) - 2 // of partial
	for _, c := range a.claims {
		left -= sizeField(c.size())
	}
	if left < 0 {
		return nil
	}
	// Changes first: they say most, and mostly come after all a request looks up.
	fits := make([]bool, len(statements))
	for _, write := range []bool{true, false} {
		for i, st := range statements {
			if st.write != write {
				continue
			}
			if n := sizeField(st.size()); n <= left {
				fits[i] = true
				left -= n
			} else {
				a.partial = true
			}
		}
	}
	raw := make([]byte, 0, maxAccessBytes-left)
	raw = protowire.AppendTag(raw, accessWho, protowire.BytesType)
	raw = protowire.AppendBytes(raw, a.person)
	for i, st := range statements {
		if fits[i] {
			raw = st.append(raw)
		}
	}
	for _, c := range a.claims {
		raw = c.append(raw)
	}
	if a.partial {
		raw = appendUint(raw, accessPartial, 1)
	}
	// Already encoded fields are written as they are, so the values need no
	// messages of their own.
	out := &emberpb.Access{}
	out.ProtoReflect().SetUnknown(raw)
	return out
}

func (s *statement) size() int {
	n := sizeField(len(s.text)) + len(s.bound) + len(s.names) + 1 + protowire.SizeVarint(s.count)
	if s.mysql {
		n += 2
	}
	if s.rows > 0 {
		n += sizeField(len(s.columns) + len(s.cells))
	}
	return n
}

func (s *statement) append(b []byte) []byte {
	b = protowire.AppendTag(b, accessStatements, protowire.BytesType)
	b = protowire.AppendVarint(b, uint64(s.size()))
	b = appendString(b, statementText, s.text)
	if s.mysql {
		b = appendUint(b, statementMySQL, 1)
	}
	b = append(b, s.bound...)
	b = append(b, s.names...)
	b = appendUint(b, statementCount, s.count)
	if s.rows > 0 {
		b = protowire.AppendTag(b, statementRows, protowire.BytesType)
		b = protowire.AppendVarint(b, uint64(len(s.columns)+len(s.cells)))
		b = append(b, s.columns...)
		b = append(b, s.cells...)
	}
	return b
}

func (c claim) size() int { return sizeField(len(c.name)) + 2 + sizeField(len(c.kind)) }

func (c claim) append(b []byte) []byte {
	b = protowire.AppendTag(b, accessClaims, protowire.BytesType)
	b = protowire.AppendVarint(b, uint64(c.size()))
	b = appendString(b, 1, c.name)
	b = appendUint(b, 2, protowire.EncodeBool(c.allowed))
	return appendString(b, 3, c.kind)
}

// sizeField is the size of a field of n bytes; every number here takes a tag of
// one byte.
func sizeField(n int) int { return 1 + protowire.SizeBytes(n) }

func appendString(b []byte, field protowire.Number, s string) []byte {
	return protowire.AppendString(protowire.AppendTag(b, field, protowire.BytesType), s)
}

func appendUint(b []byte, field protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(b, field, protowire.VarintType), v)
}

func appendCells[V any](b []byte, values []V) []byte {
	for _, v := range values {
		b = appendCell(b, rowsCells, v)
	}
	return b
}

// appendCell appends v as the Cell field of its message: an integer, a boolean
// and a text of at most 64 bytes as they are, NULL as an empty cell and anything
// else as something.
func appendCell(b []byte, field protowire.Number, v any) []byte {
	switch v := v.(type) {
	case nil:
		return append(protowire.AppendTag(b, field, protowire.BytesType), 0)
	case bool:
		b = protowire.AppendTag(b, field, protowire.BytesType)
		return appendUint(append(b, 2), cellTruth, protowire.EncodeBool(v))
	case int64:
		return appendNumber(b, field, v)
	case string:
		return appendText(b, field, v)
	case []byte:
		return appendText(b, field, v)
	case time.Time, float64, unknown:
		return appendText(b, field, something)
	}
	return appendCell(b, field, plain(v))
}

func appendNumber(b []byte, field protowire.Number, v int64) []byte {
	b = protowire.AppendTag(b, field, protowire.BytesType)
	n := protowire.EncodeZigZag(v)
	return appendUint(append(b, byte(1+protowire.SizeVarint(n))), cellNumber, n)
}

const cellTextTag = byte(cellText)<<3 | byte(protowire.BytesType)

func appendText[T string | []byte](b []byte, field protowire.Number, s T) []byte {
	b = protowire.AppendTag(b, field, protowire.BytesType)
	if !isShort(s) {
		b = append(b, byte(2+len(something)), cellTextTag, byte(len(something)))
		return append(b, something...)
	}
	b = append(b, byte(2+len(s)), cellTextTag, byte(len(s)))
	return append(b, s...)
}

// isShort reports whether s can be more than something to the producer.
func isShort[T string | []byte](s T) bool {
	if len(s) > maxCellText {
		return false
	}
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return utf8.ValidString(string(s))
		}
	}
	return true
}

// unknown is a value of which only its presence counts.
type unknown struct{}

// plain returns v, of any type, as nil, a bool, int64, string or []byte, or
// unknown when it is none of these. It calls no method of v.
func plain(v any) any {
	_, valuer := v.(driver.Valuer)
	r := reflect.ValueOf(v)
	if r.Kind() == reflect.Pointer {
		if r.IsNil() {
			return nil
		}
		r = r.Elem()
	}
	switch r.Kind() {
	case reflect.Invalid:
		return nil
	case reflect.Array:
		// The UUID types of Go's libraries. Databases show it as a text.
		if r.Len() == 16 && r.Type().Elem() == reflect.TypeFor[byte]() {
			var u [16]byte
			reflect.Copy(reflect.ValueOf(&u).Elem(), r)
			return fmt.Sprintf("%x-%x-%x-%x-%x", u[:4], u[4:6], u[6:8], u[8:10], u[10:])
		}
		return unknown{}
	}
	if valuer {
		return unknown{} // the database gets something else than what it holds
	}
	switch r.Kind() {
	case reflect.Bool:
		return r.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return r.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if n := r.Uint(); n > math.MaxInt64 {
			return strconv.FormatUint(n, 10)
		}
		return int64(r.Uint())
	case reflect.String:
		return r.String()
	case reflect.Slice:
		if r.Type().Elem().Kind() == reflect.Uint8 {
			if r.IsNil() {
				return nil
			}
			return r.Bytes()
		}
	}
	return unknown{}
}

const sqlSpace = " \t\n\r\f\v"

// recordStatement returns text from its verb on, and whether it changes records
// (write) or reads them, as which one that begins with WITH counts. ok is false
// when it does neither.
func recordStatement(text string, dialect Dialect) (verb string, write, ok bool) {
	for {
		text = strings.TrimLeft(text, sqlSpace+"(")
		switch {
		case strings.HasPrefix(text, "--"), dialect == DialectMySQL && strings.HasPrefix(text, "#"):
			_, text, _ = strings.Cut(text, "\n")
			continue
		case strings.HasPrefix(text, "/*"):
			text = text[commentEnd(text, dialect):]
			continue
		}
		break
	}
	n := 0
	for n < len(text) && isWord(text[n]) {
		n++
	}
	switch word := text[:n]; {
	case strings.EqualFold(word, "SELECT"), isWith(text):
		return text, false, true
	case strings.EqualFold(word, "INSERT"), strings.EqualFold(word, "UPDATE"), strings.EqualFold(word, "DELETE"),
		strings.EqualFold(word, "REPLACE"):
		return text, true, true
	}
	return text, false, false
}

// isWith reports whether text, from its verb on, begins with WITH.
func isWith(text string) bool {
	return len(text) >= 4 && strings.EqualFold(text[:4], "WITH") && (len(text) == 4 || !isWord(text[4]))
}

// commentEnd returns where the comment text starts with ends. Those of the
// standard nest.
func commentEnd(text string, dialect Dialect) int {
	depth, i := 1, 2
	for depth > 0 {
		n := strings.IndexByte(text[i:], '*')
		if n < 0 {
			return len(text)
		}
		i += n + 1
		switch {
		case dialect == DialectStandard && n > 0 && text[i-2] == '/':
			depth++
		case i < len(text) && text[i] == '/':
			depth--
			i++
		}
	}
	return i
}

func isWord(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '$' || c >= utf8.RuneSelf
}

// ignores reports whether the first table text names is one of ignored.
func (a *access) ignores(text string) bool {
	if len(a.ignored) == 0 {
		return false
	}
	for text != "" {
		n := 0
		for n < len(text) && isWord(text[n]) {
			n++
		}
		if n == 0 {
			text = text[1:]
			continue
		}
		word := text[:n]
		text = text[n:]
		if !strings.EqualFold(word, "FROM") && !strings.EqualFold(word, "INTO") && !strings.EqualFold(word, "UPDATE") {
			continue
		}
		table := strings.TrimLeft(text, sqlSpace)
		if len(table) == len(text) {
			continue
		}
		if len(table) > 5 && strings.EqualFold(table[:4], "ONLY") && strings.IndexByte(sqlSpace, table[4]) >= 0 {
			table = strings.TrimLeft(table[4:], sqlSpace)
		}
		if end := strings.IndexAny(table, sqlSpace+",;()"); end >= 0 {
			table = table[:end]
		}
		if strings.ContainsAny(table, "`\"[]") {
			quoted := len(table)
			table = strings.Map(func(r rune) rune {
				if strings.ContainsRune("`\"[]", r) {
					return -1
				}
				return r
			}, table)
			if (quoted-len(table))%2 != 0 {
				return false // the name goes on after a space
			}
		}
		table = strings.ToLower(table)
		return a.ignored[table] || a.ignored[table[strings.LastIndexByte(table, '.')+1:]]
	}
	return false
}

// observesAccess reads Config.Access and EMBER_ACCESS.
func observesAccess(a Access) (bool, error) {
	if a > AccessOff {
		return false, fmt.Errorf("ember: unknown Access %d", a)
	}
	switch env := strings.ToLower(strings.TrimSpace(os.Getenv("EMBER_ACCESS"))); env {
	case "", "1", "true", "on", "yes":
		return a == AccessOn, nil
	case "0", "false", "off", "no":
		return false, nil
	default:
		return false, fmt.Errorf("ember: EMBER_ACCESS %q is neither 1 nor 0", env)
	}
}

// ignoredTables reads Config.FrameworkTables and EMBER_FRAMEWORK_TABLES.
func ignoredTables(tables []string) map[string]bool {
	if tables == nil {
		tables = strings.FieldsFunc(os.Getenv("EMBER_FRAMEWORK_TABLES"), func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
		if len(tables) == 0 {
			tables = []string{"session", "sessions"}
		}
	}
	ignored := make(map[string]bool, len(tables))
	for _, table := range tables {
		ignored[strings.ToLower(strings.TrimSpace(table))] = true
	}
	return ignored
}
