package ember

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"reflect"
)

//go:generate go run sqldriver_gen.go

// WrapConnector returns c with its statements observed (Config.Access): which
// records the database gives and changes, for the request whose context the
// service passes to QueryContext, ExecContext and the like. Open the database
// with it:
//
//	db := sql.OpenDB(ember.WrapConnector(connector, ember.DialectMySQL))
//
// Rows are noted as the service reads them. The wrapper runs no query, reads no
// row by itself and changes no result, and a statement without the context of a
// request Middleware captures reaches the driver as before. Connections,
// statements and rows have the optional interfaces of database/sql/driver that
// the driver's own have. Code that needs the driver's own connection, as in
// sql.Conn.Raw, gets it from the wrapper's method Raw() driver.Conn.
func WrapConnector(c driver.Connector, dialect Dialect) driver.Connector {
	return wrapConnector(c, c.Driver(), dialect)
}

func wrapConnector(c driver.Connector, d driver.Driver, dialect Dialect) driver.Connector {
	w := &connector{Connector: c, driver: d, dialect: dialect}
	if closer, ok := c.(io.Closer); ok {
		return struct {
			*connector
			io.Closer
		}{w, closer}
	}
	return w
}

// WrapDriver returns d with the statements of its connections observed, as
// WrapConnector does, to register under a name of your own:
//
//	sql.Register("ember-mysql", ember.WrapDriver(mysql.MySQLDriver{}, ember.DialectMySQL))
//	db, err := sql.Open("ember-mysql", dsn)
func WrapDriver(d driver.Driver, dialect Dialect) driver.Driver {
	w := &wrappedDriver{Driver: d, dialect: dialect}
	if dc, ok := d.(driver.DriverContext); ok {
		return driverContext{w, dc}
	}
	return w
}

type connector struct {
	driver.Connector
	// driver is what sql.DB.Driver gives: the driver's own, so that code that
	// looks at its type still knows it, but for WrapDriver the wrapped one, as
	// wrappers such as otelsql.Open connect through it again.
	driver  driver.Driver
	dialect Dialect
}

func (c *connector) Driver() driver.Driver { return c.driver }

func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	inner, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return wrapConn(inner, c.dialect), nil
}

type wrappedDriver struct {
	driver.Driver
	dialect Dialect
}

func (d *wrappedDriver) Open(name string) (driver.Conn, error) {
	inner, err := d.Driver.Open(name)
	if err != nil {
		return nil, err
	}
	return wrapConn(inner, d.dialect), nil
}

type driverContext struct {
	*wrappedDriver
	inner driver.DriverContext
}

func (d driverContext) OpenConnector(name string) (driver.Connector, error) {
	c, err := d.inner.OpenConnector(name)
	if err != nil {
		return nil, err
	}
	return wrapConnector(c, d, d.dialect), nil
}

// conn is a driver's connection. An optional interface changes what
// database/sql does, so wrapConn gives it exactly those of the driver
// (sqldriver_wrap.go, one type per set). Those the driver has only without a context (Execer,
// Queryer, and Exec and Query of a statement) get one, as the context is what
// names the request; the methods then do what database/sql does with the others.
type conn struct {
	driver.Conn
	dialect Dialect
}

// Raw returns the driver's own connection.
func (c *conn) Raw() driver.Conn { return c.Conn }

func (c *conn) Prepare(query string) (driver.Stmt, error) {
	inner, err := c.Conn.Prepare(query)
	return c.wrapStmt(inner, query, err)
}

type connPreparer struct {
	c     *conn
	inner driver.ConnPrepareContext
}

func (p connPreparer) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	inner, err := p.inner.PrepareContext(ctx, query)
	return p.c.wrapStmt(inner, query, err)
}

type connExecer struct {
	c      *conn
	inner  driver.ExecerContext
	legacy driver.Execer
}

func (e connExecer) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	var res driver.Result
	var err error
	if e.inner != nil {
		res, err = e.inner.ExecContext(ctx, query, args)
	} else {
		var values []driver.Value
		if values, err = withoutContext(ctx, args); err == nil {
			res, err = e.legacy.Exec(query, values)
		}
	}
	if err == nil {
		noteResult(ctx, query, e.c.dialect, args, res)
	}
	return res, err
}

type connQueryer struct {
	c      *conn
	inner  driver.QueryerContext
	legacy driver.Queryer
}

func (q connQueryer) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	var res driver.Rows
	var err error
	if q.inner != nil {
		res, err = q.inner.QueryContext(ctx, query, args)
	} else {
		var values []driver.Value
		if values, err = withoutContext(ctx, args); err == nil {
			res, err = q.legacy.Query(query, values)
		}
	}
	if err != nil {
		return res, err
	}
	return noteRows(ctx, query, q.c.dialect, args, res), nil
}

type stmt struct {
	driver.Stmt
	query   string
	dialect Dialect
}

func (c *conn) wrapStmt(inner driver.Stmt, query string, err error) (driver.Stmt, error) {
	if err != nil {
		return inner, err
	}
	s := &stmt{Stmt: inner, query: query, dialect: c.dialect}
	checker, checks := inner.(driver.NamedValueChecker)
	converter, converts := inner.(driver.ColumnConverter)
	switch {
	case checks && converts:
		return struct {
			*stmt
			driver.NamedValueChecker
			driver.ColumnConverter
		}{s, checker, converter}, nil
	case checks:
		return struct {
			*stmt
			driver.NamedValueChecker
		}{s, checker}, nil
	case converts:
		return struct {
			*stmt
			driver.ColumnConverter
		}{s, converter}, nil
	}
	return s, nil
}

func (s *stmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	var res driver.Result
	var err error
	if inner, ok := s.Stmt.(driver.StmtExecContext); ok {
		res, err = inner.ExecContext(ctx, args)
	} else {
		var values []driver.Value
		if values, err = withoutContext(ctx, args); err == nil {
			res, err = s.Stmt.Exec(values)
		}
	}
	if err == nil {
		noteResult(ctx, s.query, s.dialect, args, res)
	}
	return res, err
}

func (s *stmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	var res driver.Rows
	var err error
	if inner, ok := s.Stmt.(driver.StmtQueryContext); ok {
		res, err = inner.QueryContext(ctx, args)
	} else {
		var values []driver.Value
		if values, err = withoutContext(ctx, args); err == nil {
			res, err = s.Stmt.Query(values)
		}
	}
	if err != nil {
		return res, err
	}
	return noteRows(ctx, s.query, s.dialect, args, res), nil
}

// withoutContext is what database/sql does before it calls a method that takes
// neither a context nor names.
func withoutContext(ctx context.Context, args []driver.NamedValue) ([]driver.Value, error) {
	values := make([]driver.Value, len(args))
	for i, arg := range args {
		if arg.Name != "" {
			return nil, errors.New("sql: driver does not support the use of Named Parameters")
		}
		values[i] = arg.Value
	}
	return values, ctx.Err()
}

// noteResult notes a statement whose rows the service did not ask for.
func noteResult(ctx context.Context, query string, dialect Dialect, args []driver.NamedValue, res driver.Result) {
	a := accessOf(ctx)
	if a == nil || res == nil {
		return
	}
	count, err := res.RowsAffected()
	if err != nil || count < 0 {
		count = 0
	}
	a.statement(query, dialect, args, nil, uint64(count))
}

// noteRows notes a statement and returns inner so that the rows the service
// reads from it are noted too.
func noteRows(ctx context.Context, query string, dialect Dialect, args []driver.NamedValue, inner driver.Rows) driver.Rows {
	a := accessOf(ctx)
	if a == nil {
		return inner
	}
	columns := inner.Columns()
	st := a.statement(query, dialect, args, columns, 0)
	if st == nil {
		return inner
	}
	return wrapRows(&rows{Rows: inner, access: a, st: st, width: len(columns)})
}

// rows are a driver's rows of a statement that counts. Like conn they have
// exactly the optional interfaces of the driver.
type rows struct {
	driver.Rows
	access *access
	st     *statement // nil past the first result set, as its columns are not those of the next
	width  int
	n      int // rows that came back so far
	row    row
}

// row holds the encoded cells of the current row. As a sql.Scanner it takes the
// next one.
type row struct{ cells []byte }

func (r *row) Scan(v any) error {
	r.cells = appendCell(r.cells, rowsCells, v)
	return nil
}

func (r *rows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	if err != nil || r.st == nil {
		return err
	}
	if r.n++; r.n > maxRows {
		r.access.add(r.st, 1, nil)
		return nil
	}
	r.row.cells = appendCells(r.row.cells[:0], dest)
	r.access.add(r.st, 1, r.row.cells)
	return nil
}

// Of the optional interfaces of driver.Rows, what each adds to it.
type (
	resultSets interface {
		HasNextResultSet() bool
		NextResultSet() error
	}
	scanTypes       interface{ ColumnTypeScanType(int) reflect.Type }
	typeNames       interface{ ColumnTypeDatabaseTypeName(int) string }
	typeLengths     interface{ ColumnTypeLength(int) (int64, bool) }
	nullables       interface{ ColumnTypeNullable(int) (bool, bool) }
	precisionScales interface {
		ColumnTypePrecisionScale(int) (int64, int64, bool)
	}
)

type nextResultSets struct {
	r     *rows
	inner resultSets
}

func (s nextResultSets) HasNextResultSet() bool { return s.inner.HasNextResultSet() }

func (s nextResultSets) NextResultSet() error {
	s.r.st = nil
	return s.inner.NextResultSet()
}
