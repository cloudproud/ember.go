//go:build go1.27

package ember

import (
	"database/sql"
	"database/sql/driver"
)

// wrapRows gives r the optional interfaces of the driver's rows.
func wrapRows(r *rows) driver.Rows {
	if scanner, ok := r.Rows.(driver.RowsColumnScanner); ok {
		return wrapScannedRows(&scannedRows{rows: r, scanner: scanner})
	}
	return wrapPlainRows(r)
}

// scannedRows are rows that database/sql reads with NextRow and ScanColumn in
// place of Next: the driver writes each column to where the service wants it.
type scannedRows struct {
	*rows
	scanner driver.RowsColumnScanner
	at      int  // columns of the current row in row
	noted   bool // the current row is
}

func (r *scannedRows) NextRow() error {
	r.finish()
	err := r.scanner.NextRow()
	if err == nil && r.st != nil {
		r.n++
		r.access.add(r.st, 1, nil)
		r.at, r.noted, r.row.cells = 0, false, r.row.cells[:0]
	}
	return err
}

func (r *scannedRows) ScanColumn(ctx driver.ScanContext, index int, dest any) error {
	err := r.scanner.ScanColumn(ctx, index, dest)
	if err != nil || r.st == nil || r.n > maxRows || index < r.at {
		return err
	}
	r.fill(index)
	r.note(ctx, index, dest)
	if r.at++; r.at == r.width {
		r.finish()
	}
	return nil
}

// note notes the column the driver just wrote to dest. What the service gets
// can be of any type, so unless dest tells as much, the driver is asked for its
// value again, as it is when a service scans a row twice.
func (r *scannedRows) note(ctx driver.ScanContext, index int, dest any) {
	cells := r.row.cells
	switch d := dest.(type) {
	case *string:
		if *d != "true" && *d != "false" { // which can be a boolean
			r.row.cells = appendText(cells, rowsCells, *d)
			return
		}
	case *sql.NullString:
		if d.Valid && d.String != "true" && d.String != "false" {
			r.row.cells = appendText(cells, rowsCells, d.String)
			return
		}
	case **string:
		if s := *d; s != nil && *s != "true" && *s != "false" {
			r.row.cells = appendText(cells, rowsCells, *s)
			return
		}
	case *[]byte:
		if len(*d) > len("false") {
			r.row.cells = appendText(cells, rowsCells, *d)
			return
		}
	case *sql.RawBytes: // asking again can overwrite it
		if *d == nil {
			r.row.Scan(nil)
		} else {
			r.row.cells = appendText(cells, rowsCells, []byte(*d))
		}
		return
	case *int64:
		r.row.cells = appendNumber(cells, rowsCells, *d)
		return
	case *int:
		r.row.cells = appendNumber(cells, rowsCells, int64(*d))
		return
	case *any:
		r.row.Scan(*d)
		return
	}
	if err := r.scanner.ScanColumn(ctx, index, &r.row); err != nil || len(r.row.cells) == len(cells) {
		r.row.cells = appendText(cells, rowsCells, something)
	}
}

// fill notes the columns before index that the service did not read.
func (r *scannedRows) fill(index int) {
	for ; r.at < index; r.at++ {
		r.row.cells = appendText(r.row.cells, rowsCells, something)
	}
}

// finish notes the current row, as far as the service read it.
func (r *scannedRows) finish() {
	if r.st == nil || r.at == 0 || r.noted {
		return
	}
	r.fill(r.width)
	r.access.add(r.st, 0, r.row.cells)
	r.noted = true
}

func (r *scannedRows) Close() error {
	r.finish()
	return r.rows.Close()
}
