//go:build !go1.27

package ember

import "database/sql/driver"

// wrapRows gives r the optional interfaces of the driver's rows.
func wrapRows(r *rows) driver.Rows { return wrapPlainRows(r) }
