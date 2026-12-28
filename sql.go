package ember

import (
	"bytes"
	"context"
	_ "embed"
	"regexp"
	"strings"
	"sync"
	"unicode"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

//go:embed ember_sql.wasm
var sqlWasm []byte

const sqlLimit = 8192 // the guest's shared input/output buffer, in bytes

var (
	defaultSQL     = wasmCompiler(wazero.NewRuntimeConfig, sqlWasm, 256) // 16 MiB per guest
	interpretedSQL = wasmCompiler(wazero.NewRuntimeConfigInterpreter, sqlWasm, 256)
)

// One lazy parser per client, independent of registration and sealing.
// Only the exporter touches SQL, before the encoded trace enters the queue.
type sqlParser struct {
	omitText, omitStatement bool
	mu                      sync.Mutex
	compile                 func() (wazero.Runtime, wazero.CompiledModule)
	mod                     api.Module
	normalize               api.Function
	ptr                     uint32
	stack                   [2]uint64
}

func (p *sqlParser) configure(runtime Runtime, rules string) {
	p.compile = defaultSQL
	if runtime == RuntimeInterpreter {
		p.compile = interpretedSQL
	}
	// Edge-core applies the rules to db.query.template. Check the two paths
	// we remove here, once, so renaming cannot bypass a source rule. As in
	// edge-core, * crosses dots, **. matches zero or more whole segments.
	for i, rule := range strings.FieldsFunc(rules, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		pattern, keep := strings.CutPrefix(rule, "!")
		if i >= 128 || len(pattern) > 256 { // edge-core will refuse these settings
			p.omitText, p.omitStatement = true, true
			return
		}
		var glob strings.Builder
		glob.WriteByte('^')
		for {
			part, rest, more := strings.Cut(pattern, ".")
			if part == "**" && more {
				glob.WriteString(`(.*\.)?`)
			} else {
				glob.WriteString(strings.ReplaceAll(regexp.QuoteMeta(strings.ToLower(part)), `\*`, ".*"))
				if !more {
					break
				}
				glob.WriteString(`\.`)
			}
			pattern = rest
		}
		match := regexp.MustCompile(glob.String() + "$")
		if match.MatchString("span.db.query.text") {
			p.omitText = !keep
		}
		if match.MatchString("span.db.statement") {
			p.omitStatement = !keep
		}
	}
}

func (p *sqlParser) open(ctx context.Context) bool {
	r, code := p.compile()
	if r == nil {
		return false
	}
	mod, err := r.InstantiateModule(ctx, code, wazero.NewModuleConfig().WithName("").WithStartFunctions("_initialize"))
	if err != nil {
		return false
	}
	ptr, err := mod.ExportedFunction("buffer").Call(ctx)
	if err != nil {
		closeWasm(mod)
		return false
	}
	p.mod, p.ptr, p.normalize = mod, uint32(ptr[0]), mod.ExportedFunction("normalize")
	return true
}

func (p *sqlParser) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.compile = nil // UploadTraces may race Close or run after it.
	if p.mod != nil {
		closeWasm(p.mod)
		p.mod, p.normalize = nil, nil
	}
}

func (p *sqlParser) parse(query string, mysql bool) (command, template string) {
	// Never parse a truncated prefix or wait for another exporter.
	if len(query) == 0 || len(query) > sqlLimit || !p.mu.TryLock() {
		return "", ""
	}
	defer p.mu.Unlock()
	ctx := context.Background()
	if p.compile == nil || p.mod == nil && !p.open(ctx) {
		return "", ""
	}
	p.mod.Memory().WriteString(p.ptr, query)
	p.stack = [2]uint64{uint64(len(query)), 0}
	if mysql {
		p.stack[1] = 1
	}
	if p.normalize.CallWithStack(ctx, p.stack[:]) != nil {
		closeWasm(p.mod) // never reuse a trapped guest
		p.mod, p.normalize = nil, nil
		return "", ""
	}
	// Reading again matters: the guest may have grown its memory.
	n := uint32(p.stack[0])
	buf, _ := p.mod.Memory().Read(p.ptr, max(uint32(len(query)), n))
	defer clear(buf)
	verb, text, ok := bytes.Cut(buf[:n], []byte{0})
	if !ok {
		return "", ""
	}
	// The parser's command is the first word. Only known commands may
	// become readable selectors, even for an incomplete statement.
	switch string(verb) {
	case "SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE", "MERGE", "WITH", "TRUNCATE", "COPY", "CREATE", "DROP", "ALTER",
		"BEGIN", "START", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "SHOW", "DESCRIBE", "EXPLAIN", "SET", "USE", "CALL",
		"EXECUTE", "PREPARE", "DEALLOCATE", "GRANT", "REVOKE", "ANALYZE", "VACUUM", "LOCK", "UNLOCK", "LISTEN", "NOTIFY",
		"UNLISTEN", "VALUES", "DO", "FETCH", "DECLARE", "CLOSE":
		return string(verb), string(text)
	}
	return "", ""
}
