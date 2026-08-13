package gcs

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	cover "runtime/coverage"
	"runtime/debug"
	"sort"
	"strings"
	"sync"

	"github.com/TNO-S3/WuppieFuzz-Golang/coverage"
	"github.com/TNO-S3/WuppieFuzz-Golang/coverage/cmerge"
	"github.com/TNO-S3/WuppieFuzz-Golang/coverage/decodecounter"
	"github.com/TNO-S3/WuppieFuzz-Golang/coverage/decodemeta"
	"github.com/TNO-S3/WuppieFuzz-Golang/coverage/slicereader"
	"github.com/TNO-S3/WuppieFuzz-Golang/coverage/slicewriter"
)

// pkgFunc identifies a function by its package and function index within the
// coverage meta-data, which is how counter payloads are keyed.
type pkgFunc struct {
	pkg, fn uint32
}

// Meta-data is fixed for a given binary, so we decode it once and reuse it.
var (
	metaOnce   sync.Once
	metaReader *decodemeta.CoverageMetaFileReader
	metaErr    error
)

// counterMu serialises WriteCounters/ClearCounters; the runtime allows
// concurrent counter updates from the target, but the read-out and reset must
// not overlap with each other.
var counterMu sync.Mutex

// Coverage meta-data records each source file by its import path plus base name
// (e.g. github.com/you/svc/ctrl/a.go), not a filesystem path. WuppieFuzz runs
// genhtml/lcov with its working directory set to source_dir and resolves SF:
// records relative to it, so we strip the main module's path to make each SF:
// resolve as source_dir/<pkg-subdir>/<file>.
var (
	trimOnce   sync.Once
	trimPrefix string
)

// sourceTrimPrefix is the import-path prefix stripped from coverage source file
// names. It defaults to the main module's path (from the build info) and can be
// overridden with GCS_TRIM_PREFIX — set that to a specific prefix, or to empty
// to disable trimming and keep full import paths.
func sourceTrimPrefix() string {
	trimOnce.Do(func() {
		if v, ok := os.LookupEnv("GCS_TRIM_PREFIX"); ok {
			trimPrefix = v
			return
		}
		if bi, ok := debug.ReadBuildInfo(); ok &&
			bi.Main.Path != "" && bi.Main.Path != "command-line-arguments" {
			trimPrefix = bi.Main.Path
		}
	})
	return trimPrefix
}

// relSource makes a coverage source file name relative to the module root by
// removing the module prefix. Files outside the main module (dependencies) keep
// their full import path, since they don't live under source_dir anyway.
func relSource(srcfile string) string {
	p := sourceTrimPrefix()
	if p == "" {
		return srcfile
	}
	return strings.TrimPrefix(srcfile, p+"/")
}

// readCounters snapshots the live coverage counters of the running process.
func readCounters() ([]byte, error) {
	counterMu.Lock()
	defer counterMu.Unlock()
	var w slicewriter.WriteSeeker
	if err := cover.WriteCounters(&w); err != nil {
		return nil, err
	}
	return w.BytesWritten(), nil
}

// clearCounters resets all coverage counters to zero.
func clearCounters() {
	counterMu.Lock()
	defer counterMu.Unlock()
	if err := cover.ClearCounters(); err != nil {
		// Non-atomic coverage builds cannot be cleared; log and continue so a
		// reset request never brings down the target.
		log.Printf("gcs: ClearCounters failed: %v", err)
	}
}

func initMetaReader() (*decodemeta.CoverageMetaFileReader, error) {
	metaOnce.Do(func() {
		var w slicewriter.WriteSeeker
		if err := cover.WriteMeta(&w); err != nil {
			metaErr = fmt.Errorf("writing meta-data: %w", err)
			return
		}
		metaReader, metaErr = decodemeta.NewCoverageMetaFileReader(w.BytesWritten())
	})
	return metaReader, metaErr
}

// getLCOV reads the live counters, joins them with the binary's coverage
// meta-data, and renders an LCOV report. WuppieFuzz consumes only SF: and DA:
// records; the report is sorted deterministically so a given source line always
// maps to the same slot in the fuzzer's coverage map.
func getLCOV() (lcov []byte, err error) {
	// The decode packages are lifted from the Go toolchain and can panic on a
	// malformed counter stream; contain that so a single bad dump can't crash
	// the target under fuzzing.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic in getLCOV: %v", r)
		}
	}()

	mr, err := initMetaReader()
	if err != nil {
		return nil, err
	}

	counters, err := readCounters()
	if err != nil {
		return nil, fmt.Errorf("reading counters: %w", err)
	}

	cdr, err := decodecounter.NewCounterDataReader("covcounter", slicereader.NewReader(counters, false))
	if err != nil {
		return nil, fmt.Errorf("decoding counters: %w", err)
	}

	// Accumulate per-function counters, merging any repeated (pkg, fn) payloads.
	var merger cmerge.Merger
	if err := merger.SetModeAndGranularity("covcounter", mr.CounterMode(), mr.CounterGranularity()); err != nil {
		return nil, fmt.Errorf("setting merge mode: %w", err)
	}
	perFunc := make(map[pkgFunc][]uint32)
	var fp decodecounter.FuncPayload
	for {
		ok, err := cdr.NextFunc(&fp)
		if err != nil {
			return nil, fmt.Errorf("iterating counters: %w", err)
		}
		if !ok {
			break
		}
		key := pkgFunc{pkg: fp.PkgIdx, fn: fp.FuncIdx}
		if prev, found := perFunc[key]; found {
			if err, _ := merger.MergeCounters(fp.Counters, prev); err != nil {
				return nil, fmt.Errorf("merging counters: %w", err)
			}
		}
		c := make([]uint32, len(fp.Counters))
		copy(c, fp.Counters)
		perFunc[key] = c
	}

	var buf bytes.Buffer
	if err := writeLCOV(mr, perFunc, &buf); err != nil {
		return nil, fmt.Errorf("rendering LCOV: %w", err)
	}
	return buf.Bytes(), nil
}

// writeLCOV renders the meta-data plus counter map into LCOV text. Each source
// line's hit count is the sum of the counters of the coverage units that span
// it; nested (intra-line) units are skipped so each statement is counted once.
func writeLCOV(mr *decodemeta.CoverageMetaFileReader, perFunc map[pkgFunc][]uint32, out io.Writer) error {
	// file -> line -> cumulative hit count
	fileLines := make(map[string]map[int]int)

	var payload []byte
	numPkgs := uint32(mr.NumPackages())
	for pkgIdx := uint32(0); pkgIdx < numPkgs; pkgIdx++ {
		pd, p, err := mr.GetPackageDecoder(pkgIdx, payload)
		payload = p
		if err != nil {
			return fmt.Errorf("package %d: %w", pkgIdx, err)
		}
		var fd coverage.FuncDesc
		for fnIdx := uint32(0); fnIdx < pd.NumFuncs(); fnIdx++ {
			if err := pd.ReadFunc(fnIdx, &fd); err != nil {
				return fmt.Errorf("package %d func %d: %w", pkgIdx, fnIdx, err)
			}
			counters := perFunc[pkgFunc{pkg: pkgIdx, fn: fnIdx}]

			src := relSource(fd.Srcfile)
			lineMap, ok := fileLines[src]
			if !ok {
				lineMap = make(map[int]int)
				fileLines[src] = lineMap
			}
			for i, u := range fd.Units {
				if u.Parent != 0 {
					continue // nested unit; its lines belong to the parent
				}
				count := 0
				if i < len(counters) {
					count = int(counters[i])
				}
				for line := int(u.StLine); line <= int(u.EnLine); line++ {
					lineMap[line] += count
				}
			}
		}
	}

	bw := bufio.NewWriter(out)
	files := make([]string, 0, len(fileLines))
	for f := range fileLines {
		files = append(files, f)
	}
	sort.Strings(files)

	for _, file := range files {
		lineMap := fileLines[file]
		lines := make([]int, 0, len(lineMap))
		for l := range lineMap {
			lines = append(lines, l)
		}
		sort.Ints(lines)

		fmt.Fprintf(bw, "TN:\nSF:%s\n", file)
		lh := 0
		for _, l := range lines {
			c := lineMap[l]
			fmt.Fprintf(bw, "DA:%d,%d\n", l, c)
			if c > 0 {
				lh++
			}
		}
		fmt.Fprintf(bw, "LF:%d\nLH:%d\nend_of_record\n", len(lines), lh)
	}
	return bw.Flush()
}
