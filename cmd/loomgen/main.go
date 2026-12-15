// Command loomgen generates clusters/<name> packages from the connectedhomeip data model XML.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	spec := flag.String("spec", "out/chip-data-model/1.4.2", "data_model/<version> directory (make data-model fetches it)")
	out := flag.String("out", "clusters", "output directory for cluster packages")
	flag.Parse()
	files, err := generate(*spec)
	if err != nil {
		fmt.Fprintln(os.Stderr, "loomgen:", err)
		os.Exit(1)
	}
	for path, src := range files {
		full := filepath.Join(*out, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "loomgen:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(full, src, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "loomgen:", err)
			os.Exit(1)
		}
	}
}

// generate returns generated sources keyed by path relative to the output directory.
func generate(spec string) (map[string][]byte, error) {
	tag, err := os.ReadFile(filepath.Join(spec, "spec_tag"))
	if err != nil {
		return nil, err
	}
	paths, err := filepath.Glob(filepath.Join(spec, "clusters", "*.xml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	files := map[string][]byte{}
	for _, p := range paths {
		x, err := parseCluster(p)
		if err != nil {
			return nil, err
		}
		source := filepath.ToSlash(filepath.Join(filepath.Base(spec), "clusters", filepath.Base(p)))
		c, err := build(x, source, strings.TrimSpace(string(tag)))
		if err != nil {
			return nil, err
		}
		src, err := render(c)
		if err != nil {
			return nil, err
		}
		path := filepath.Join(c.Package, c.Package+".go")
		if _, dup := files[path]; dup {
			return nil, fmt.Errorf("%s: package %s generated twice", p, c.Package)
		}
		files[path] = src
		if len(c.Structs) > 0 {
			test, err := renderTest(c)
			if err != nil {
				return nil, err
			}
			files[filepath.Join(c.Package, c.Package+"_tlv_test.go")] = test
		}
	}
	return files, nil
}
