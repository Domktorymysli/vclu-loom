package storage

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func stores(t *testing.T) map[string]Store {
	d, err := Dir(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	return map[string]Store{"memory": NewMemory(), "dir": d}
}

func TestStoreContract(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := s.Get("a"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("Get missing: %v", err)
			}
			v := []byte{1, 2, 3}
			if err := s.Set("a", v); err != nil {
				t.Fatal(err)
			}
			v[0] = 9 // the store keeps its own copy
			got, err := s.Get("a")
			if err != nil || string(got) != "\x01\x02\x03" {
				t.Fatalf("Get = %x, %v", got, err)
			}
			got[1] = 9
			if again, _ := s.Get("a"); again[1] != 2 {
				t.Fatal("Get returned the stored slice")
			}
			if err := s.Set("a", nil); err != nil {
				t.Fatal(err)
			}
			if got, err := s.Get("a"); err != nil || len(got) != 0 {
				t.Fatalf("empty value: %x, %v", got, err)
			}
			if err := s.Set("b.c-d_e", []byte("x")); err != nil {
				t.Fatal(err)
			}
			keys, _ := s.Keys()
			if len(keys) != 2 || keys[0] != "a" || keys[1] != "b.c-d_e" {
				t.Fatalf("Keys = %v", keys)
			}
			if err := s.Delete("a"); err != nil {
				t.Fatal(err)
			}
			if err := s.Delete("a"); err != nil {
				t.Fatalf("Delete missing: %v", err)
			}
			if _, err := s.Get("a"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("Get deleted: %v", err)
			}
			for _, k := range []string{"", ".hidden", "../x", "a/b", `a\b`, "a b", string(make([]byte, MaxKeyLen+1))} {
				if !errors.Is(s.Set(k, nil), ErrKey) || !errors.Is(s.Delete(k), ErrKey) {
					t.Errorf("key %q accepted", k)
				}
				if _, err := s.Get(k); !errors.Is(err, ErrKey) {
					t.Errorf("Get %q: %v", k, err)
				}
			}
		})
	}
}

func TestDirPersistsAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store")
	s, err := Dir(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("k", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("k", []byte("v2")); err != nil {
		t.Fatal(err)
	}
	// A crash between CreateTemp and Rename leaves a temporary file behind.
	if err := os.WriteFile(filepath.Join(path, ".tmp-k-123"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := Dir(path)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s2.Get("k"); err != nil || string(v) != "v2" {
		t.Fatalf("reopened Get = %q, %v", v, err)
	}
	if keys, _ := s2.Keys(); len(keys) != 1 {
		t.Fatalf("Keys = %v", keys)
	}
	if runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Stat(filepath.Join(path, "k"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v, %v", fi.Mode(), err)
	}
	di, err := os.Stat(path)
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v, %v", di.Mode(), err)
	}
}

// Review finding 4: an existing directory with wider permissions is tightened.
func TestDirTightensExisting(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	path := filepath.Join(t.TempDir(), "store")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Dir(path); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}
