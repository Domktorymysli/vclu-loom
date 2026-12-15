// Package storage is the key-value store behind persistent node state
// (architecture, design decision 6): an in-memory store for tests and a
// directory store with one file per key, written atomically with mode 0600.
// matter.js counterpart: general/src/storage.
package storage

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
)

var (
	// ErrNotFound is returned by Get for a key that is not stored.
	ErrNotFound = errors.New("storage: not found")
	// ErrKey is returned for a key outside the allowed form (see ValidKey).
	ErrKey = errors.New("storage: invalid key")
)

// MaxKeyLen bounds keys, which are also file names in a Dir store.
const MaxKeyLen = 128

// Store is a flat key-value store. Values are copied in and out.
type Store interface {
	Get(key string) ([]byte, error)
	Set(key string, value []byte) error
	Delete(key string) error // deleting a missing key is not an error
	Keys() ([]string, error) // sorted
}

// ValidKey reports whether key has 1..MaxKeyLen characters from [A-Za-z0-9._-]
// and does not start with a dot, so it is a plain file name on every OS.
func ValidKey(key string) bool {
	if key == "" || len(key) > MaxKeyLen || key[0] == '.' {
		return false
	}
	for i := 0; i < len(key); i++ {
		if !keyChar(key[i]) {
			return false
		}
	}
	return true
}

func keyChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return c == '.' || c == '_' || c == '-'
}

// Memory is a Store in memory, safe for concurrent use.
type Memory struct {
	mu sync.Mutex
	m  map[string][]byte
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory { return &Memory{m: map[string][]byte{}} }

// Get returns a copy of the value of key.
func (s *Memory) Get(key string) ([]byte, error) {
	if !ValidKey(key) {
		return nil, ErrKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[key]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte{}, v...), nil
}

// Set stores a copy of value under key.
func (s *Memory) Set(key string, value []byte) error {
	if !ValidKey(key) {
		return ErrKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = append([]byte{}, value...)
	return nil
}

// Delete removes key.
func (s *Memory) Delete(key string) error {
	if !ValidKey(key) {
		return ErrKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
	return nil
}

// Keys returns the stored keys, sorted.
func (s *Memory) Keys() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.m))
	for k := range s.m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

// File is a Store in a directory, one file per key. Set writes a temporary
// file, syncs it and renames it over the old one, so a crash leaves either
// the old or the new value. Files are 0600, the directory 0700.
type File struct {
	dir string
	mu  sync.Mutex
}

// Dir opens (creating if needed) the directory store at path and makes the
// directory 0700.
func Dir(path string) (*File, error) {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, err
	}
	// MkdirAll leaves an existing directory as it was.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o700); err != nil { // #nosec G302 -- a directory needs x
			return nil, err
		}
	}
	return &File{dir: path}, nil
}

// Get reads the value of key.
func (s *File) Get(key string) ([]byte, error) {
	if !ValidKey(key) {
		return nil, ErrKey
	}
	b, err := os.ReadFile(filepath.Join(s.dir, key)) // #nosec G304 -- ValidKey keeps key a plain file name
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return b, err
}

// Set writes value under key atomically.
func (s *File) Set(key string, value []byte) error {
	if !ValidKey(key) {
		return ErrKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.CreateTemp(s.dir, ".tmp-"+key+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(value); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, key)); err != nil {
		return err
	}
	ok = true
	return syncDir(s.dir)
}

// Delete removes key. It only unlinks the file: the bytes stay on the medium until
// overwritten (no secure erase on flash), so keys and secrets need disk encryption to be gone.
func (s *File) Delete(key string) error {
	if !ValidKey(key) {
		return ErrKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(filepath.Join(s.dir, key))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(s.dir)
}

// Keys lists the stored keys, sorted; leftover temporary files are skipped.
func (s *File) Keys() ([]string, error) {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.Type().IsRegular() && ValidKey(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// syncDir makes a rename durable; directories cannot be synced on Windows.
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the store's own directory
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil && !isSyncUnsupported(err) {
		return err
	}
	return nil
}

// isSyncUnsupported reports the error some systems give for fsync on a directory.
func isSyncUnsupported(err error) bool {
	return runtime.GOOS == "windows" || errors.Is(err, os.ErrInvalid)
}
