# storage conformance

The specification has no storage format to test against: what a node persists, and how, is up to
the implementation (architecture, design decision 6). connectedhomeip's
`TestPersistentStorageDelegate` is a test double without tests of its own, so there is nothing to
port. `storage_test.go` checks the contract the other packages rely on, for both `Memory` and
`File`: values are copied in and out, a missing key is `ErrNotFound`, deleting a missing key is not
an error, keys are plain file names (`[A-Za-z0-9._-]`, no leading dot, at most 128 bytes) so a key
can never leave the directory, `Keys` is sorted and skips leftover temporary files.

`File.Set` writes a temporary file in the same directory, syncs it, renames it over the key and
syncs the directory, so a crash leaves the old or the new value, never a mix. Files are created
0600 and the directory 0700, also when it already existed with wider modes
(TestDirPersistsAndPermissions, TestDirTightensExisting; skipped on Windows, where modes do not apply).

`Delete` only unlinks the file; deleted keys and secrets stay on the medium until overwritten
(flash wear levelling makes overwriting unreliable anyway), so their removal relies on disk encryption.

Not covered yet: a crash test that kills a writer mid-`Set` (needs a subprocess harness).
