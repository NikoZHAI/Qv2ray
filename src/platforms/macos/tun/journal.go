package tun

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

type journalRecord struct {
	BootID string
	Intent Intent
}

// Journal stores one session in a service-owned directory. Use a boot ID
// supplied by the OS so the same record can survive a service restart.
type Journal struct {
	directory string
	bootID    string
	marker    string
}

func OpenJournal(directory, bootID string) (*Journal, error) {
	if !filepath.IsAbs(directory) || bootID == "" {
		return nil, errors.New("the TUN journal requires a directory and boot identifier")
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || !isPrivate(info) {
		return nil, errors.New("the TUN journal directory must be private and service-owned")
	}
	return &Journal{directory: directory, bootID: bootID}, nil
}

func isPrivate(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid() && info.Mode().Perm()&0077 == 0
}

func (j *Journal) path() string {
	return filepath.Join(j.directory, "intent.json")
}

func (j *Journal) Load() (*Intent, error) {
	file, err := os.OpenFile(j.path(), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	const limit = 128 * 1024
	if !info.Mode().IsRegular() || !isPrivate(info) || info.Size() > limit {
		return nil, errors.New("TUN recovery record has an unexpected type, owner, mode or size")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	var record journalRecord
	if len(data) > limit || decodeStrict(data, &record) != nil || record.BootID == "" {
		return nil, errors.New("TUN recovery record is invalid")
	}
	if record.BootID != j.bootID {
		return nil, j.Clear()
	}
	if !record.Intent.DisableRequested && (record.Intent.Connection == "" || record.Intent.Group == "") {
		return nil, errors.New("TUN recovery record has no selected connection")
	}
	return &record.Intent, nil
}

func (j *Journal) Save(intent Intent) error {
	if err := j.MarkProtectionPending(); err != nil {
		return err
	}
	return writeJournalValue(j.path(), journalRecord{BootID: j.bootID, Intent: intent})
}

// MarkProtectionPending publishes only the existence of protection or an
// unresolved recovery. The selected profile remains in the private journal.
func (j *Journal) MarkProtectionPending() error {
	if j.marker == "" {
		return nil
	}
	return writeJournalValue(j.marker, struct{}{})
}

func writeJournalValue(path string, value any) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".record-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(value)
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return syncDirectory(directory)
}

func (j *Journal) Clear() error {
	if err := os.Remove(j.path()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDirectory(j.directory); err != nil {
		return err
	}
	return j.ClearProtectionMarker()
}

func (j *Journal) ClearProtectionMarker() error {
	if j.marker == "" {
		return nil
	}
	if err := os.Remove(j.marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDirectory(filepath.Dir(j.marker))
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
