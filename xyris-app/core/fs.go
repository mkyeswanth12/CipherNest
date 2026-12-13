package core

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

type OperationResult struct {
	TotalFiles      int
	ProcessedFiles  int64
	FailedFiles     []FileError
	BytesProcessed  int64
	Duration        time.Duration
}

type FileError struct {
	Path string
	Err  string
}

type ProgressInfo struct {
	CurrentFile string
	Current     int64
	Total       int64
	FileIndex   int
	TotalFiles  int
}

func EncryptFolder(sm *SessionManager, src, dst string, cb func(ProgressInfo), cancel *atomic.Bool) (*OperationResult, error) {
	session := sm.GetSession()
	if session == nil {
		return nil, ErrSessionLocked
	}

	entries, err := scanDirectory(src)
	if err != nil {
		return nil, err
	}

	var encryptable []FileEntry
	for _, e := range entries {
		if !e.IsEncrypted {
			encryptable = append(encryptable, e)
		}
	}

	result := &OperationResult{
		TotalFiles: len(encryptable),
	}

	var wg sync.WaitGroup
	errChan := make(chan FileError, len(encryptable))

	for i, entry := range encryptable {
		if cancel.Load() {
			break
		}

		wg.Add(1)
		go func(idx int, e FileEntry) {
			defer wg.Done()

			relPath := e.RelativePath
			dstPath := filepath.Join(dst, relPath+".xyris")

			cb(ProgressInfo{
				CurrentFile: e.Path,
				Current:     0,
				Total:       int64(e.Size),
				FileIndex:   idx,
				TotalFiles:  len(encryptable),
			})

			fileProgress := func(current, total uint64, path string) {
				cb(ProgressInfo{
					CurrentFile: path,
					Current:     int64(current),
					Total:       int64(total),
					FileIndex:   idx,
					TotalFiles:  len(encryptable),
				})
			}

			if err := session.EncryptFile(e.Path, dstPath, fileProgress); err != nil {
				errChan <- FileError{Path: e.Path, Err: err.Error()}
			} else {
				atomic.AddInt64((*int64)(&result.ProcessedFiles), 1)
				atomic.AddInt64(&result.BytesProcessed, int64(e.Size))
			}
		}(i, entry)
	}

	wg.Wait()
	close(errChan)

	for fe := range errChan {
		result.FailedFiles = append(result.FailedFiles, fe)
	}

	return result, nil
}

func DecryptFolder(sm *SessionManager, src, dst string, cb func(ProgressInfo), cancel *atomic.Bool) (*OperationResult, error) {
	session := sm.GetSession()
	if session == nil {
		return nil, ErrSessionLocked
	}

	entries, err := scanDirectory(src)
	if err != nil {
		return nil, err
	}

	var decryptable []FileEntry
	for _, e := range entries {
		if e.IsEncrypted {
			decryptable = append(decryptable, e)
		}
	}

	result := &OperationResult{
		TotalFiles: len(decryptable),
	}

	var wg sync.WaitGroup
	errChan := make(chan FileError, len(decryptable))

	for i, entry := range decryptable {
		if cancel.Load() {
			break
		}

		wg.Add(1)
		go func(idx int, e FileEntry) {
			defer wg.Done()

			relPath := e.RelativePath
			dstPath := filepath.Join(dst, relPath[:len(relPath)-6]) // remove .xyris

			cb(ProgressInfo{
				CurrentFile: e.Path,
				Current:     0,
				Total:       int64(e.Size),
				FileIndex:   idx,
				TotalFiles:  len(decryptable),
			})

			fileProgress := func(current, total uint64, path string) {
				cb(ProgressInfo{
					CurrentFile: path,
					Current:     int64(current),
					Total:       int64(total),
					FileIndex:   idx,
					TotalFiles:  len(decryptable),
				})
			}

			if err := session.DecryptFile(e.Path, dstPath, fileProgress); err != nil {
				errChan <- FileError{Path: e.Path, Err: err.Error()}
			} else {
				atomic.AddInt64((*int64)(&result.ProcessedFiles), 1)
				atomic.AddInt64(&result.BytesProcessed, int64(e.Size))
			}
		}(i, entry)
	}

	wg.Wait()
	close(errChan)

	for fe := range errChan {
		result.FailedFiles = append(result.FailedFiles, fe)
	}

	return result, nil
}

var ErrSessionLocked = errors.New("session not unlocked")

// FileEntry represents a file in the filesystem
type FileEntry struct {
	Path         string
	RelativePath string
	Size         int64
	IsEncrypted  bool
}

func scanDirectory(root string) ([]FileEntry, error) {
	var entries []FileEntry
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}

	err = filepath.Walk(rootAbs, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			return nil
		}

		rel, err := filepath.Rel(rootAbs, path)
		if err != nil {
			return err
		}

		isEnc := IsEncryptedFile(path)

		entries = append(entries, FileEntry{
			Path:         path,
			RelativePath: rel,
			Size:         info.Size(),
			IsEncrypted:  isEnc,
		})

		return nil
	})

	return entries, err
}