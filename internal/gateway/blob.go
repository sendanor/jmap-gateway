package gateway

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	maxUploadBytes        = 2 << 20
	maxConcurrentUploads  = 1
	unreferencedBlobQuota = 32 << 20
	maxUnreferencedBlobs  = 4096
	removedBlobLifetime   = time.Hour
)

const uploadFilePrefix = "upload-"

var errBlobQuota = errors.New("unreferenced blob quota exceeded")

type blobStore struct {
	dir   string
	quota int64
	files atomicFiles
}

func (s blobStore) read(id string) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.dir, uploadFilePrefix+id))
}

func (s blobStore) readRemoved(id string) ([]byte, error) {
	path := filepath.Join(s.dir, uploadFilePrefix+id)
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if time.Since(info.ModTime()) >= removedBlobLifetime {
		_ = s.files.remove(path)
		return nil, os.ErrNotExist
	}
	return os.ReadFile(path)
}

func (s blobStore) put(data []byte) (string, error) {
	hash := sha256.Sum256(data)
	id := "u-" + base64.RawURLEncoding.EncodeToString(hash[:])
	if err := s.putBlob(id, data, true); err != nil {
		return "", err
	}
	return id, nil
}

func (s blobStore) putBlob(id string, data []byte, allowEviction bool) error {
	name := uploadFilePrefix + id
	if int64(len(data)) > s.quota {
		return errBlobQuota
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	if err := evictUploads(entries, name, s.quota-int64(len(data)), maxUnreferencedBlobs-1, allowEviction, func(name string) error {
		return s.files.remove(filepath.Join(s.dir, name))
	}); err != nil {
		return err
	}
	return s.files.replace(s.dir, name, ".upload-*", func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

type storedUpload struct {
	name     string
	size     int64
	uploaded time.Time
}

func evictUploads(entries []os.DirEntry, replacement string, remaining int64, maxCount int, allowEviction bool, remove func(string) error) error {
	var uploads []storedUpload
	var used int64
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, uploadFilePrefix) || !entry.Type().IsRegular() || name == replacement {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if strings.HasPrefix(name, uploadFilePrefix+"b-") && time.Since(info.ModTime()) >= removedBlobLifetime {
			if err := remove(name); err != nil {
				return err
			}
			continue
		}
		used += info.Size()
		uploads = append(uploads, storedUpload{name, info.Size(), info.ModTime()})
	}
	if used <= remaining && len(uploads) <= maxCount {
		return nil
	}
	if !allowEviction {
		return errBlobQuota
	}
	sort.SliceStable(uploads, func(i, j int) bool { return uploads[i].uploaded.Before(uploads[j].uploaded) })
	for i, oldest := range uploads {
		if err := remove(oldest.name); err != nil {
			return err
		}
		used -= oldest.size
		if used <= remaining && len(uploads)-i-1 <= maxCount {
			break
		}
	}
	return nil
}

func (g *Gateway) serveUpload(w http.ResponseWriter, r *http.Request) {
	_, end, ok := g.start(w, r)
	if !ok {
		return
	}
	defer end()
	defer r.Body.Close()
	kind := r.Header.Get("Content-Type")
	if kind == "" {
		kind = "application/octet-stream"
	}
	if mediaType, _, err := mime.ParseMediaType(kind); err != nil || !strings.Contains(mediaType, "/") {
		httpProblem(w, http.StatusUnsupportedMediaType, "Invalid content type")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUploadBytes))
	if err != nil {
		var size *http.MaxBytesError
		if errors.As(err, &size) {
			problem(w, http.StatusRequestEntityTooLarge, "limit", "maxSizeUpload")
		} else {
			httpProblem(w, http.StatusBadRequest, "Invalid request body")
		}
		return
	}
	id, err := g.uploads.put(data)
	switch {
	case errors.Is(err, errBlobQuota):
		httpProblem(w, http.StatusInsufficientStorage, "Upload quota exceeded")
	case err != nil:
		httpProblem(w, http.StatusServiceUnavailable, "Upload unavailable")
	default:
		writeJSON(w, http.StatusCreated, object{
			"accountId": g.config.AccountID, "blobId": id, "type": kind, "size": len(data),
		})
	}
}
