package store

import (
	"path"
	"strings"
)

// checkAttachment accepts a file that goes into git.
func checkAttachment(data []byte) error {
	switch {
	case len(data) > MaxAttachment:
		return ErrTooLarge
	case isEvidence(data): // before its type: a short pcap reads as text
		return errKeptOutside
	case AttachmentType(data) == "":
		return errFileType
	}
	return nil
}

// AddAttachment stores data in the finding's attachments/ folder under a
// safe, free version of name, with a commit, and returns the name used. A
// BMP or WebP picture is stored as a PNG (PNGOf), under a .png name. A text
// that is an evidence pointer is taken only for bytes the engagement holds.
func (s *Store) AddAttachment(engID, dir, name string, data []byte, a Actor) (string, error) {
	if err := checkAttachment(data); err != nil {
		return "", err
	}
	data, converted, err := PNGOf(data)
	if err != nil {
		return "", err
	}
	safe := SafeName(name)
	if converted {
		// before the free name is looked for: shot.webp beside a shot.png
		// becomes shot-2.png
		safe = strings.TrimSuffix(safe, path.Ext(safe)) + ".png"
	}
	_, err = s.changeFiles(engID, dir, a, func(ref FindingRef) (map[string][]byte, string, error) {
		// under the lock: the bytes cannot go between this and the commit
		if err := s.checkPointer(engID, data); err != nil {
			return nil, "", err
		}
		ad := attachDir(engID, ref.Dir)
		safe = s.freeAttachment(ad, safe)
		if data == nil {
			data = []byte{} // an empty file: nil would remove it
		}
		return map[string][]byte{path.Join(ad, safe): data}, "attach " + safe, nil
	})
	return safe, err
}

// freeAttachment is name, or the next version of it that the attachments
// folder ad does not have (freeName).
func (s *Store) freeAttachment(ad, name string) string {
	return freeName(name, func(n string) bool {
		_, err := s.root.Lstat(path.Join(ad, n))
		return err == nil
	})
}

// ReplaceAttachment is RedactAttachment without its report.
func (s *Store) ReplaceAttachment(engID, dir, name string, data []byte, a Actor) error {
	_, err := s.RedactAttachment(engID, dir, name, data, a)
	return err
}

// attachBlob is the blob id of the finding's attachment name at its
// engagement's HEAD ("" when there is none).
func (s *Store) attachBlob(engID, dir, name string) (string, error) {
	r, err := s.EngRepo(engID)
	if err != nil {
		return "", err
	}
	return r.BlobAt("HEAD", "findings/"+dir+"/attachments/"+name)
}
