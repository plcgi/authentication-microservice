package email

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type FileMail struct {
	dir string
}

func NewFileMail(dir string) *FileMail {
	return &FileMail{dir: dir}
}

func (fm *FileMail) Send(to, subject, body string) error {
	if err := os.MkdirAll(fm.dir, 0755); err != nil {
		return err
	}

	// timestamp format is YYYYMMDD-HHMMSS
	timestamp := time.Now().Format("20060102-150405")

	// change @ to _at_ for the filenames to be valid
	safeTo := strings.ReplaceAll(to, "@", "_at_")

	// file name will be something like 20260507-143025-pedro_at_email.com.eml
	filename := fmt.Sprintf("%s-%s.eml", timestamp, safeTo)

	// folder name + filename
	fullPath := filepath.Join(fm.dir, filename)

	// email content
	content := fmt.Sprintf("To: %s\nSubject: %s\n\n%s\n", to, subject, body)

	return os.WriteFile(fullPath, []byte(content), 0644)
}

var _ Mailer = (*FileMail)(nil)
