package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A wrong key: restic retries for minutes, so its reason must reach the page.
func TestInitSaysWhy(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "restic")
	os.WriteFile(bin, []byte(`#!/bin/sh
echo "Stat(<config/>) returned error, retrying after 1.9s: Stat: The AWS Access Key Id you provided does not exist in our records." >&2
exec sleep 30
`), 0o755)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	r := &Runner{Bin: bin}
	err := r.Init(ctx, &Target{Kind: "s3", Config: Config{Endpoint: "s3.example.com", Bucket: "copii"}})
	if err == nil || !strings.Contains(err.Error(), "Access Key Id you provided") || strings.Contains(err.Error(), "retrying") {
		t.Fatal(err)
	}
}
