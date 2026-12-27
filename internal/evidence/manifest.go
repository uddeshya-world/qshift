package evidence

import (
	"archive/zip"
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// manifestLine is one sha256sum-compatible line (text mode, two spaces).
func manifestLine(name string, data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]) + "  " + name + "\n"
}

func sha(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// writeZip writes the pack as a zip with a fixed timestamp, in sorted order,
// under a top-level folder named after the zip file.
func writeZip(zipPath string, names []string, pack map[string][]byte) (err error) {
	tmp := zipPath + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	root := strings.TrimSuffix(filepath.Base(zipPath), filepath.Ext(zipPath))
	zw := zip.NewWriter(f)
	for _, n := range names {
		w, cerr := zw.CreateHeader(&zip.FileHeader{
			Name:     root + "/" + n,
			Method:   zip.Deflate,
			Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC),
		})
		if cerr != nil {
			return cerr
		}
		if _, err = w.Write(pack[n]); err != nil {
			return err
		}
	}
	if err = zw.Close(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, zipPath)
}

var manifestRe = regexp.MustCompile(`^([0-9a-f]{64})  (.+)$`)

// Verify re-hashes every file listed in dir/MANIFEST.sha256. It returns the
// mismatches (changed, missing or unlisted files, sorted); an error means the
// manifest or directory could not be read, not that the pack is altered.
func Verify(dir string) (mismatches []string, checked int, err error) {
	mf, err := os.Open(filepath.Join(dir, ManifestName))
	if err != nil {
		return nil, 0, err
	}
	defer mf.Close()
	want := map[string]string{}
	sc := bufio.NewScanner(mf)
	for ln := 1; sc.Scan(); ln++ {
		m := manifestRe.FindStringSubmatch(sc.Text())
		if m == nil {
			return nil, 0, fmt.Errorf("%s:%d: not a sha256sum line", ManifestName, ln)
		}
		p := m[2]
		if !fs.ValidPath(p) || p == "." || path.Clean(p) != p || p == ManifestName {
			return nil, 0, fmt.Errorf("%s:%d: invalid path %q", ManifestName, ln, p)
		}
		if _, dup := want[p]; dup {
			return nil, 0, fmt.Errorf("%s:%d: duplicate path %q", ManifestName, ln, p)
		}
		want[p] = m[1]
	}
	if err := sc.Err(); err != nil {
		return nil, 0, err
	}
	if len(want) == 0 {
		return nil, 0, fmt.Errorf("%s lists no files", ManifestName)
	}

	var bad []string
	names := make([]string, 0, len(want))
	for p := range want {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		fp := filepath.Join(dir, filepath.FromSlash(p))
		fi, lerr := os.Lstat(fp)
		if lerr != nil || !fi.Mode().IsRegular() {
			bad = append(bad, p+": missing")
			continue
		}
		data, rerr := os.ReadFile(fp)
		if rerr != nil {
			return nil, 0, rerr
		}
		checked++
		if sha(data) != want[p] {
			bad = append(bad, p+": hash mismatch")
		}
	}
	werr := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if rel == ManifestName {
			return nil
		}
		if _, ok := want[rel]; !ok {
			bad = append(bad, rel+": not in manifest")
		}
		return nil
	})
	if werr != nil {
		return nil, 0, werr
	}
	sort.Strings(bad)
	return bad, checked, nil
}
