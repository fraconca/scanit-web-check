package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const latestReleaseURL = "https://github.com/scanitsec/scanit-web-checks/releases/latest"

// runUpdate replaces the running binary with the latest GitHub release,
// after verifying its SHA-256 checksum. Nobody should need to remember
// the install one-liner just to stay current.
func runUpdate() int {
	client := &http.Client{Timeout: 60 * time.Second}
	latest, err := latestVersion(client)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: checking for updates:", err)
		return 1
	}
	if compareVersions(latest, version) <= 0 {
		fmt.Printf("scanit-web-check v%s is already the latest version.\n", version)
		return 0
	}
	fmt.Printf("Updating scanit-web-check v%s -> v%s\n", version, latest)

	asset := assetName()
	base := "https://github.com/scanitsec/scanit-web-checks/releases/download/v" + latest + "/"
	archive, err := download(client, base+asset)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: downloading release:", err)
		return 1
	}
	checksums, err := download(client, base+"checksums.txt")
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: downloading checksums:", err)
		return 1
	}
	if err := verifyChecksum(archive, asset, string(checksums)); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	binary, err := extractBinary(archive, asset)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: extracting binary:", err)
		return 1
	}
	if err := replaceSelf(binary); err != nil {
		fmt.Fprintln(os.Stderr, "error: replacing binary:", err)
		return 1
	}
	fmt.Printf("Updated to v%s. Run scanit-web-check --version to confirm.\n", latest)
	return 0
}

func latestVersion(client *http.Client) (string, error) {
	return latestVersionFrom(client, latestReleaseURL)
}

func latestVersionFrom(client *http.Client, url string) (string, error) {
	// The releases/latest redirect avoids the unauthenticated GitHub API
	// rate limit, which shared IPs hit quickly. Follow the chain by
	// hand: if the repository ever moves to another owner, GitHub first
	// redirects to the new owner's releases/latest and only then to the
	// tag, and update must survive that hop.
	noFollow := *client
	noFollow.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	for hop := 0; hop < 5; hop++ {
		req, err := http.NewRequest(http.MethodHead, url, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", "scanit-web-check/"+version)
		resp, err := noFollow.Do(req)
		if err != nil {
			return "", err
		}
		resp.Body.Close()
		location := resp.Header.Get("Location")
		if idx := strings.LastIndex(location, "/tag/v"); idx >= 0 {
			return location[idx+len("/tag/v"):], nil
		}
		if location == "" {
			return "", fmt.Errorf("unexpected response from %s: %s", url, resp.Status)
		}
		next, err := resp.Location()
		if err != nil {
			return "", fmt.Errorf("unexpected redirect from %s: %s", url, location)
		}
		url = next.String()
	}
	return "", fmt.Errorf("too many redirects checking %s", latestReleaseURL)
}

func assetName() string {
	ext := "tar.gz"
	if runtime.GOOS == "windows" {
		ext = "zip"
	}
	return fmt.Sprintf("scanit-web-check_%s_%s.%s", runtime.GOOS, runtime.GOARCH, ext)
}

func download(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s returned %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 100<<20))
}

func verifyChecksum(archive []byte, asset, checksums string) error {
	sum := sha256.Sum256(archive)
	got := hex.EncodeToString(sum[:])
	for _, line := range strings.Split(checksums, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == asset {
			if fields[0] != got {
				return fmt.Errorf("checksum mismatch for %s, refusing to install", asset)
			}
			return nil
		}
	}
	return fmt.Errorf("no checksum entry for %s, refusing to install", asset)
}

func extractBinary(archive []byte, asset string) ([]byte, error) {
	want := "scanit-web-check"
	if runtime.GOOS == "windows" {
		want += ".exe"
	}
	if strings.HasSuffix(asset, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if filepath.Base(f.Name) == want {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(rc)
			}
		}
		return nil, fmt.Errorf("%s not found in %s", want, asset)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if filepath.Base(hdr.Name) == want {
			return io.ReadAll(tr)
		}
	}
	return nil, fmt.Errorf("%s not found in %s", want, asset)
}

// replaceSelf swaps the running executable for the new binary. The new
// file lands next to the old one first so the rename stays on the same
// filesystem, which makes the swap atomic on Unix. On Windows the
// running executable is renamed aside first, since it cannot be
// overwritten while running.
func replaceSelf(binary []byte) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(self), ".scanit-web-check-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(binary); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		old := self + ".old"
		os.Remove(old)
		if err := os.Rename(self, old); err != nil {
			return err
		}
		if err := os.Rename(tmpName, self); err != nil {
			os.Rename(old, self)
			return err
		}
		return nil
	}
	return os.Rename(tmpName, self)
}

// compareVersions compares dotted numeric versions, returning -1, 0 or 1.
func compareVersions(a, b string) int {
	pa := strings.Split(strings.TrimPrefix(a, "v"), ".")
	pb := strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var na, nb int
		if i < len(pa) {
			na, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			nb, _ = strconv.Atoi(pb[i])
		}
		if na != nb {
			if na < nb {
				return -1
			}
			return 1
		}
	}
	return 0
}
