package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestCompareVersionsAndNormalize(t *testing.T) {
	if CompareVersions("2.0.16", "v2.0.17") != -1 {
		t.Fatal("expected 2.0.16 < v2.0.17")
	}
	if CompareVersions("v2.0.17", "2.0.17") != 0 {
		t.Fatal("expected v2.0.17 == 2.0.17")
	}
	if CompareVersions("2.1.0", "2.0.99") != 1 {
		t.Fatal("expected 2.1.0 > 2.0.99")
	}
	if NormalizeMode("AUTO") != ModeAuto || NormalizeMode("off") != ModeOff || NormalizeMode("weird") != ModeCheck {
		t.Fatal("NormalizeMode mismatch")
	}
	if NormalizeRepo("https://github.com/Freeman235/landrive/") != "Freeman235/landrive" {
		t.Fatal("NormalizeRepo URL trim failed")
	}
	if NormalizeRepo("invalid") != DefaultRepo {
		t.Fatal("NormalizeRepo fallback failed")
	}
}

func TestCheckAndAutoDownloadWithSHA256Verify(t *testing.T) {
	payload := []byte("LanDrive-Fake-Installer-Payload-v2.1.0")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Freeman235/landrive/releases/latest":
			rel := ghRelease{
				TagName:     "v2.1.0",
				Name:        "LanDrive v2.1.0",
				Body:        "Release notes here",
				HTMLURL:     "https://github.com/Freeman235/landrive/releases/tag/v2.1.0",
				PublishedAt: "2026-12-23T00:00:00Z",
				Assets: []ghAsset{
					{
						Name:               "LanDrive-Client-Setup.exe",
						Size:               int64(len(payload)),
						URL:                srv.URL + "/assets/1",
						BrowserDownloadURL: srv.URL + "/dl/LanDrive-Client-Setup.exe",
					},
					{
						Name:               "SHA256SUMS.txt",
						Size:               128,
						URL:                srv.URL + "/assets/2",
						BrowserDownloadURL: srv.URL + "/dl/SHA256SUMS.txt",
					},
				},
			}
			_ = json.NewEncoder(w).Encode(rel)
		case "/dl/SHA256SUMS.txt":
			_, _ = fmt.Fprintf(w, "%s  LanDrive-Client-Setup.exe\n", hexSum)
		case "/dl/LanDrive-Client-Setup.exe":
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dlDir := t.TempDir()
	doneCh := make(chan Status, 10)
	mgr := NewManager(Options{
		CurrentVersion: "2.0.17",
		AssetName:      "LanDrive-Client-Setup.exe",
		DownloadDir:    dlDir,
		Mode:           ModeAuto,
		Repo:           "Freeman235/landrive",
		APIBaseURL:     srv.URL,
		HTTPClient:     srv.Client(),
		OnChange: func(st Status) {
			if st.State == StateDownloaded {
				select {
				case doneCh <- st:
				default:
				}
			}
		},
	})
	defer mgr.Stop()

	st, err := mgr.CheckNow(context.Background())
	if err != nil {
		t.Fatalf("CheckNow failed: %v", err)
	}
	if !st.HasUpdate || st.LatestVersion != "2.1.0" || st.ExpectedSHA256 != hexSum {
		t.Fatalf("unexpected check status: %+v", st)
	}

	select {
	case stDone := <-doneCh:
		if !stDone.Verified || stDone.DownloadPath == "" {
			t.Fatalf("expected verified download, got %+v", stDone)
		}
		gotBytes, err := os.ReadFile(stDone.DownloadPath)
		if err != nil || string(gotBytes) != string(payload) {
			t.Fatalf("downloaded payload mismatch: err=%v", err)
		}
		if p, err := mgr.VerifiedInstallerPath(); err != nil || p != stDone.DownloadPath {
			t.Fatalf("VerifiedInstallerPath failed: p=%q err=%v", p, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for auto download; current state=%+v", mgr.Status())
	}
}

func TestDownloadRejectsTamperedSHA256(t *testing.T) {
	payload := []byte("corrupted-bytes")
	wrongSHA := "0000000000000000000000000000000000000000000000000000000000000000"

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Freeman235/landrive/releases/latest":
			_ = json.NewEncoder(w).Encode(ghRelease{
				TagName: "v2.2.0",
				Assets: []ghAsset{
					{Name: "LanDrive-Server-Setup.exe", Size: int64(len(payload)), BrowserDownloadURL: srv.URL + "/dl/setup.exe"},
					{Name: "SHA256SUMS.txt", BrowserDownloadURL: srv.URL + "/dl/sums.txt"},
				},
			})
		case "/dl/sums.txt":
			_, _ = fmt.Fprintf(w, "%s  LanDrive-Server-Setup.exe\n", wrongSHA)
		case "/dl/setup.exe":
			_, _ = w.Write(payload)
		}
	}))
	defer srv.Close()

	mgr := NewManager(Options{
		CurrentVersion: "2.0.17",
		AssetName:      "LanDrive-Server-Setup.exe",
		DownloadDir:    t.TempDir(),
		Mode:           ModeCheck,
		APIBaseURL:     srv.URL,
		HTTPClient:     srv.Client(),
	})
	defer mgr.Stop()

	if _, err := mgr.CheckNow(context.Background()); err != nil {
		t.Fatalf("CheckNow failed: %v", err)
	}
	if err := mgr.DownloadUpdate(); err == nil {
		t.Fatal("expected SHA-256 mismatch error, got nil")
	}
	if mgr.Status().State == StateDownloaded {
		t.Fatal("tampered download must not enter downloaded state")
	}
}