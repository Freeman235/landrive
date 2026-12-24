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
	"path/filepath"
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
	if NormalizeSource("OFFLINE") != SourceOffline || NormalizeSource("online") != SourceOnline || NormalizeSource("bad") != SourceOnline {
		t.Fatal("NormalizeSource mismatch")
	}
	if NormalizeInterval("WEEKLY") != IntervalWeekly || NormalizeInterval("daily") != IntervalDaily || NormalizeInterval("30m") != IntervalDaily {
		t.Fatal("NormalizeInterval mismatch")
	}
	if IntervalDuration(IntervalDaily) != 24*time.Hour || IntervalDuration(IntervalWeekly) != 7*24*time.Hour {
		t.Fatal("IntervalDuration mismatch")
	}
	if NormalizeRepo("evil/repo") != DefaultRepo {
		t.Fatal("NormalizeRepo must stay locked to DefaultRepo")
	}
	m := NewManager(Options{CurrentVersion: "2.1.4", AssetName: "LanDrive-Client-Setup.exe"})
	if m.Status().Interval != IntervalDaily || m.currentInterval() != 24*time.Hour {
		t.Fatalf("expected default daily 24h interval, got %+v (%v)", m.Status().Interval, m.currentInterval())
	}
	m.SetSettings(ModeCheck, SourceOnline, "", IntervalWeekly)
	if m.Status().Interval != IntervalWeekly || m.currentInterval() != 7*24*time.Hour {
		t.Fatalf("expected weekly 7d interval after SetSettings, got %+v (%v)", m.Status().Interval, m.currentInterval())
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
		Source:         SourceOnline,
		Repo:           "evil/override-attempt",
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

	if mgr.Status().Repo != DefaultRepo {
		t.Fatalf("expected locked repo %s, got %s", DefaultRepo, mgr.Status().Repo)
	}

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

func TestOnlineRejectsMissingSHA256Sums(t *testing.T) {
	payload := []byte("unsigned-installer")
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Freeman235/landrive/releases/latest":
			_ = json.NewEncoder(w).Encode(ghRelease{
				TagName: "v2.2.0",
				Assets: []ghAsset{
					{Name: "LanDrive-Client-Setup.exe", Size: int64(len(payload)), BrowserDownloadURL: srv.URL + "/dl/setup.exe"},
				},
			})
		case "/dl/setup.exe":
			_, _ = w.Write(payload)
		}
	}))
	defer srv.Close()

	mgr := NewManager(Options{
		CurrentVersion: "2.1.3",
		AssetName:      "LanDrive-Client-Setup.exe",
		DownloadDir:    t.TempDir(),
		Mode:           ModeAuto,
		Source:         SourceOnline,
		APIBaseURL:     srv.URL,
		HTTPClient:     srv.Client(),
	})
	defer mgr.Stop()

	st, err := mgr.CheckNow(context.Background())
	if err == nil {
		t.Fatal("expected error when SHA256SUMS.txt is missing, got nil")
	}
	if st.Verified || st.State == StateDownloaded {
		t.Fatalf("must not verify or download without SHA256SUMS.txt: %+v", st)
	}
	if _, err := mgr.VerifiedInstallerPath(); err == nil {
		t.Fatal("VerifiedInstallerPath must reject when ExpectedSHA256 is empty")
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

func TestOfflineVersionedSubdirsPicksHighestAndCopiesVerified(t *testing.T) {
	offlineRoot := t.TempDir()
	dlDir := t.TempDir()

	writeVer := func(ver string, content []byte) string {
		d := filepath.Join(offlineRoot, "v"+ver)
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "LanDrive-Client-Setup.exe"), content, 0644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		hexSum := hex.EncodeToString(sum[:])
		if err := os.WriteFile(filepath.Join(d, "SHA256SUMS.txt"), []byte(fmt.Sprintf("%s  LanDrive-Client-Setup.exe\n", hexSum)), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "RELEASE_NOTES.md"), []byte("Notes for v"+ver), 0644); err != nil {
			t.Fatal(err)
		}
		return hexSum
	}

	writeVer("2.1.2", []byte("old-payload"))
	newPayload := []byte("new-offline-installer-v2.2.0")
	wantSHA := writeVer("2.2.0", newPayload)

	mgr := NewManager(Options{
		CurrentVersion: "2.1.3",
		AssetName:      "LanDrive-Client-Setup.exe",
		DownloadDir:    dlDir,
		Mode:           ModeCheck,
		Source:         SourceOffline,
		OfflineDir:     offlineRoot,
	})
	defer mgr.Stop()

	st, err := mgr.CheckNow(context.Background())
	if err != nil {
		t.Fatalf("offline CheckNow failed: %v", err)
	}
	if !st.HasUpdate || st.LatestVersion != "2.2.0" || st.ExpectedSHA256 != wantSHA || st.ReleaseNotes != "Notes for v2.2.0" {
		t.Fatalf("unexpected offline status: %+v", st)
	}
	if err := mgr.DownloadUpdate(); err != nil {
		t.Fatalf("offline copy failed: %v", err)
	}
	p, err := mgr.VerifiedInstallerPath()
	if err != nil {
		t.Fatalf("VerifiedInstallerPath failed: %v", err)
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != string(newPayload) {
		t.Fatalf("staged offline payload mismatch: err=%v", err)
	}
}

func TestOfflineFlatDirWithVersionFile(t *testing.T) {
	offlineRoot := t.TempDir()
	payload := []byte("flat-offline-v2.2.5")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	_ = os.WriteFile(filepath.Join(offlineRoot, "LanDrive-Server-Setup.exe"), payload, 0644)
	_ = os.WriteFile(filepath.Join(offlineRoot, "VERSION"), []byte("2.2.5\n"), 0644)
	_ = os.WriteFile(filepath.Join(offlineRoot, "SHA256SUMS.txt"), []byte(fmt.Sprintf("%s  LanDrive-Server-Setup.exe\n", hexSum)), 0644)

	mgr := NewManager(Options{
		CurrentVersion: "2.1.3",
		AssetName:      "LanDrive-Server-Setup.exe",
		DownloadDir:    t.TempDir(),
		Mode:           ModeCheck,
		Source:         SourceOffline,
		OfflineDir:     offlineRoot,
	})
	defer mgr.Stop()

	st, err := mgr.CheckNow(context.Background())
	if err != nil {
		t.Fatalf("flat offline CheckNow failed: %v", err)
	}
	if !st.HasUpdate || st.LatestVersion != "2.2.5" || st.ExpectedSHA256 != hexSum {
		t.Fatalf("unexpected flat offline status: %+v", st)
	}
}

func TestOfflineVersionedFilenameAndMissingSumsRejected(t *testing.T) {
	offlineRoot := t.TempDir()
	payload := []byte("versioned-name-v2.3.0")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])
	fileName := "LanDrive-Client-Setup-v2.3.0.exe"

	_ = os.WriteFile(filepath.Join(offlineRoot, fileName), payload, 0644)

	mgr := NewManager(Options{
		CurrentVersion: "2.1.3",
		AssetName:      "LanDrive-Client-Setup.exe",
		DownloadDir:    t.TempDir(),
		Mode:           ModeCheck,
		Source:         SourceOffline,
		OfflineDir:     offlineRoot,
	})
	defer mgr.Stop()

	// Without SHA256SUMS.txt it MUST be rejected.
	if _, err := mgr.CheckNow(context.Background()); err == nil {
		t.Fatal("expected offline CheckNow to reject missing SHA256SUMS.txt")
	}

	// Add matching SHA256SUMS.txt -> must succeed.
	_ = os.WriteFile(filepath.Join(offlineRoot, "SHA256SUMS.txt"), []byte(fmt.Sprintf("%s  %s\n", hexSum, fileName)), 0644)
	st, err := mgr.CheckNow(context.Background())
	if err != nil {
		t.Fatalf("expected offline CheckNow to succeed with SHA256SUMS.txt, got: %v", err)
	}
	if !st.HasUpdate || st.LatestVersion != "2.3.0" {
		t.Fatalf("unexpected status: %+v", st)
	}
}
