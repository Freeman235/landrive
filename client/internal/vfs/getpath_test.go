//go:build windows

package vfs

import (
	"testing"

	"github.com/winfsp/cgofuse/fuse"
)

// Compile-time assertions that both SMBUnionFS and LanDriveFS implement fuse.FileSystemGetpath.
var (
	_ fuse.FileSystemGetpath = (*SMBUnionFS)(nil)
	_ fuse.FileSystemGetpath = (*LanDriveFS)(nil)
)

func TestGetpathResolveRealCase(t *testing.T) {
	tree := map[string][]string{
		"/":                  {"128G SSD", "18-软件安装包"},
		"/128G SSD":          {"_ld_test_162130", "WorkDocs"},
		"/128G SSD/_ld_test_162130": {"CaseTest.txt", "SubDir"},
		"/18-软件安装包":          {"LanDrive"},
		"/18-软件安装包/LanDrive": {"CaseTest.txt"},
	}
	listDir := func(parent string) ([]string, bool) {
		entries, ok := tree[parent]
		return entries, ok
	}

	cases := []struct {
		in   string
		want string
	}{
		{"/", "/"},
		{"", "/"},
		{"/128g ssd/_ld_test_162130/casetest.txt", "/128G SSD/_ld_test_162130/CaseTest.txt"},
		{"/128G SSD/_LD_TEST_162130/CASETEST.TXT", "/128G SSD/_ld_test_162130/CaseTest.txt"},
		{"/18-软件安装包/landrive/CASETEST.TXT", "/18-软件安装包/LanDrive/CaseTest.txt"},
		// Missing segment gracefully falls back to input casing without error.
		{"/128g ssd/_LD_TEST_162130/BrandNewFile.Txt", "/128G SSD/_ld_test_162130/BrandNewFile.Txt"},
		{"/128g ssd/NonExistentDir/DeepFile.txt", "/128G SSD/NonExistentDir/DeepFile.txt"},
	}

	for _, tc := range cases {
		got := resolveRealCasePath(tc.in, listDir)
		if got != tc.want {
			t.Errorf("resolveRealCasePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestGetpathSMBUnionFSFromMetaCache(t *testing.T) {
	mc := NewMetaCache(5000)
	mc.PutDir("/128G SSD", []CachedAttr{
		{Name: "_ld_test", IsDir: true},
	})
	mc.PutDir("/128G SSD/_ld_test", []CachedAttr{
		{Name: "CaseTest.txt", IsDir: false},
	})

	share := &smbMountedShare{alias: "128G SSD", shareName: "128G SSD"}
	fs := &SMBUnionFS{
		meta:       mc,
		shares:     []*smbMountedShare{share},
		byAliasLow: map[string]*smbMountedShare{"128g ssd": share},
	}

	if rc, got := fs.Getpath("/", ^uint64(0)); rc != 0 || got != "/" {
		t.Fatalf("Getpath('/') = (%d, %q), want (0, \"/\")", rc, got)
	}
	if rc, got := fs.Getpath("/128g ssd/_LD_TEST/CASETEST.TXT", ^uint64(0)); rc != 0 || got != "/128G SSD/_ld_test/CaseTest.txt" {
		t.Fatalf("SMBUnionFS.Getpath = (%d, %q), want (0, \"/128G SSD/_ld_test/CaseTest.txt\")", rc, got)
	}
	if rc, got := fs.Getpath("/128g ssd/_ld_test/NewUnsaved.txt", ^uint64(0)); rc != 0 || got != "/128G SSD/_ld_test/NewUnsaved.txt" {
		t.Fatalf("SMBUnionFS.Getpath fallback = (%d, %q), want (0, \"/128G SSD/_ld_test/NewUnsaved.txt\")", rc, got)
	}
}

func TestGetpathLanDriveFSFromMetaCache(t *testing.T) {
	mc := NewMetaCache(5000)
	mc.PutDir("/", []CachedAttr{
		{Name: "18-软件安装包", IsDir: true},
	})
	mc.PutDir("/18-软件安装包", []CachedAttr{
		{Name: "CaseTest.txt", IsDir: false},
	})

	fs := &LanDriveFS{
		meta: mc,
	}

	if rc, got := fs.Getpath("/", ^uint64(0)); rc != 0 || got != "/" {
		t.Fatalf("Getpath('/') = (%d, %q), want (0, \"/\")", rc, got)
	}
	if rc, got := fs.Getpath("/18-软件安装包/CASETEST.TXT", ^uint64(0)); rc != 0 || got != "/18-软件安装包/CaseTest.txt" {
		t.Fatalf("LanDriveFS.Getpath = (%d, %q), want (0, \"/18-软件安装包/CaseTest.txt\")", rc, got)
	}
	if rc, got := fs.Getpath("/18-软件安装包/FreshFile.Bin", ^uint64(0)); rc != 0 || got != "/18-软件安装包/FreshFile.Bin" {
		t.Fatalf("LanDriveFS.Getpath fallback = (%d, %q), want (0, \"/18-软件安装包/FreshFile.Bin\")", rc, got)
	}
}
