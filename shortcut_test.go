package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxShortcutWritesEntryAndIconAndRemovesThem(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "share"))
	if err := os.MkdirAll(filepath.Join(home, "Desktop"), 0o755); err != nil {
		t.Fatal(err)
	}
	exe := `/opt/my tools/nim"bai`
	paths, err := linuxShortcut(home, exe, "", true, false)
	if err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(home, "share", "applications", "nimbai.desktop")
	b, err := os.ReadFile(entry)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `Exec="/opt/my tools/nim\"bai" serve`) {
		t.Fatalf("Exec line is not quoted: %s", s)
	}
	if !strings.Contains(s, "Terminal=true") || !strings.Contains(s, "Icon="+filepath.Join(home, "share", "icons")) {
		t.Fatalf("entry: %s", s)
	}
	if _, err := os.Stat(filepath.Join(home, "Desktop", "Nimbai.desktop")); err != nil {
		t.Fatal("desktop copy missing")
	}
	if len(paths) != 3 {
		t.Fatalf("paths: %v", paths)
	}
	st, _ := os.Stat(entry)
	if st.Mode().Perm()&0o100 == 0 {
		t.Fatal("launcher must be executable")
	}
	if _, err := linuxShortcut(home, exe, "", true, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(entry); !os.IsNotExist(err) {
		t.Fatal("entry not removed")
	}
}

func TestIconFilesAreWellFormed(t *testing.T) {
	ico := iconICO()
	if len(ico) < 22 || ico[2] != 1 || ico[4] != 4 {
		t.Fatalf("ico header % x", ico[:6])
	}
	icns := iconICNS()
	if string(icns[:4]) != "icns" || int(icns[4])<<24|int(icns[5])<<16|int(icns[6])<<8|int(icns[7]) != len(icns) {
		t.Fatal("icns header")
	}
	img := renderIcon(64)
	at := func(x, y float64) (uint32, uint32, uint32) { // a point of the mark, before scaling
		r, g, b, _ := img.At(int(7.6+x*0.76), int(8+y*0.76)).RGBA()
		return r >> 8, g >> 8, b >> 8
	}
	// corners are transparent, the middle of the I stroke is light, the halo gold
	if _, _, _, a := img.At(0, 0).RGBA(); a != 0 {
		t.Error("corner not transparent")
	}
	if r, g, b := at(48, 45); r < 200 || g < 200 || b < 200 {
		t.Errorf("I stroke not light: %d %d %d", r, g, b)
	}
	if r, g, b := at(32, 18.5); !(r > 150 && g > 100 && b < 120) {
		t.Errorf("halo not gold: %d %d %d", r, g, b)
	}
}

func TestWindowsShortcutScriptQuotesPaths(t *testing.T) {
	s := windowsShortcutScript(`C:\Users\o'brien\Nimbai\nimbai.exe`, `C:\x\nimbai.ico`, "", true, false)
	for _, want := range []string{`$l.TargetPath='C:\Users\o''brien\Nimbai\nimbai.exe'`, `$l.Arguments='serve'`, "GetFolderPath('Desktop')", "$l.WindowStyle=7"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in\n%s", want, s)
		}
	}
	if r := windowsShortcutScript("x", "y", "", false, true); strings.Contains(r, "CreateShortcut") || strings.Contains(r, "Desktop") {
		t.Errorf("remove script: %s", r)
	}
}

func TestMacAppBundle(t *testing.T) {
	home := t.TempDir()
	paths, err := macShortcut(home, "/Users/me/bin/nimbai", "", false)
	if err != nil || len(paths) != 1 {
		t.Fatal(paths, err)
	}
	app := filepath.Join(home, "Applications", "Nimbai.app")
	launch, _ := os.ReadFile(filepath.Join(app, "Contents", "MacOS", "nimbai-launch"))
	plist, _ := os.ReadFile(filepath.Join(app, "Contents", "Info.plist"))
	if !strings.Contains(string(launch), "exec '/Users/me/bin/nimbai' serve") || !strings.Contains(string(plist), "<string>nimbai-launch</string>") {
		t.Fatalf("bundle:\n%s\n%s", launch, plist)
	}
	if _, err := macShortcut(home, "", "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(app); !os.IsNotExist(err) {
		t.Fatal("bundle not removed")
	}
}

func TestTokenIsStableAcrossRunsAndPrivate(t *testing.T) {
	dir := t.TempDir()
	a, err := loadOrCreateToken(dir)
	if err != nil || len(a) < 32 {
		t.Fatalf("token: %q %v", a, err)
	}
	b, _ := loadOrCreateToken(dir)
	if a != b {
		t.Fatal("token changed between runs; bookmarks would break")
	}
	st, _ := os.Stat(filepath.Join(dir, "serve.token"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}
