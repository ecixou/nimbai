package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// A launcher for the app, so Nimbai is started like any other program: a
// Start menu and desktop shortcut on Windows, Nimbai.app in ~/Applications
// on macOS, a menu entry (and desktop icon) on Linux. Only files in the
// user's own folders are written; nothing needs an administrator.
//
// The first time the app is started from a permanent place it makes the
// launcher by itself (autoShortcut); `nimbai shortcut --remove` takes it away.

func runShortcut(args []string) int {
	fs := flag.NewFlagSet("shortcut", flag.ContinueOnError)
	desktop := fs.Bool("desktop", true, "also put the launcher on the desktop")
	remove := fs.Bool("remove", false, "remove the launcher instead")
	addr := fs.String("addr", "", "address to serve on (default: the built-in fixed port)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	paths, err := makeShortcut(*addr, *desktop, *remove)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}
	verb := "created"
	if *remove {
		verb = "removed"
	}
	for _, p := range paths {
		fmt.Printf("[+] %s %s\n", verb, p)
	}
	return exitOK
}

// thisProgram is the running binary, unless it is a temporary build that a
// launcher must not point at.
func thisProgram() (string, error) {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return "", fmt.Errorf("cannot find this program: %w", err)
	}
	if strings.Contains(exe, "go-build") || strings.HasPrefix(exe, os.TempDir()) {
		return "", errors.New("this looks like a temporary build; put the program somewhere permanent first and run `nimbai shortcut` from there")
	}
	return exe, nil
}

func makeShortcut(addr string, desktop, remove bool) ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	exe, err := thisProgram()
	if err != nil && !remove {
		return nil, err
	}
	switch runtime.GOOS {
	case "linux":
		return linuxShortcut(home, exe, addr, desktop, remove)
	case "darwin":
		return macShortcut(home, exe, addr, remove)
	case "windows":
		return windowsShortcut(exe, addr, desktop, remove)
	}
	return nil, fmt.Errorf("no launcher for %s; start it with `nimbai`", runtime.GOOS)
}

// inWSL: Linux under Windows. Its menu entries would land in the Windows
// Start menu under the distribution, which is not where anyone looks.
func inWSL() bool {
	if os.Getenv("WSL_DISTRO_NAME") != "" {
		return true
	}
	_, err := os.Stat("/proc/sys/fs/binfmt_misc/WSLInterop")
	return err == nil
}

// autoShortcut makes the launcher once, the first time the app starts on a
// machine with a desktop. A marker in base remembers that it was done (or
// tried), so a removed launcher stays removed.
func autoShortcut(base string) {
	marker := filepath.Join(base, "shortcut.done")
	if _, err := os.Stat(marker); err == nil {
		return
	}
	if runtime.GOOS == "linux" && (inWSL() || (os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "")) {
		return // a server, or WSL: no desktop of its own
	}
	if _, err := thisProgram(); err != nil {
		return
	}
	paths, err := makeShortcut("", true, false)
	_ = os.MkdirAll(base, 0o700)
	_ = os.WriteFile(marker, []byte("made by the first start; nimbai shortcut --remove takes the launcher away\n"), 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "note: could not make a launcher:", err)
		return
	}
	if len(paths) > 0 {
		fmt.Println("Made a Nimbai launcher (menu and desktop), so next time start it from there. `nimbai shortcut --remove` takes it away.")
	}
}

// ---- Linux ----------------------------------------------------------------------

// quoteExec quotes one argument for a freedesktop Exec line.
func quoteExec(s string) string {
	r := strings.NewReplacer(`\`, `\\\\`, `"`, `\"`, "`", "\\`", `$`, `\\$`)
	return `"` + r.Replace(s) + `"`
}

func desktopEntry(exe, addr, icon string) string {
	cmd := quoteExec(exe) + " serve"
	if addr != "" {
		cmd += " --addr " + quoteExec(addr)
	}
	return "[Desktop Entry]\nType=Application\nName=Nimbai\nComment=Read-only cloud audit and map: AWS and Google Cloud\n" +
		"Exec=" + cmd + "\nIcon=" + icon + "\nTerminal=true\nCategories=Utility;Development;\nStartupNotify=false\n"
}

func linuxShortcut(home, exe, addr string, desktop, remove bool) ([]string, error) {
	dataHome := os.Getenv("XDG_DATA_HOME")
	if dataHome == "" {
		dataHome = filepath.Join(home, ".local", "share")
	}
	apps := filepath.Join(dataHome, "applications")
	icons := filepath.Join(dataHome, "icons", "hicolor", "256x256", "apps")
	entry := filepath.Join(apps, "nimbai.desktop")
	icon := filepath.Join(icons, "nimbai.png")
	targets := []string{entry}
	if desktop {
		d := filepath.Join(home, "Desktop")
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			targets = append(targets, filepath.Join(d, "Nimbai.desktop"))
		}
	}
	if remove {
		var done []string
		old := filepath.Join(dataHome, "icons", "hicolor", "scalable", "apps", "nimbai.svg") // earlier versions
		for _, t := range append(targets, icon, old) {
			if err := os.Remove(t); err == nil {
				done = append(done, t)
			}
		}
		return done, nil
	}
	for _, d := range []string{apps, icons} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(icon, iconPNG(256), 0o644); err != nil {
		return nil, err
	}
	body := desktopEntry(exe, addr, icon)
	for _, t := range targets {
		if err := os.WriteFile(t, []byte(body), 0o755); err != nil {
			return nil, err
		}
	}
	return append(targets, icon), nil
}

// ---- macOS ----------------------------------------------------------------------

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// macShortcut makes ~/Applications/Nimbai.app: a small bundle whose program
// starts `nimbai serve` (which opens the browser, or the running app when it
// is already up). Its output goes to ~/.nimbai/serve.log.
func macShortcut(home, exe, addr string, remove bool) ([]string, error) {
	dir := filepath.Join(home, "Applications")
	app := filepath.Join(dir, "Nimbai.app")
	old := filepath.Join(dir, "Nimbai.command") // earlier versions
	if remove {
		var done []string
		for _, p := range []string{app, old} {
			if _, err := os.Stat(p); err == nil && os.RemoveAll(p) == nil {
				done = append(done, p)
			}
		}
		return done, nil
	}
	cmd := "exec " + shQuote(exe) + " serve"
	if addr != "" {
		cmd += " --addr " + shQuote(addr)
	}
	files := map[string]struct {
		body []byte
		mode os.FileMode
	}{
		"Contents/Info.plist":            {[]byte(macPlist), 0o644},
		"Contents/MacOS/nimbai-launch":   {[]byte("#!/bin/bash\nmkdir -p \"$HOME/.nimbai\"\n" + cmd + " >>\"$HOME/.nimbai/serve.log\" 2>&1\n"), 0o755},
		"Contents/Resources/nimbai.icns": {iconICNS(), 0o644},
	}
	for rel, f := range files {
		p := filepath.Join(app, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, f.body, f.mode); err != nil {
			return nil, err
		}
	}
	_ = os.Remove(old)
	return []string{app}, nil
}

const macPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Nimbai</string>
<key>CFBundleDisplayName</key><string>Nimbai</string>
<key>CFBundleIdentifier</key><string>ee.ecix.nimbai</string>
<key>CFBundleExecutable</key><string>nimbai-launch</string>
<key>CFBundleIconFile</key><string>nimbai</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>LSMinimumSystemVersion</key><string>11.0</string>
</dict></plist>
`

// ---- Windows --------------------------------------------------------------------

// psQuote quotes a string for PowerShell (single quotes, doubled inside).
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// windowsShortcutScript makes (or removes) Nimbai.lnk in the Start menu and,
// if asked, on the desktop, through the shell's own COM object. The window
// starts minimised: it is the app's console, and closing it stops Nimbai.
func windowsShortcutScript(exe, ico, addr string, desktop, remove bool) string {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference='Stop'\n")
	b.WriteString("$paths=@([IO.Path]::Combine([Environment]::GetFolderPath('Programs'),'Nimbai.lnk'))\n")
	if desktop {
		b.WriteString("$paths+=[IO.Path]::Combine([Environment]::GetFolderPath('Desktop'),'Nimbai.lnk')\n")
	}
	if remove {
		b.WriteString("foreach($p in $paths){ if(Test-Path -LiteralPath $p){ Remove-Item -LiteralPath $p; $p } }\n")
		return b.String()
	}
	args := "serve"
	if addr != "" {
		args += " --addr " + addr
	}
	b.WriteString("$sh=New-Object -ComObject WScript.Shell\n")
	b.WriteString("foreach($p in $paths){\n")
	b.WriteString(" $l=$sh.CreateShortcut($p)\n")
	b.WriteString(" $l.TargetPath=" + psQuote(exe) + "\n")
	b.WriteString(" $l.Arguments=" + psQuote(args) + "\n")
	b.WriteString(" $l.WorkingDirectory=" + psQuote(filepath.Dir(exe)) + "\n")
	b.WriteString(" $l.IconLocation=" + psQuote(ico+",0") + "\n")
	b.WriteString(" $l.Description='Nimbai: read-only cloud audit and map'\n")
	b.WriteString(" $l.WindowStyle=7\n")
	b.WriteString(" $l.Save(); $p\n}\n")
	return b.String()
}

func windowsShortcut(exe, addr string, desktop, remove bool) ([]string, error) {
	dir := os.Getenv("LOCALAPPDATA")
	if dir == "" {
		return nil, errors.New("LOCALAPPDATA is not set")
	}
	ico := filepath.Join(dir, "Nimbai", "nimbai.ico")
	if !remove {
		if err := os.MkdirAll(filepath.Dir(ico), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(ico, iconICO(), 0o644); err != nil {
			return nil, err
		}
	}
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-Command", windowsShortcutScript(exe, ico, addr, desktop, remove)).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("making the shortcut: %v: %s", err, strings.TrimSpace(string(out)))
	}
	var paths []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			paths = append(paths, l)
		}
	}
	if remove {
		if os.Remove(ico) == nil {
			paths = append(paths, ico)
		}
	} else {
		paths = append(paths, ico)
	}
	return paths, nil
}
