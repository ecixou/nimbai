package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"nimbai/internal/app"
	awsDiscovery "nimbai/internal/aws"
	"nimbai/internal/awsauth"
	"nimbai/internal/demo"
	"nimbai/internal/history"
	"nimbai/internal/settings"
	"nimbai/internal/watch"
)

// runServe starts the local web application. It listens on loopback only and
// prints a one-time address; the browser exchanges the token for a cookie.
func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", defaultServeAddr, "loopback address to listen on (port 0 = pick a free one)")
	home := fs.String("home", "", "data directory (default ~/.nimbai)")
	noOpen := fs.Bool("no-open", false, "do not try to open the browser")
	apiLog := fs.String("api-log", "", "write every AWS call the monitor makes (JSON lines) to this file")
	monitor := fs.String("monitor", "", "start the Problem Monitor for this profile right away")
	demoLive := fs.Bool("demo-live", false, "feed the Problem Monitor screen with scripted example problems (no AWS)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	base := *home
	if base == "" {
		b, err := history.DefaultBase()
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitError
		}
		base = b
	}
	token, err := loadOrCreateToken(base)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}
	ln, err := app.Listen(*addr)
	if err != nil {
		if strings.Contains(err.Error(), "address already in use") {
			// started twice, from a shortcut for example: show the one that runs
			if isNimbai(*addr) {
				link := fmt.Sprintf("http://%s/?t=%s", *addr, token)
				if !*noOpen && openBrowser(link) {
					fmt.Printf("Nimbai is already running at http://%s/ and is open in your browser.\n", *addr)
				} else {
					fmt.Printf("Nimbai is already running. Open this link once in the browser:\n  %s\n", link)
				}
				return exitOK
			}
			fmt.Fprintf(os.Stderr, "error: another program uses %s; start Nimbai on another port with --addr 127.0.0.1:PORT\n", *addr)
			return exitError
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		if strings.Contains(err.Error(), "only loopback") {
			fmt.Fprint(os.Stderr, serverHint)
		}
		return exitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var live app.LiveSource
	if *demoLive {
		r := demoMonitor()
		go r.Run(ctx)
		live = r
	}
	conns := useConnections(base)
	srv, err := app.New(app.Config{
		Live:  live,
		Token: token,
		Base:  base, Store: settings.NewStore(base), Version: version,
		Connections: conns,
		GCP:         gcpApp{base: base},
		Hooks: app.Hooks{
			Profiles: allProfiles(conns), CLIProfiles: awsDiscovery.ListProfiles,
			Scan: scanHook(base), StartMonitor: monitorHook(base, *apiLog), RoleTemplate: roleTemplateHook,
			QuickStartAWS: quickStartAWS,
			TestAccess: func(ctx context.Context, name string) (string, string, error) {
				return awsDiscovery.NewDiscoveryClient(name, 1).CallerIdentity(ctx)
			},
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}
	srv.RestoreMonitors(ctx)
	go srv.RunAlerts(ctx, 30*time.Second) // the monitors' problems to the webhook
	if *monitor != "" {
		// "gcp:NAME" is a Google Cloud connection; anything else an AWS profile
		spec := app.MonitorSpec{Kind: "aws", Name: *monitor}
		if name, ok := strings.CutPrefix(*monitor, "gcp:"); ok {
			spec = app.MonitorSpec{Kind: "gcp", Name: name}
		}
		if err := srv.Watch(ctx, spec); err != nil {
			// serve anyway: the tab shows the reason and can be retried
			fmt.Fprintln(os.Stderr, "warning:", err)
		}
	}
	if *home == "" && *addr == defaultServeAddr {
		autoShortcut(base) // the first start makes the menu and desktop launcher
	}
	link := fmt.Sprintf("http://%s/?t=%s", ln.Addr(), srv.Token())
	_ = os.WriteFile(filepath.Join(base, "serve.addr"), []byte(ln.Addr().String()+"\n"), 0o600)
	fmt.Printf("Nimbai %s is running at http://%s/\n", version, ln.Addr())
	if !*noOpen && openBrowser(link) {
		fmt.Println("It is open in your browser. Another browser on this machine: nimbai open")
	} else {
		// no browser here (a server over SSH, for example): the link lets one in
		fmt.Println("Open this link once in a browser on this machine; it then remembers you:")
		fmt.Println("  " + link)
	}
	fmt.Println("Ctrl+C stops it.")
	if err := srv.Serve(ctx, ln); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}
	return exitOK
}

// defaultServeAddr is fixed so that a bookmark or a shortcut keeps working.
const defaultServeAddr = "127.0.0.1:8765"

// loadOrCreateToken keeps the access token between runs in a private file, so
// a bookmarked address and the browser's cookie stay valid. The file is as
// sensitive as the secrets next to it and has the same mode.
func loadOrCreateToken(base string) (string, error) {
	path := filepath.Join(base, "serve.token")
	if b, err := os.ReadFile(path); err == nil {
		if t := strings.TrimSpace(string(b)); len(t) >= 32 {
			return t, nil
		}
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	t := hex.EncodeToString(buf)
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(t+"\n"), 0o600); err != nil {
		return "", err
	}
	return t, nil
}

// demoMonitor wires the Problem Monitor to the example scan and a scripted
// source of problems.
func demoMonitor() *watch.Runner {
	res := demo.Scan(time.Now())
	return &watch.Runner{
		Collectors: []watch.Collector{&watch.Demo{Start: time.Now()}},
		Tracker:    watch.NewTracker(1, 1),
		Graph:      watch.NewGraph(res),
		Budget:     watch.NewBudget(0.5),
		Interval:   3 * time.Second,
		Account:    demo.Account,
		Profile:    "northwind-prod (example)",
		Demo:       true,
	}
}

func scanHook(base string) func(context.Context, app.ScanRequest, string, func(string)) (string, error) {
	return func(ctx context.Context, r app.ScanRequest, contextFile string, progress func(string)) (string, error) {
		f := newScanFlags()
		f.profile, f.regions, f.services = r.Profile, r.Regions, r.Services
		f.tfstate, f.prowler, f.ssoLogin, f.hostChecks = r.TFState, r.Prowler, r.SSOLogin, r.HostChecks
		f.contextPath = contextFile
		f.historyDir = base
		f.htmlOut, f.jsonOut = "", ""
		f.progress = progress
		var err error
		if r.Cloud == "gcp" {
			f.profile, f.gcpProject = "", r.Profile // a saved Google Cloud connection
			_, _, err = scanGCP(ctx, f)
		} else {
			_, _, err = scanProfile(ctx, f, r.Profile, false)
		}
		if err != nil {
			return "", err
		}
		if f.savedAs == "" {
			return "", fmt.Errorf("the scan finished but was not saved")
		}
		return f.savedAs, nil
	}
}

// allProfiles lists the AWS CLI profiles and the connections together: both
// can be scanned and watched by name.
func allProfiles(conns *awsauth.Manager) func() ([]string, error) {
	return func() ([]string, error) {
		ps, perr := awsDiscovery.ListProfiles()
		cs, err := conns.List()
		if err != nil {
			return ps, err
		}
		for _, c := range cs {
			if !slices.Contains(ps, c.Name) {
				ps = append(ps, c.Name)
			}
		}
		sort.Strings(ps)
		if len(ps) > 0 {
			return ps, nil // no ~/.aws/config is fine when there are connections
		}
		return ps, perr
	}
}

func roleTemplateHook(ctx context.Context, q app.TemplateRequest) (app.TemplateResult, error) {
	trusted := q.TrustedAccount
	if trusted == "" {
		acct, err := awsDiscovery.NewDiscoveryClient(q.Source, 1).AccountID(ctx)
		if err != nil {
			return app.TemplateResult{}, fmt.Errorf("cannot tell which account Nimbai runs from; enter it: %w", err)
		}
		trusted = acct
	}
	ext := q.ExternalID
	if ext == "" {
		ext = awsauth.NewExternalID()
	}
	pol, _, err := policyDoc("", "", true, q.Watch)
	if err != nil {
		return app.TemplateResult{}, err
	}
	tpl, err := awsauth.RoleTemplate(trusted, ext, pol)
	if err != nil {
		return app.TemplateResult{}, err
	}
	if q.HostChecks {
		if tpl, err = awsauth.AddHostChecks(tpl, awsDiscovery.HostChecksDocument, awsDiscovery.HostChecksDocumentContent()); err != nil {
			return app.TemplateResult{}, err
		}
	}
	res := app.TemplateResult{Template: string(tpl), TrustedAccount: trusted, ExternalID: ext}
	_, n, _ := policyDoc("", "", true, q.Watch)
	res.CloudShell, err = awsauth.CloudShellScript(awsauth.CloudShellOptions{Template: tpl, ExternalID: ext, TrustedAccount: trusted, Actions: n, HostChecks: q.HostChecks})
	return res, err
}

// openBrowser opens url in the desktop's browser and says whether it could.
// Under WSL that is the Windows browser; on a machine without a desktop
// (a server reached over SSH) there is none.
func openBrowser(url string) bool {
	var cmd *exec.Cmd
	switch {
	case runtime.GOOS == "darwin":
		cmd = exec.Command("open", url)
	case runtime.GOOS == "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case isWSL():
		// Windows' own URL handler opens the default browser. explorer.exe
		// took a link with a query string for a path and opened a folder
		// window; cmd.exe start would read & and ^ in a URL.
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url)
	case os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "":
		cmd = exec.Command("xdg-open", url)
	default:
		return false
	}
	if err := cmd.Start(); err != nil {
		return false
	}
	go func() { _ = cmd.Wait() }()
	return true
}

func isWSL() bool {
	if os.Getenv("WSL_DISTRO_NAME") != "" {
		return true
	}
	b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return strings.Contains(strings.ToLower(string(b)), "microsoft")
}

// isNimbai tells whether what answers at addr is Nimbai, so that a second
// start opens it instead of failing, and never opens someone else's program.
func isNimbai(addr string) bool {
	c := http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	return resp.StatusCode == 200 && strings.HasPrefix(string(b), "nimbai")
}

const serverHint = `Nimbai has no login of its own yet, so it only listens on the machine it runs on.
To use it on a server from your computer, tunnel the port over SSH:
  ssh -L 8765:127.0.0.1:8765 you@server      then, on the server:  nimbai serve
and open http://127.0.0.1:8765/ on your computer (nimbai open --print on the server gives the first link).
`

// runOpen opens the running Nimbai in the browser, letting this browser in.
func runOpen(args []string) int {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	home := fs.String("home", "", "data directory (default ~/.nimbai)")
	printOnly := fs.Bool("print", false, "only print the link (for a browser on another machine through an SSH tunnel)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	base := *home
	if base == "" {
		b, err := history.DefaultBase()
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitError
		}
		base = b
	}
	addr := defaultServeAddr
	if b, err := os.ReadFile(filepath.Join(base, "serve.addr")); err == nil && strings.TrimSpace(string(b)) != "" {
		addr = strings.TrimSpace(string(b))
	}
	if !isNimbai(addr) {
		fmt.Fprintln(os.Stderr, "Nimbai is not running. Start it with: nimbai")
		return exitError
	}
	tok, err := os.ReadFile(filepath.Join(base, "serve.token"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}
	link := fmt.Sprintf("http://%s/?t=%s", addr, strings.TrimSpace(string(tok)))
	if *printOnly || !openBrowser(link) {
		fmt.Println(link)
	}
	return exitOK
}
