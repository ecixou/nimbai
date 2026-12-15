package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"nimbai/internal/gcp"
	"nimbai/internal/history"
)

const connectGCPUsage = `nimbai connect gcp: Google Cloud projects

  nimbai connect gcp NAME --project ID [--as SA_EMAIL] [--credentials FILE]
      test the access and save it under NAME; then: nimbai scan --gcp NAME
  nimbai connect gcp --list
  nimbai connect gcp NAME --remove

The login is your gcloud application-default login (gcloud auth
application-default login) or a credentials file. With --as, Nimbai acts as
that service account (it should have viewer roles only); no key is made.
`

func gcpHome(home string) (string, error) {
	if home != "" {
		return home, nil
	}
	return history.DefaultBase()
}

func runConnectGCP(args []string) int {
	name := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("connect gcp", flag.ContinueOnError)
	home := fs.String("home", "", "data directory (default ~/.nimbai)")
	project := fs.String("project", "", "project ID")
	as := fs.String("as", "", "service account to act as (e.g. nimbai-reader@PROJECT.iam.gserviceaccount.com)")
	creds := fs.String("credentials", "", "credentials JSON (default: gcloud application-default login)")
	list := fs.Bool("list", false, "list saved Google Cloud connections")
	remove := fs.Bool("remove", false, "forget the connection NAME")
	fs.Usage = func() { fmt.Fprint(os.Stderr, connectGCPUsage) }
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	dir, err := gcpHome(*home)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}
	st := gcp.NewConnections(dir)
	switch {
	case *list:
		cs, err := st.List()
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitError
		}
		if len(cs) == 0 {
			fmt.Println("no Google Cloud connections yet")
		}
		for _, c := range cs {
			as := c.ActAs
			if as == "" {
				as = "(your own login)"
			}
			fmt.Printf("%-16s %-28s %s\n", c.Name, c.Project, as)
		}
		return exitOK
	case name == "":
		fmt.Fprint(os.Stderr, connectGCPUsage)
		return exitUsage
	case *remove:
		if err := (gcpApp{base: dir}).Remove(name); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitError
		}
		fmt.Println("removed", name)
		return exitOK
	}
	c := gcp.Connection{Name: name, Project: *project, ActAs: *as, Credentials: *creds}
	if old, ok, _ := st.Find(name); ok && c.Project == "" {
		// re-test a saved connection: nimbai connect gcp NAME
		c = old
	}
	if c.Project == "" {
		fmt.Fprintln(os.Stderr, "error: --project is needed")
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	info, err := testGCP(ctx, dir, c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}
	c.ProjectNumber, c.ProjectName = info.Number, info.Name
	if err := st.Save(c); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}
	fmt.Printf("%s works: project %s (%s, number %s)\nscan it: nimbai scan --gcp %s\n", name, info.ID, info.Name, info.Number, name)
	return exitOK
}

// testGCP logs in, acts as the account if one is set, and reads the project.
func testGCP(ctx context.Context, base string, c gcp.Connection) (gcp.ProjectInfo, error) {
	b, err := gcpCredentials(base, c.Credentials)
	if err != nil {
		return gcp.ProjectInfo{}, err
	}
	return testGCPWith(ctx, b, c)
}

// testGCPWith tests with a login in hand, before anything is stored.
func testGCPWith(ctx context.Context, creds []byte, c gcp.Connection) (gcp.ProjectInfo, error) {
	cl, err := gcpClientFrom(creds, c.ActAs, c.Project, gcp.NewAPILog(nil, c.Project))
	if err != nil {
		return gcp.ProjectInfo{}, err
	}
	if err := cl.Check(ctx); err != nil {
		return gcp.ProjectInfo{}, err
	}
	info, err := cl.Project(ctx, c.Project)
	if err != nil {
		return gcp.ProjectInfo{}, fmt.Errorf("reading project %s: %s", c.Project, gcp.Describe(err, c.Project))
	}
	return info, nil
}
