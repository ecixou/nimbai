package gcp

import (
	"encoding/json"
	"regexp"
	"strings"
)

// The Cloud Shell block that gives Nimbai read-only access to a project. It
// turns on the APIs Nimbai reads and makes the service account nimbai-reader
// with viewer roles only. Then either the person running it may act as that
// account (no key: Nimbai uses their gcloud login), or, for the Quick start,
// a key is made and printed inside one line to paste into Nimbai.

// ReaderAPIs are the services the scan and the monitor read.
var ReaderAPIs = []string{
	"compute.googleapis.com", "cloudasset.googleapis.com", "iamcredentials.googleapis.com",
	"cloudresourcemanager.googleapis.com", "monitoring.googleapis.com", "recommender.googleapis.com",
	"iam.googleapis.com", "servicehealth.googleapis.com",
}

// ReaderRoles are the viewer roles nimbai-reader gets on the project.
var ReaderRoles = []string{
	"cloudasset.viewer", "compute.viewer", "iam.securityReviewer", "monitoring.viewer", "browser",
	"serviceusage.serviceUsageConsumer", "recommender.computeViewer", "cloudsql.viewer",
	"container.clusterViewer", "servicehealth.viewer",
}

// ReaderAccount is the service account the block makes.
const ReaderAccount = "nimbai-reader"

// CodePrefix starts the Quick start line.
const CodePrefix = "nimbai:gcp:"

// QuickCode is what that line holds: the project and the key file.
type QuickCode struct {
	Project string          `json:"project"`
	Key     json.RawMessage `json:"key"`
}

var projectID = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

// SetupScript is the block for Cloud Shell. An empty or odd project means
// the project Cloud Shell is set to. withKey makes the Quick start variant.
func SetupScript(project string, withKey bool) string {
	if !projectID.MatchString(project) {
		project = ""
	}
	var b strings.Builder
	w := func(s string) { b.WriteString(s + "\n") }
	w("cat > nimbai-access.sh <<'NIMBAI_SCRIPT'")
	w("#!/bin/bash")
	w("# Nimbai read-only access to one Google Cloud project. It turns on the APIs")
	w("# Nimbai reads and makes the service account " + ReaderAccount + " with viewer roles only.")
	if withKey {
		w("# It makes a key for that account and prints it inside one line for Nimbai;")
		w("# each run makes a new key and deletes the older ones.")
	} else {
		w("# You may then act as that account, so Nimbai needs no key: it uses your")
		w("# gcloud login. Nothing else is created or changed.")
	}
	w("# Running it again changes nothing else.")
	w("set -euo pipefail")
	w(`P="${1:-$(gcloud config get-value project 2>/dev/null)}"`)
	w(`if [ -z "$P" ]; then echo "Which project? Run: gcloud config set project PROJECT_ID, then paste the block again."; exit 1; fi`)
	w(`SA=` + ReaderAccount + `@$P.iam.gserviceaccount.com`)
	w(`echo "Project $P"`)
	w(`echo "== APIs (a minute the first time)"`)
	w(`gcloud services enable ` + strings.Join(ReaderAPIs, " ") + ` --project "$P"`)
	w(`echo "== service account ` + ReaderAccount + `"`)
	w(`if ! gcloud iam service-accounts describe "$SA" --project "$P" >/dev/null 2>&1; then`)
	w(`  gcloud iam service-accounts create ` + ReaderAccount + ` --display-name "Nimbai (read-only)" --project "$P"`)
	w(`  sleep 10 # a new account takes a moment to be seen everywhere`)
	w(`fi`)
	w(`for r in ` + strings.Join(ReaderRoles, " ") + `; do`)
	w(`  gcloud projects add-iam-policy-binding "$P" --member "serviceAccount:$SA" --role "roles/$r" --condition None -q >/dev/null`)
	w(`done`)
	if !withKey {
		w(`gcloud iam service-accounts add-iam-policy-binding "$SA" --member "user:$(gcloud config get-value account)" \`)
		w(`  --role roles/iam.serviceAccountTokenCreator --project "$P" -q >/dev/null`)
		w(`echo`)
		w(`echo "Done. In Nimbai: project $P, act as $SA"`)
	} else {
		w(`echo "== key"`)
		w(`for K in $(gcloud iam service-accounts keys list --iam-account "$SA" --project "$P" --managed-by user --format 'value(name.basename())'); do`)
		w(`  gcloud iam service-accounts keys delete "$K" --iam-account "$SA" --project "$P" -q`)
		w(`done`)
		w(`KF=$(mktemp)`)
		w(`ok=""`)
		w(`for i in 1 2 3 4 5; do`)
		w(`  if gcloud iam service-accounts keys create "$KF" --iam-account "$SA" --project "$P" -q 2>"$KF.err"; then ok=1; break; fi`)
		w(`  grep -q disableServiceAccountKeyCreation "$KF.err" && break`)
		w(`  sleep 5`)
		w(`done`)
		w(`if [ -z "$ok" ]; then`)
		w(`  cat "$KF.err"; rm -f "$KF" "$KF.err"`)
		w(`  echo`)
		w(`  echo "No key could be made (an organisation policy may forbid keys). Use the other way in Nimbai:"`)
		w(`  echo "Setup, Google Cloud, Your gcloud login."`)
		w(`  exit 1`)
		w(`fi`)
		w(`CODE=$(printf '{"project":"%s","key":%s}' "$P" "$(cat "$KF")" | base64 -w0)`)
		w(`rm -f "$KF" "$KF.err"`)
		w(`cat <<OUT`)
		w("")
		w("================ done ================")
		w("Copy the line below into Nimbai (Setup, Quick start). It holds a key that can")
		w("only read this project. Paste it nowhere else.")
		w("")
		w(CodePrefix + "$CODE")
		w("")
		w("To remove everything later, paste this here:")
		w("  gcloud iam service-accounts delete $SA --project $P -q")
		w("======================================")
		w("OUT")
	}
	w("NIMBAI_SCRIPT")
	w("bash nimbai-access.sh " + project)
	return b.String()
}
