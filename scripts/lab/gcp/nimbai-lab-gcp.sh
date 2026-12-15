#!/bin/bash
# Nimbai lab for Google Cloud. Run in Cloud Shell of the lab project.
#
#   bash nimbai-lab-gcp.sh up     # reader account + a few things to find
#   bash nimbai-lab-gcp.sh down   # removes the lab resources (the reader stays)
#   bash nimbai-lab-gcp.sh forget # also removes the reader account
#   bash nimbai-lab-gcp.sh break  # Ops Agent on the VM + its disk filled to ~96%
#   bash nimbai-lab-gcp.sh fix    # frees the disk again (the agent stays)
#
# What "up" makes, and what Nimbai should say about it:
#   nimbai-reader        service account with read-only roles; you may act as
#                        it (Token Creator), no key is ever made
#   nimbai-lab-web       e2-micro in us-central1 (free tier), default service
#                        account with full API access  -> a finding
#   nimbai-lab-spare     10 GB disk attached to nothing  -> waste
#   nimbai-lab-ip        static external IP, unused      -> waste, ~7.3 USD/month
#   gs://PROJECT-nimbai-lab  a bucket without labels     -> not from code
#   the default network with default-allow-ssh from 0.0.0.0/0 -> a finding
set -eu
P=$(gcloud config get-value project 2>/dev/null)
[ -n "$P" ] || { echo "no project: gcloud config set project PROJECT_ID"; exit 1; }
ZONE=us-central1-a
REGION=us-central1
SA=nimbai-reader@$P.iam.gserviceaccount.com
ME=$(gcloud config get-value account 2>/dev/null)

up() {
  echo "== project $P, you are $ME"
  gcloud services enable compute.googleapis.com cloudasset.googleapis.com iamcredentials.googleapis.com \
    cloudresourcemanager.googleapis.com monitoring.googleapis.com recommender.googleapis.com iam.googleapis.com \
    servicehealth.googleapis.com
  gcloud iam service-accounts describe "$SA" >/dev/null 2>&1 ||
    gcloud iam service-accounts create nimbai-reader --display-name "Nimbai (read-only)"
  for r in roles/cloudasset.viewer roles/compute.viewer roles/iam.securityReviewer roles/monitoring.viewer \
           roles/browser roles/serviceusage.serviceUsageConsumer roles/recommender.computeViewer \
           roles/cloudsql.viewer roles/container.clusterViewer roles/servicehealth.viewer; do
    gcloud projects add-iam-policy-binding "$P" --member "serviceAccount:$SA" --role "$r" --condition None -q >/dev/null
  done
  gcloud iam service-accounts add-iam-policy-binding "$SA" --member "user:$ME" \
    --role roles/iam.serviceAccountTokenCreator -q >/dev/null
  echo "reader: $SA"

  gcloud compute instances describe nimbai-lab-web --zone $ZONE >/dev/null 2>&1 ||
    gcloud compute instances create nimbai-lab-web --zone $ZONE --machine-type e2-micro \
      --image-family debian-12 --image-project debian-cloud --boot-disk-size 10GB --boot-disk-type pd-standard \
      --scopes cloud-platform
  gcloud compute disks describe nimbai-lab-spare --zone $ZONE >/dev/null 2>&1 ||
    gcloud compute disks create nimbai-lab-spare --zone $ZONE --size 10GB --type pd-standard
  gcloud compute addresses describe nimbai-lab-ip --region $REGION >/dev/null 2>&1 ||
    gcloud compute addresses create nimbai-lab-ip --region $REGION
  gcloud storage buckets describe "gs://$P-nimbai-lab" >/dev/null 2>&1 ||
    gcloud storage buckets create "gs://$P-nimbai-lab" --location $REGION --uniform-bucket-level-access
  echo
  echo "done. On your machine:"
  echo "  nimbai scan --gcp $P --gcp-as $SA"
}

down() {
  gcloud compute instances delete nimbai-lab-web --zone $ZONE -q 2>/dev/null || true
  gcloud compute disks delete nimbai-lab-spare --zone $ZONE -q 2>/dev/null || true
  gcloud compute addresses delete nimbai-lab-ip --region $REGION -q 2>/dev/null || true
  gcloud storage rm -r "gs://$P-nimbai-lab" -q 2>/dev/null || true
  echo "== left (should be empty):"
  gcloud compute instances list --format 'value(name)'
  gcloud compute disks list --format 'value(name)'
  gcloud compute addresses list --format 'value(name)'
}

forget() {
  down
  gcloud iam service-accounts delete "$SA" -q 2>/dev/null || true
  echo "reader removed"
}

vm() { gcloud compute ssh nimbai-lab-web --zone $ZONE -q --command "$1"; }

# break: the Ops Agent (once) and a disk filled to ~96%, for the monitor to find.
brk() {
  vm 'command -v google_cloud_ops_agent_engine >/dev/null || systemctl is-active -q google-cloud-ops-agent ||
      { curl -sSO https://dl.google.com/cloudagents/add-google-cloud-ops-agent-repo.sh && sudo bash add-google-cloud-ops-agent-repo.sh --also-install; }
    set -- $(df -B1 --output=size,used / | tail -1)
    fill=$(( $1 * 96 / 100 - $2 ))
    [ $fill -gt 0 ] && sudo fallocate -l $fill /var/tmp/nimbai-lab-fill
    df -h /'
  echo "broken: / at ~96%. The monitor should show it within ~10 minutes (agent metrics come every minute, 5-minute means)."
}

fix() {
  vm 'sudo rm -f /var/tmp/nimbai-lab-fill; df -h /'
  echo "fixed"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  forget) forget ;;
  break) brk ;;
  fix) fix ;;
  *) sed -n 2,22p "$0"; exit 1 ;;
esac
