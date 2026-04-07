#!/bin/bash
set -euo pipefail

# Audits your Google Cloud projects for common security issues.
# Requires: gcloud CLI, authenticated via `gcloud auth login`
#
# Usage:
#   ./audit-gcp.sh                          # audits all projects
#   ./audit-gcp.sh my-project-id            # audits a specific project

GCLOUD=${GCLOUD_CLI:-gcloud}

echo "=== Google Cloud Security Audit ==="
echo ""

ACCOUNT=$($GCLOUD auth list --filter="status:ACTIVE" --format="value(account)" 2>/dev/null) || {
  echo "ERROR: Not authenticated. Run 'gcloud auth login' first."
  exit 1
}
echo "Authenticated as: $ACCOUNT"
echo ""

if [[ $# -gt 0 ]]; then
  PROJECTS=("$@")
else
  mapfile -t PROJECTS < <($GCLOUD projects list --format="value(projectId)" 2>/dev/null)
fi

if [[ ${#PROJECTS[@]} -eq 0 ]]; then
  echo "ERROR: No projects found. You may not have any GCP projects, or lack"
  echo "  resourcemanager.projects.list permission."
  exit 1
fi

echo "Projects: ${PROJECTS[*]}"
echo ""

for PROJECT in "${PROJECTS[@]}"; do
  echo "========================================"
  echo "Project: $PROJECT"
  echo "========================================"

  # Helper: check if an API is enabled
  ENABLED_APIS=$($GCLOUD services list --project="$PROJECT" --format="value(config.name)" 2>/dev/null || true)
  api_enabled() { echo "$ENABLED_APIS" | grep -q "^${1}$"; }

  # ---------- Billing ----------
  echo ""
  echo "=== Billing ==="
  BILLING=$($GCLOUD billing projects describe "$PROJECT" --format=json 2>/dev/null || echo "{}")
  BILLING_ENABLED=$(echo "$BILLING" | python3 -c "import sys,json; print(json.load(sys.stdin).get('billingEnabled', False))" 2>/dev/null)
  if [[ "$BILLING_ENABLED" == "True" ]]; then
    BILLING_ACCOUNT=$(echo "$BILLING" | python3 -c "import sys,json; print(json.load(sys.stdin).get('billingAccountName','unknown'))" 2>/dev/null)
    echo "  Billing is ENABLED (account: $BILLING_ACCOUNT)."
    echo "  Review budgets and alerts at: https://console.cloud.google.com/billing"
  else
    echo "  Billing is disabled. No cost risk."
  fi

  # ---------- IAM ----------
  echo ""
  echo "=== IAM Policy ==="
  POLICY=$($GCLOUD projects get-iam-policy "$PROJECT" --format=json 2>/dev/null || echo '{"bindings":[]}')

  # Check for public access
  PUBLIC_BINDINGS=$(echo "$POLICY" | python3 -c "
import sys, json
policy = json.load(sys.stdin)
found = False
for binding in policy.get('bindings', []):
    for member in binding.get('members', []):
        if member in ('allUsers', 'allAuthenticatedUsers'):
            print(f'  CRITICAL: {binding[\"role\"]} granted to {member}')
            found = True
if not found:
    print('  OK: No public (allUsers/allAuthenticatedUsers) bindings.')
" 2>/dev/null)
  echo "$PUBLIC_BINDINGS"

  # Check for overly broad roles on service accounts
  echo "$POLICY" | python3 -c "
import sys, json
policy = json.load(sys.stdin)
broad_roles = {'roles/owner', 'roles/editor', 'roles/viewer'}
for binding in policy.get('bindings', []):
    role = binding['role']
    if role in broad_roles:
        for member in binding.get('members', []):
            if member.startswith('serviceAccount:') and not member.endswith('.gserviceaccount.com'):
                continue  # skip GCP-managed agents
            if member.startswith('serviceAccount:') and role in ('roles/owner', 'roles/editor'):
                sa = member.split(':',1)[1]
                print(f'  WARNING: Service account {sa} has {role}. Scope down to specific roles.')
" 2>/dev/null

  # Print all bindings
  echo ""
  echo "  All bindings:"
  echo "$POLICY" | python3 -c "
import sys, json
policy = json.load(sys.stdin)
for binding in policy.get('bindings', []):
    role = binding['role']
    for member in binding.get('members', []):
        print(f'    {role:55s} {member}')
" 2>/dev/null || echo "    (could not parse)"

  # ---------- Service Accounts ----------
  echo ""
  echo "=== Service Accounts ==="
  SA_LIST=$($GCLOUD iam service-accounts list --project="$PROJECT" --format="value(email)" 2>/dev/null || true)
  if [[ -z "$SA_LIST" ]]; then
    echo "  None."
  else
    for SA in $SA_LIST; do
      DISABLED=$($GCLOUD iam service-accounts describe "$SA" --project="$PROJECT" --format="value(disabled)" 2>/dev/null || echo "unknown")
      echo "  $SA (disabled: $DISABLED)"

      KEYS=$($GCLOUD iam service-accounts keys list --iam-account="$SA" --project="$PROJECT" \
        --format="json" 2>/dev/null || echo "[]")

      echo "$KEYS" | python3 -c "
import sys, json
keys = json.load(sys.stdin)
user_keys = [k for k in keys if k.get('keyType') == 'USER_MANAGED']
system_keys = [k for k in keys if k.get('keyType') == 'SYSTEM_MANAGED']
if user_keys:
    for k in user_keys:
        key_id = k['name'].split('/')[-1]
        expires = k.get('validBeforeTime', 'unknown')
        if '9999' in expires:
            print(f'    WARNING: User-managed key {key_id[:12]}... (NEVER EXPIRES)')
        else:
            print(f'    User-managed key {key_id[:12]}... (expires {expires})')
else:
    print(f'    Keys: {len(system_keys)} system-managed only.')
" 2>/dev/null
    done
  fi

  # ---------- Enabled APIs ----------
  echo ""
  echo "=== Enabled APIs ==="
  API_COUNT=$(echo "$ENABLED_APIS" | grep -c . || echo "0")
  echo "  $API_COUNT APIs enabled."

  # Flag compute APIs that might cost money
  for api in compute.googleapis.com container.googleapis.com sqladmin.googleapis.com; do
    if api_enabled "$api"; then
      echo "  WARNING: $api is enabled — check for running resources."
    fi
  done

  # ---------- Compute ----------
  echo ""
  echo "=== Compute Engine ==="
  if api_enabled "compute.googleapis.com"; then
    INSTANCES=$($GCLOUD compute instances list --project="$PROJECT" --format="table(name,zone,machineType.basename(),status,networkInterfaces[0].accessConfigs[0].natIP)" 2>/dev/null)
    if echo "$INSTANCES" | grep -q "RUNNING"; then
      echo "  WARNING: Running instances found:"
      echo "$INSTANCES" | sed 's/^/    /'
    else
      echo "  No running instances."
    fi

    # Firewall rules — check for 0.0.0.0/0
    echo ""
    echo "=== Firewall Rules ==="
    $GCLOUD compute firewall-rules list --project="$PROJECT" --format=json 2>/dev/null | python3 -c "
import sys, json
rules = json.load(sys.stdin)
found = False
for r in rules:
    sources = r.get('sourceRanges', [])
    if '0.0.0.0/0' in sources:
        allowed = ', '.join(f\"{a['IPProtocol']}:{','.join(a.get('ports',[]))}\" for a in r.get('allowed',[]))
        print(f'  WARNING: {r[\"name\"]} allows {allowed} from 0.0.0.0/0')
        found = True
if not found:
    print('  OK: No overly permissive firewall rules.')
" 2>/dev/null || echo "  (could not check)"
  else
    echo "  Compute API not enabled. No instances."
  fi

  # ---------- Storage ----------
  echo ""
  echo "=== Storage ==="
  BUCKETS=$($GCLOUD storage buckets list --project="$PROJECT" --format="value(name)" 2>/dev/null || true)
  if [[ -z "$BUCKETS" ]]; then
    echo "  No buckets."
  else
    for bucket in $BUCKETS; do
      echo "  $bucket"
      # Check for public access
      IAM=$($GCLOUD storage buckets get-iam-policy "$bucket" --format=json 2>/dev/null || echo '{"bindings":[]}')
      echo "$IAM" | python3 -c "
import sys, json
policy = json.load(sys.stdin)
for binding in policy.get('bindings', []):
    for member in binding.get('members', []):
        if member in ('allUsers', 'allAuthenticatedUsers'):
            print(f'    WARNING: {binding[\"role\"]} granted to {member} (public bucket!)')
" 2>/dev/null
    done
  fi

  # ---------- Cloud Functions ----------
  echo ""
  echo "=== Cloud Functions ==="
  if api_enabled "cloudfunctions.googleapis.com"; then
    FUNCTIONS=$($GCLOUD functions list --project="$PROJECT" --format="table(name,status,runtime,httpsTrigger.url)" 2>/dev/null || true)
    if [[ -n "$FUNCTIONS" ]] && echo "$FUNCTIONS" | grep -vq "^NAME"; then
      echo "$FUNCTIONS" | sed 's/^/  /'
    else
      echo "  None."
    fi
  else
    echo "  API not enabled."
  fi

  # ---------- Cloud Run ----------
  echo ""
  echo "=== Cloud Run ==="
  if api_enabled "run.googleapis.com"; then
    SERVICES=$($GCLOUD run services list --project="$PROJECT" --format="table(name,region,URL)" 2>/dev/null || true)
    if [[ -n "$SERVICES" ]] && echo "$SERVICES" | grep -vq "^SERVICE"; then
      echo "$SERVICES" | sed 's/^/  /'
    else
      echo "  None."
    fi
  else
    echo "  API not enabled."
  fi

  # ---------- GKE ----------
  echo ""
  echo "=== GKE Clusters ==="
  if api_enabled "container.googleapis.com"; then
    CLUSTERS=$($GCLOUD container clusters list --project="$PROJECT" --format="table(name,zone,status,currentNodeCount)" 2>/dev/null || true)
    if [[ -n "$CLUSTERS" ]] && echo "$CLUSTERS" | grep -vq "^NAME"; then
      echo "  WARNING: GKE clusters found:"
      echo "$CLUSTERS" | sed 's/^/    /'
    else
      echo "  None."
    fi
  else
    echo "  API not enabled."
  fi

  # ---------- Cloud SQL ----------
  echo ""
  echo "=== Cloud SQL ==="
  if api_enabled "sqladmin.googleapis.com"; then
    INSTANCES=$($GCLOUD sql instances list --project="$PROJECT" --format="table(name,region,databaseVersion,state,ipAddresses[0].ipAddress)" 2>/dev/null || true)
    if [[ -n "$INSTANCES" ]] && echo "$INSTANCES" | grep -vq "^NAME"; then
      echo "  WARNING: Cloud SQL instances found:"
      echo "$INSTANCES" | sed 's/^/    /'
    else
      echo "  None."
    fi
  else
    echo "  API not enabled."
  fi

  # ---------- Logging ----------
  echo ""
  echo "=== Logging ==="
  SINKS=$($GCLOUD logging sinks list --project="$PROJECT" --format="value(name)" 2>/dev/null || true)
  CUSTOM=$(echo "$SINKS" | grep -v "^_" || true)
  if [[ -n "$CUSTOM" ]]; then
    echo "  Custom sinks: $CUSTOM"
  else
    echo "  Default sinks only (_Required, _Default)."
  fi

  echo ""
done

echo "=== Audit Complete ==="
