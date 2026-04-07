#!/bin/bash
set -euo pipefail

# Applies basic GCP security hardening. Idempotent — safe to re-run.
# Requires: gcloud CLI, authenticated via `gcloud auth login`
#
# What this does:
#   1. Checks for and warns about user-managed service account keys
#   2. Disables APIs that are commonly auto-enabled but rarely needed
#   3. Verifies audit logging is active
#
# What this does NOT do (requires manual action):
#   - Delete service account keys (you need to know what uses them first)
#   - Disable billing (dangerous if you have running resources)
#   - Modify IAM bindings (too account-specific to automate safely)
#
# Usage:
#   ./harden-gcp.sh                          # hardens all projects
#   ./harden-gcp.sh my-project-id            # hardens a specific project

GCLOUD=${GCLOUD_CLI:-gcloud}

echo "=== Google Cloud Hardening ==="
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
  echo "ERROR: No projects found."
  exit 1
fi

# APIs that Firebase and other services auto-enable but are rarely used
# in personal/small projects. Review before disabling — if you actually
# use BigQuery, Dataform, etc., remove them from this list.
UNUSED_APIS=(
  analyticshub.googleapis.com
  bigqueryconnection.googleapis.com
  bigquerydatapolicy.googleapis.com
  bigquerydatatransfer.googleapis.com
  bigquerymigration.googleapis.com
  bigqueryreservation.googleapis.com
  dataform.googleapis.com
  dataplex.googleapis.com
  sql-component.googleapis.com
  testing.googleapis.com
)

for PROJECT in "${PROJECTS[@]}"; do
  echo "========================================"
  echo "Project: $PROJECT"
  echo "========================================"

  ENABLED_APIS=$($GCLOUD services list --project="$PROJECT" --format="value(config.name)" 2>/dev/null || true)

  # ---------- 1. Service account key warnings ----------
  echo ""
  echo "=== Checking service account keys ==="
  SA_LIST=$($GCLOUD iam service-accounts list --project="$PROJECT" --format="value(email)" 2>/dev/null || true)
  SA_KEY_WARNINGS=0
  for SA in $SA_LIST; do
    USER_KEYS=$($GCLOUD iam service-accounts keys list --iam-account="$SA" --project="$PROJECT" \
      --format="value(name.basename(),validBeforeTime,keyType)" 2>/dev/null | grep "USER_MANAGED" || true)
    if [[ -n "$USER_KEYS" ]]; then
      echo "$USER_KEYS" | while IFS=$'\t' read -r key_id expires _type; do
        if [[ "$expires" == *"9999"* ]]; then
          echo "  WARNING: $SA has a never-expiring key ($key_id)"
          echo "    -> Consider rotating or deleting if no longer needed."
          echo "    -> To delete: gcloud iam service-accounts keys delete $key_id --iam-account=$SA --project=$PROJECT"
        fi
      done
      ((SA_KEY_WARNINGS++)) || true
    fi
  done
  if [[ $SA_KEY_WARNINGS -eq 0 ]]; then
    echo "  OK: No user-managed keys found."
  fi

  # ---------- 2. Disable unused APIs ----------
  echo ""
  echo "=== Disabling commonly unused APIs ==="
  DISABLED_COUNT=0
  for API in "${UNUSED_APIS[@]}"; do
    if echo "$ENABLED_APIS" | grep -q "^${API}$"; then
      echo "  Disabling $API..."
      if $GCLOUD services disable "$API" --project="$PROJECT" --force 2>&1; then
        ((DISABLED_COUNT++))
      else
        echo "  Failed (may have dependents). Skipping."
      fi
    fi
  done
  if [[ $DISABLED_COUNT -eq 0 ]]; then
    echo "  All clean — none of the commonly unused APIs are enabled."
  else
    echo "  Disabled $DISABLED_COUNT APIs."
  fi

  # ---------- 3. Verify audit logging ----------
  echo ""
  echo "=== Audit Logging ==="
  SINKS=$($GCLOUD logging sinks list --project="$PROJECT" --format="value(name)" 2>/dev/null || true)
  if echo "$SINKS" | grep -q "_Required"; then
    echo "  OK: _Required audit sink is present (admin activity + system events)."
  else
    echo "  WARNING: _Required audit sink not found. Audit logging may not be active."
  fi

  echo ""
done

echo "=== Hardening complete ==="
echo ""
echo "Remaining manual steps:"
echo "  1. Review service account keys — delete any you don't recognize"
echo "  2. Review IAM bindings — remove Editor/Owner from service accounts where possible"
echo "  3. If billing is enabled, set up budget alerts:"
echo "     https://console.cloud.google.com/billing"
echo "  4. If you use Firebase and don't need it, consider removing it:"
echo "     https://console.firebase.google.com/"
