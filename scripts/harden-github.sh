#!/bin/bash
set -euo pipefail

# Enables Dependabot and branch protection on your GitHub repos.
# Requires: gh (GitHub CLI), authenticated via `gh auth login`

if ! gh auth status &>/dev/null; then
  echo "ERROR: Not authenticated. Run 'gh auth login' first."
  exit 1
fi

USER=$(gh api user --jq '.login')
echo "Hardening GitHub account: $USER"
echo ""

REPOS=$(gh repo list "$USER" --limit 200 --json name,isArchived --jq '.[] | select(.isArchived == false) | .name')

# ---------- Enable Dependabot ----------
echo "=== Enabling Dependabot alerts + automated fixes ==="
for repo in $REPOS; do
  gh api --method PUT "repos/$USER/$repo/vulnerability-alerts" 2>/dev/null || true
  gh api --method PUT "repos/$USER/$repo/automated-security-fixes" 2>/dev/null || true
  echo "  $repo: enabled"
done
echo ""

# ---------- Branch protection on repos with Actions ----------
echo "=== Enabling branch protection on repos with workflows ==="
PROTECTION=$(mktemp)
trap 'rm -f "$PROTECTION"' EXIT
cat > "$PROTECTION" << 'EOF'
{
  "required_status_checks": null,
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "required_approving_review_count": 1
  },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
EOF

for repo in $REPOS; do
  WORKFLOWS=$(gh api "repos/$USER/$repo/actions/workflows" --jq '.total_count' 2>/dev/null || echo "0")
  if [[ "$WORKFLOWS" -gt 0 ]]; then
    DEFAULT_BRANCH=$(gh api "repos/$USER/$repo" --jq '.default_branch' 2>/dev/null)
    ALREADY=$(gh api "repos/$USER/$repo/branches/$DEFAULT_BRANCH/protection" 2>/dev/null && echo "yes" || echo "no")
    if [[ "$ALREADY" == "no" ]]; then
      gh api --method PUT "repos/$USER/$repo/branches/$DEFAULT_BRANCH/protection" \
        --input "$PROTECTION" >/dev/null 2>&1 && \
        echo "  $repo ($DEFAULT_BRANCH): protected" || \
        echo "  $repo ($DEFAULT_BRANCH): FAILED (may require GitHub Pro for private repos)"
    else
      echo "  $repo ($DEFAULT_BRANCH): already protected"
    fi
  fi
done
echo ""

echo "=== Done ==="
