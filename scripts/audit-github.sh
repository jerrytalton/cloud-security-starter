#!/bin/bash
set -euo pipefail

# Audits your GitHub account for common security issues.
# Requires: gh (GitHub CLI), authenticated via `gh auth login`

if ! gh auth status &>/dev/null; then
  echo "ERROR: Not authenticated. Run 'gh auth login' first."
  exit 1
fi

USER=$(gh api user --jq '.login')
echo "Auditing GitHub account: $USER"
echo ""

# ---------- Token scopes ----------
echo "=== Token Scopes ==="
gh auth status 2>&1 | grep "Token scopes" || echo "(could not determine)"
echo ""

# ---------- Repos ----------
echo "=== Repositories ==="
echo ""
echo "Public repos (visible to everyone on the internet):"
PUBLIC=$(gh repo list "$USER" --limit 200 --json name,visibility --jq '.[] | select(.visibility == "PUBLIC") | .name')
if [[ -z "$PUBLIC" ]]; then
  echo "  None."
else
  echo "$PUBLIC" | sed 's/^/  /'
fi
echo ""

REPOS=$(gh repo list "$USER" --limit 200 --json name,isArchived --jq '.[] | select(.isArchived == false) | .name')
REPO_COUNT=$(echo "$REPOS" | wc -l | tr -d ' ')
echo "Non-archived repos: $REPO_COUNT"
echo ""

# ---------- Dependabot ----------
echo "=== Dependabot Alerts ==="
DEPENDABOT_DISABLED=0
DEPENDABOT_ALERTS=0
for repo in $REPOS; do
  COUNT=$(gh api "repos/$USER/$repo/dependabot/alerts" --jq 'length' 2>/dev/null || echo "disabled")
  if [[ "$COUNT" == "disabled" ]]; then
    ((DEPENDABOT_DISABLED++))
  elif [[ "$COUNT" -gt 0 ]]; then
    echo "  $repo: $COUNT open alerts"
    ((DEPENDABOT_ALERTS += COUNT))
  fi
done
if [[ $DEPENDABOT_DISABLED -gt 0 ]]; then
  echo "  WARNING: Dependabot is disabled on $DEPENDABOT_DISABLED repos."
  echo "  Enable at: GitHub Settings > Code security and analysis"
fi
if [[ $DEPENDABOT_ALERTS -eq 0 && $DEPENDABOT_DISABLED -eq 0 ]]; then
  echo "  All clear."
fi
echo ""

# ---------- Branch protection ----------
echo "=== Branch Protection (deployment repos) ==="
for repo in $REPOS; do
  WORKFLOWS=$(gh api "repos/$USER/$repo/actions/workflows" --jq '.total_count' 2>/dev/null || echo "0")
  if [[ "$WORKFLOWS" -gt 0 ]]; then
    DEFAULT_BRANCH=$(gh api "repos/$USER/$repo" --jq '.default_branch' 2>/dev/null)
    PROTECTED=$(gh api "repos/$USER/$repo/branches/$DEFAULT_BRANCH/protection" 2>/dev/null && echo "yes" || echo "no")
    SECRETS=$(gh api "repos/$USER/$repo/actions/secrets" --jq '.total_count' 2>/dev/null || echo "0")
    if [[ "$PROTECTED" == "no" ]]; then
      echo "  WARNING: $repo has $WORKFLOWS workflow(s), $SECRETS secret(s), NO branch protection"
    else
      echo "  OK: $repo ($DEFAULT_BRANCH is protected)"
    fi
  fi
done
echo ""

# ---------- SSH/GPG keys ----------
echo "=== SSH Keys ==="
SSH_KEYS=$(gh api user/keys --jq 'length' 2>/dev/null || echo "unknown")
echo "  Authentication keys on GitHub: $SSH_KEYS"
echo "  (Review at: https://github.com/settings/keys)"
echo ""

# ---------- Org membership ----------
echo "=== Organization Memberships ==="
ORGS=$(gh api user/orgs --jq '.[].login' 2>/dev/null)
if [[ -z "$ORGS" ]]; then
  echo "  None."
else
  echo "$ORGS" | sed 's/^/  /'
  echo "  Review each org — if you no longer need access, leave it."
fi
echo ""

echo "=== Audit Complete ==="
