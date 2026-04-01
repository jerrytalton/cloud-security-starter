#!/bin/bash
set -euo pipefail

# Applies basic AWS security hardening. Idempotent — safe to re-run.
# Requires: aws CLI with admin-level IAM permissions.
#
# IMPORTANT: Review and customize this script before running!
# At minimum, update the ACCOUNT_ID and bucket lists.
#
# Usage:
#   ./harden-aws.sh                         # uses default credentials
#   AWS_PROFILE=admin ./harden-aws.sh       # uses a specific profile

AWS=${AWS_CLI:-aws}

# ============================================================
# CONFIGURATION — edit these for your account
# ============================================================

ACCOUNT_ID=$($AWS sts get-caller-identity --query 'Account' --output text 2>/dev/null) || {
  echo "ERROR: Not authenticated."
  exit 1
}
echo "Account: $ACCOUNT_ID"
echo ""

# ============================================================
# 1. Account-level S3 public access block
# ============================================================
echo "=== Enabling account-level S3 public access block ==="
BLOCK_CONFIG=$(mktemp)
trap 'rm -f "$BLOCK_CONFIG"' EXIT
# Block ACLs but allow public bucket policies.
# If you host static websites on S3, those buckets need public read policies.
# Setting BlockPublicPolicy/RestrictPublicBuckets to true will break them.
# If you have NO public S3 websites, set all four to true.
cat > "$BLOCK_CONFIG" << 'EOF'
{
  "BlockPublicAcls": true,
  "IgnorePublicAcls": true,
  "BlockPublicPolicy": false,
  "RestrictPublicBuckets": false
}
EOF
$AWS s3control put-public-access-block \
  --account-id "$ACCOUNT_ID" \
  --public-access-block-configuration "file://$BLOCK_CONFIG"
echo "Done."
echo ""

# ============================================================
# 2. Password policy
# ============================================================
echo "=== Setting account password policy ==="
$AWS iam update-account-password-policy \
  --minimum-password-length 14 \
  --require-symbols \
  --require-numbers \
  --require-uppercase-characters \
  --require-lowercase-characters \
  --max-password-age 90 \
  --password-reuse-prevention 12 \
  --allow-users-to-change-password
echo "Done."
echo ""

# ============================================================
# 3. CloudTrail
# ============================================================
echo "=== Checking CloudTrail ==="
TRAIL_NAME=$($AWS cloudtrail describe-trails --query 'trailList[0].Name' --output text 2>/dev/null)
if [[ -z "$TRAIL_NAME" || "$TRAIL_NAME" == "None" ]]; then
  echo "No CloudTrail trail found. Creating one..."
  echo "You'll need an S3 bucket for logs. Create one first, then:"
  echo "  aws cloudtrail create-trail --name default-trail --s3-bucket-name YOUR-LOGS-BUCKET --is-multi-region-trail --enable-log-file-validation"
  echo "  aws cloudtrail start-logging --name default-trail"
  echo "Skipping for now."
else
  echo "Enabling log file validation on: $TRAIL_NAME"
  $AWS cloudtrail update-trail \
    --name "$TRAIL_NAME" \
    --enable-log-file-validation
  echo "Done."
fi
echo ""

# ============================================================
# 4. S3 bucket versioning
# ============================================================
echo "=== Enabling versioning on all buckets ==="
BUCKETS=$($AWS s3api list-buckets --query 'Buckets[].Name' --output text 2>/dev/null)
for bucket in $BUCKETS; do
  CURRENT=$($AWS s3api get-bucket-versioning --bucket "$bucket" --query 'Status' --output text 2>/dev/null)
  if [[ "$CURRENT" != "Enabled" ]]; then
    $AWS s3api put-bucket-versioning --bucket "$bucket" \
      --versioning-configuration Status=Enabled
    echo "  Enabled: $bucket"
  else
    echo "  Already enabled: $bucket"
  fi
done
echo ""

# ============================================================
# 5. SecurityAudit role
# ============================================================
echo "=== Creating SecurityAudit role ==="
TRUST_POLICY=$(mktemp)
cat > "$TRUST_POLICY" << EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"AWS": "arn:aws:iam::${ACCOUNT_ID}:root"},
    "Action": "sts:AssumeRole"
  }]
}
EOF

if $AWS iam get-role --role-name SecurityAudit &>/dev/null; then
  echo "  Role already exists."
else
  $AWS iam create-role \
    --role-name SecurityAudit \
    --assume-role-policy-document "file://$TRUST_POLICY" \
    --description "Read-only role for security auditing" \
    --output text --query 'Role.Arn'
  $AWS iam attach-role-policy \
    --role-name SecurityAudit \
    --policy-arn arn:aws:iam::aws:policy/SecurityAudit
  echo "  Created and attached SecurityAudit policy."
fi
rm -f "$TRUST_POLICY"
echo ""

echo "=== Hardening complete ==="
echo ""
echo "Remaining manual steps:"
echo "  1. Review IAM users — remove unused accounts, scope down *FullAccess policies"
echo "  2. Enable MFA on all human IAM users"
echo "  3. Rotate any access keys older than 90 days"
echo "  4. Add bucket-level public access blocks to any website buckets"
echo "     (use BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=false,RestrictPublicBuckets=false)"
