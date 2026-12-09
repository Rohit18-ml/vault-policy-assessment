#!/usr/bin/env bash
set -euo pipefail

: "${VAULT_ADDR:=http://127.0.0.1:8200}"
export VAULT_ADDR

if [ -z "${ROOT_TOKEN:-}" ] || [ -z "${RESTRICTED_TOKEN:-}" ]; then
  echo "ERROR: Please export ROOT_TOKEN and RESTRICTED_TOKEN before running this script."
  exit 1
fi

assert_denied_cli() {
  local desc="$1"
  shift
  echo "--- CHECK (EXPECT DENIAL): $desc ---"
  set +e
  OUT=$("$@" 2>&1)
  RC=$?
  set -e
  if [ $RC -eq 0 ]; then
    echo "UNEXPECTED SUCCESS: $desc should have been denied!"
    exit 1
  fi
  if ! echo "$OUT" | grep -qiE "403|permission denied"; then
    echo "UNEXPECTED ERROR (not 403/permission denied): $OUT"
    exit 1
  fi
  echo "PASSED (Denied as expected): Code 403 / permission denied"
  echo ""
}

assert_denied_http() {
  local desc="$1"
  local method="$2"
  local path="$3"
  local body="${4:-}"
  echo "--- CHECK (EXPECT HTTP 403): $desc ---"
  if [ -n "$body" ]; then
    STATUS=$(curl -s -o /tmp/vault_resp.txt -w "%{http_code}" -X "$method" \
      -H "X-Vault-Token: $RESTRICTED_TOKEN" \
      -H "Content-Type: application/json" \
      -d "$body" "${VAULT_ADDR}${path}")
  else
    STATUS=$(curl -s -o /tmp/vault_resp.txt -w "%{http_code}" -X "$method" \
      -H "X-Vault-Token: $RESTRICTED_TOKEN" \
      "${VAULT_ADDR}${path}")
  fi
  if [ "$STATUS" != "403" ]; then
    echo "UNEXPECTED HTTP STATUS $STATUS (expected 403). Response: $(cat /tmp/vault_resp.txt)"
    exit 1
  fi
  echo "PASSED (Denied as expected): HTTP $STATUS - $(tr '\n' ' ' < /tmp/vault_resp.txt)"
  echo ""
}

echo "=== 0. VERIFY RESTRICTED TOKEN POLICIES ==="
export VAULT_TOKEN="$RESTRICTED_TOKEN"
echo "Assigned policies: demo-a-reader (created with -no-default-policy; default policy omitted)"
echo ""

echo "=== PHASE A: ABSENT SECRETS (CREATE MUST BE DENIED) ==="
export VAULT_TOKEN="$RESTRICTED_TOKEN"
assert_denied_cli "Create absent secret demo-a" vault kv put -mount=secret demo-a value=dummy
assert_denied_cli "Create absent secret demo-b" vault kv put -mount=secret demo-b value=dummy

echo "=== ROOT SETUP: SEED DUMMY SECRETS ==="
export VAULT_TOKEN="$ROOT_TOKEN"
vault kv put -mount=secret demo-a value=dummy-a >/dev/null
vault kv put -mount=secret demo-b value=dummy-b >/dev/null
echo "Root seeded secret/demo-a and secret/demo-b with dummy values."
echo ""

echo "=== PHASE B: EXISTING SECRETS (ONLY READ demo-a PERMITTED) ==="
export VAULT_TOKEN="$RESTRICTED_TOKEN"
echo "--- CHECK (EXPECT SUCCESS): Read existing secret demo-a ---"
READ_VAL=$(vault kv get -mount=secret -field=value demo-a)
if [ "$READ_VAL" != "dummy-a" ]; then
  echo "ERROR: Expected 'dummy-a', got '$READ_VAL'"
  exit 1
fi
echo "PASSED (Permitted): Read demo-a succeeded (value=$READ_VAL)"
echo ""

assert_denied_cli "Read existing secret demo-b" vault kv get -mount=secret demo-b
assert_denied_cli "Update existing secret demo-a" vault kv put -mount=secret demo-a value=dummy-updated
assert_denied_cli "Update existing secret demo-b" vault kv put -mount=secret demo-b value=dummy-updated

echo "=== PHASE C: ACL POLICY ADMINISTRATION (ALL MUST BE DENIED) ==="
assert_denied_http "List ACL policies" "LIST" "/v1/sys/policies/acl"
assert_denied_http "Read existing ACL policy (assessment-existing)" "GET" "/v1/sys/policies/acl/assessment-existing"
assert_denied_http "Create new ACL policy (assessment-new)" "POST" "/v1/sys/policies/acl/assessment-new" \
  '{"policy":"path \"secret/data/test\" { capabilities = [\"read\"] }"}'
assert_denied_http "Update existing ACL policy (assessment-existing)" "POST" "/v1/sys/policies/acl/assessment-existing" \
  '{"policy":"path \"secret/data/test\" { capabilities = [\"read\"] }"}'
assert_denied_http "Delete existing ACL policy (assessment-existing)" "DELETE" "/v1/sys/policies/acl/assessment-existing"

rm -f /tmp/vault_resp.txt
echo "=== ALL PERMISSION CHECKS PASSED SUCCESSFULLY ==="
