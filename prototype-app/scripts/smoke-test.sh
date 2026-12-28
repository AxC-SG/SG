#!/usr/bin/env sh
set -eu

BASE_URL="${BASE_URL:-http://127.0.0.1:8080}"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-60}"

deadline=$(( $(date +%s) + TIMEOUT_SECONDS ))

while [ "$(date +%s)" -lt "$deadline" ]; do
  if curl -fsS "$BASE_URL/actuator/health/readiness" >/tmp/vulnwatch-readiness.json 2>/tmp/vulnwatch-readiness.err; then
    if grep -q '"status":"UP"' /tmp/vulnwatch-readiness.json; then
      echo "Readiness check passed for $BASE_URL"
      if [ -n "${DEMO_SMOKE:-}" ]; then
        curl -fsS \
          -H 'Content-Type: application/json' \
          -X POST \
          -d '{"fullName":"Demo Smoke","email":"demo-smoke@example.com","company":"Demo Smoke Co","roleTitle":"Security Lead","companySize":"101-1000","useCase":"SBOM validation","notes":"Automated smoke request","acceptedTerms":true}' \
          "$BASE_URL/api/demo-requests" >/tmp/vulnwatch-demo-request.json
        grep -q '"status":"PENDING"' /tmp/vulnwatch-demo-request.json
        echo "Demo request smoke check passed"
      fi
      if [ -n "${AI_GRID_PLATFORM_API_KEY:-}" ]; then
        catalog_path="$(dirname "$0")/../policy-packages/agcf/catalog.json"
        catalog_count="$(grep -o '"policyId": *"[^"]*"' "$catalog_path" | sort -u | wc -l | tr -d ' ')"
        curl_args="-H X-API-Key:$AI_GRID_PLATFORM_API_KEY"
        if [ -n "${AI_GRID_PLATFORM_CREATOR_KEY:-}" ]; then
          curl_args="$curl_args -H X-Creator-Key:$AI_GRID_PLATFORM_CREATOR_KEY"
        fi
        # shellcheck disable=SC2086
        curl -fsS $curl_args \
          "$BASE_URL/api/platform/ai-grid/policies" \
          >/tmp/vulnwatch-ai-policy-catalog.json
        api_count="$(grep -o '"policyId":"AGCF-' /tmp/vulnwatch-ai-policy-catalog.json | wc -l | tr -d ' ')"
        if [ "$api_count" -ne "$catalog_count" ]; then
          echo "AI policy catalog mismatch: catalog=$catalog_count api=$api_count" >&2
          exit 1
        fi
        for anchor in AGCF-AGT-003 AGCF-SVC-006 AGCF-XSP-001; do
          grep -q "\"policyId\":\"$anchor\"" /tmp/vulnwatch-ai-policy-catalog.json
        done
        echo "AI policy catalog smoke check passed ($api_count policies)"
      fi
      exit 0
    fi
  fi
  sleep 2
done

echo "Readiness check failed for $BASE_URL" >&2
cat /tmp/vulnwatch-readiness.err >&2 2>/dev/null || true
cat /tmp/vulnwatch-readiness.json >&2 2>/dev/null || true
exit 1
