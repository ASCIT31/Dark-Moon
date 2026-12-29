#!/usr/bin/env bash
# `./darkmoon.sh azure endpoint <url>`: an installation that calls <resource>.openai.azure.com moves to the host its
# network allows (<resource>.services.ai.azure.com), then the opencode container is recreated. Fake docker.
set -uo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SRC="$HERE/../.."
W="$(mktemp -d)"; trap 'rm -rf -- "$W"' EXIT
fails=0
ok() { if eval "$2"; then echo "PASS [$1]"; else echo "FAIL [$1]"; printf '%s\n' "${out:-}"; fails=$((fails+1)); fi; }
SVC=https://my-kimi-resource.services.ai.azure.com/openai/v1
block() { sed -n '/^# >>> azure-base-url/,/^# <<< azure-base-url/p' "$1"; }
ok "azure-base-url block identical in the three scripts" \
  '[ -n "$(block "$SRC/install.sh")" ] && [ "$(block "$SRC/install.sh")" = "$(block "$SRC/darkmoon.sh")" ] && [ "$(block "$SRC/install.sh")" = "$(block "$SRC/conf/apply-settings.sh")" ]'
mkdir -p "$W/bin" "$W/c"
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> "$FAKE_LOG"\nexit 0\n' > "$W/bin/docker"; chmod +x "$W/bin/docker"
printf 'AZURE_RESOURCE_NAME=my-kimi-resource\nAZURE_MODEL=Kimi-K2-Thinking\nAZURE_API_KEY=k-test\n' > "$W/c/.opencode.env"
dm() { ( cd "$W/c" && FAKE_LOG="$W/log" PATH="$W/bin:$PATH" bash "$SRC/darkmoon.sh" "$@" 2>&1 ); }
val() { grep -E "^$1=" "$W/c/.opencode.env" | cut -d= -f2-; }
out="$(dm azure)"; ok "status before: default host" 'grep -q "endpoint called: https://my-kimi-resource.openai.azure.com/openai/v1" <<<"$out"'
: > "$W/log"; out="$(dm azure endpoint https://my-kimi-resource.services.ai.azure.com/api/projects/my-kimi-resource)"; rc=$?
ok "set from the project endpoint, container recreated" '[ $rc -eq 0 ] && [ "$(val AZURE_BASE_URL)" = "$SVC" ] && grep -q "up -d --no-deps --force-recreate opencode" "$W/log" && [ "$(stat -c %a "$W/c/.opencode.env")" = 600 ]'
: > "$W/log"; out="$(dm azure endpoint "$SVC")"
ok "idempotent" 'grep -q "nothing to change" <<<"$out" && ! grep -q "up -d" "$W/log"'
cp "$W/c/.opencode.env" "$W/before"
for bad in http://my-kimi-resource.services.ai.azure.com https://attacker.example/openai/v1 https://user@my-kimi-resource.services.ai.azure.com \
           https://my-kimi-resource.services.ai.azure.com:8443; do
  out="$(dm azure endpoint "$bad")"; rc=$?
  ok "refused: $bad" '[ $rc -eq 2 ] && cmp -s "$W/before" "$W/c/.opencode.env"'
done
for v in "https://my-kimi-resource.services.ai.azure.com/openai/deployments/d/chat/completions?api-version=2024-10-21" \
         "https://my-kimi-resource.services.ai.azure.com/models/chat/completions?api-version=2024-05-01-preview" \
         my-kimi-resource.services.ai.azure.com "MY-KIMI-RESOURCE.SERVICES.AI.AZURE.COM:443/"; do
  out="$(dm azure endpoint --reset --no-restart)"; out="$(dm azure endpoint "$v" --no-restart)"; rc=$?
  ok "portal form accepted, host kept: $v" '[ $rc -eq 0 ] && [ "$(val AZURE_BASE_URL)" = "$SVC" ]'
done
out="$(dm azure endpoint my-kimi-resource cognitiveservices --no-restart)"
ok "<resource> <suffix>" '[ "$(val AZURE_BASE_URL)" = https://my-kimi-resource.cognitiveservices.azure.com/openai/v1 ]'
out="$(dm azure endpoint --reset --no-restart)"
ok "--reset" '! grep -q ^AZURE_BASE_URL= "$W/c/.opencode.env" && grep -q "my-kimi-resource.openai.azure.com" <<<"$out"'
printf 'OPENROUTER_PROVIDER=anthropic\nOPENCODE_MODEL=m\nOPENROUTER_API_KEY=k\n' > "$W/c/.opencode.env"
out="$(dm azure endpoint "$SVC")"; rc=$?; ok "no Azure provider: refused" '[ $rc -eq 1 ] && ! grep -q AZURE_BASE_URL "$W/c/.opencode.env"'
echo; [ $fails -eq 0 ] && echo "all azure endpoint tests passed" || echo "$fails failure(s)"
exit $fails
