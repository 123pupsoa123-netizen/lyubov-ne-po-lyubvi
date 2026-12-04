#!/usr/bin/env bash
set -euo pipefail
API=https://api.supabase.com/v1
NAME=lyubov-ne-po-lyubvi
sb(){
  local r c
  r=$(curl -sS -w '\n%{http_code}' -H "Authorization: Bearer $SB_TOKEN" "$@") || { echo "curl failed" >&2; return 1; }
  c=${r##*$'\n'}; r=${r%$'\n'*}
  case "$c" in 2*) printf '%s' "$r";; *) echo "Supabase API HTTP $c: $r" >&2; return 1;; esac
}

ME=$(curl -sS "https://api.telegram.org/bot$BOT_TOKEN/getMe")
echo "$ME" | jq -e .ok >/dev/null || { echo "Bad bot token"; exit 1; }
BOT_USER=$(echo "$ME" | jq -r .result.username)

REF=$(sb $API/projects | jq -r --arg n "$NAME" '[.[]|select(.name==$n)][0]|(.ref // .id) // empty')
NEW=0
if [ -z "$REF" ]; then
  ORG=$(sb $API/organizations | jq -r '.[0].slug // .[0].id')
  BODY=$(jq -n --arg n "$NAME" --arg o "$ORG" --arg p "$(openssl rand -hex 16)" \
    '{name:$n,organization_id:$o,organization_slug:$o,db_pass:$p,region:"eu-central-1"}')
  REF=$(sb -X POST $API/projects -H 'Content-Type: application/json' -d "$BODY" | jq -r '.ref // .id')
  NEW=1
fi
echo "project: $REF"
for i in $(seq 1 60); do
  S=$(sb $API/projects/$REF | jq -r .status)
  [ "$S" = "ACTIVE_HEALTHY" ] && break
  [ "$i" = 60 ] && { echo "project not ready: $S"; exit 1; }
  sleep 5
done

if [ "$NEW" = 1 ]; then
  for i in 1 2 3 4 5 6; do
    sb -X POST $API/projects/$REF/database/query -H 'Content-Type: application/json' \
      -d "$(jq -Rs '{query:.}' < supabase/schema.sql)" >/dev/null && break
    [ "$i" = 6 ] && { echo "SQL failed"; exit 1; }
    sleep 5
  done
fi

ANON=$(sb $API/projects/$REF/api-keys | jq -r '.[]|select(.name=="anon")|.api_key')
JWT=$(sb $API/projects/$REF/postgrest | jq -r .jwt_secret)
SECRETS=$(jq -n --arg a "$BOT_TOKEN" --arg b "$ADMIN_TELEGRAM_ID" --arg c "$JWT" \
  '[{name:"BOT_TOKEN",value:$a},{name:"ADMIN_TELEGRAM_ID",value:$b},{name:"JWT_SECRET",value:$c}]')
sb -X POST $API/projects/$REF/secrets -H 'Content-Type: application/json' -d "$SECRETS" >/dev/null

sb -X POST "$API/projects/$REF/functions/deploy?slug=tg-auth" \
  -F 'metadata={"entrypoint_path":"index.ts","name":"tg-auth","verify_jwt":false}' \
  -F "file=@supabase/functions/tg-auth/index.ts;filename=index.ts" >/dev/null

jq -n --arg u "https://$REF.supabase.co" --arg k "$ANON" --arg b "$BOT_USER" \
  '{SUPABASE_URL:$u,SUPABASE_ANON_KEY:$k,AUTH_FUNCTION:($u+"/functions/v1/tg-auth"),BOT_USERNAME:$b}' > config.json
echo done
