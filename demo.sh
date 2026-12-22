#!/usr/bin/env bash
# End-to-end walkthrough. Start the stack first:  docker compose up -d --build
set -euo pipefail
API=${API:-http://localhost:8080}
PW='plum-orbit-candle-42'
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
field() { python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('$1'))"; }
post() { curl -s -X POST "$API$1" -H 'Content-Type: application/json' -d "$2"; }
code() { curl -s -o /dev/null -w '%{http_code}' -X POST "$API$1" -H 'Content-Type: application/json' -d "$2"; }
authed() { curl -s -X "$1" "$API$2" -H "Authorization: Bearer $3" -H 'Content-Type: application/json' ${4:+-d "$4"}; }
# What an authenticator app would show for a base32 secret (RFC 6238).
totp() { python3 -c "
import base64,hmac,hashlib,struct,sys,time
k=base64.b32decode(sys.argv[1]+'='*(-len(sys.argv[1])%8)); h=hmac.new(k,struct.pack('>Q',int(time.time())//30),hashlib.sha1).digest()
o=h[-1]&15; print('%06d'%((struct.unpack('>I',h[o:o+4])[0]&0x7fffffff)%1000000))" "$1"; }

EMAIL="ada-$RANDOM$RANDOM@example.com"

step "1. Register, sign in, and call /me with the access token"
post /auth/register "{\"email\":\"$EMAIL\",\"password\":\"$PW\"}"; echo
LOGIN=$(post /auth/login "{\"email\":\"$EMAIL\",\"password\":\"$PW\"}")
ACCESS=$(echo "$LOGIN" | field access_token); R1=$(echo "$LOGIN" | field refresh_token)
echo "access token header: $(echo "$ACCESS" | cut -d. -f1 | python3 -c 'import sys,base64; s=sys.stdin.read().strip(); print(base64.urlsafe_b64decode(s+"="*(-len(s)%4)).decode())')"
authed GET /me "$ACCESS"; echo

step "2. Refresh rotates the token; replaying the old one ends the session"
R2=$(post /auth/refresh "{\"refresh_token\":\"$R1\"}" | field refresh_token)
echo "refresh with R1 -> new token R2"
echo "replay R1 (stolen copy):  $(post /auth/refresh "{\"refresh_token\":\"$R1\"}" | field code)"
echo "R2 (the real user's):     $(post /auth/refresh "{\"refresh_token\":\"$R2\"}" | field code)   <- family revoked"

step "3. A wrong password and an unknown email get the same answer"
post /auth/login "{\"email\":\"$EMAIL\",\"password\":\"wrong-password-guess\"}"; echo
post /auth/login "{\"email\":\"nobody-$RANDOM@example.com\",\"password\":\"wrong-password-guess\"}"; echo

step "4. Four more wrong passwords, then the RIGHT one is refused until the window ends"
for i in 1 2 3 4; do printf '%s ' "$(code /auth/login "{\"email\":\"$EMAIL\",\"password\":\"wrong-password-guess\"}")"; done; echo
curl -s -i -X POST "$API/auth/login" -H 'Content-Type: application/json' -d "{\"email\":\"$EMAIL\",\"password\":\"$PW\"}" | grep -iE '^HTTP|^retry-after|"code"' | tr -d '\r'
echo "(the same 5 guesses against an address with no account lock it out identically)"

step "5. Two-step login (TOTP) for a second user"
EMAIL2="grace-$RANDOM$RANDOM@example.com"
post /auth/register "{\"email\":\"$EMAIL2\",\"password\":\"$PW\"}" >/dev/null
ACCESS2=$(post /auth/login "{\"email\":\"$EMAIL2\",\"password\":\"$PW\"}" | field access_token)
SETUP=$(authed POST /me/mfa/setup "$ACCESS2")
SECRET=$(echo "$SETUP" | field secret); echo "otpauth_uri: $(echo "$SETUP" | field otpauth_uri)"
C1=$(totp "$SECRET"); echo "confirm with code $C1 -> $(curl -s -o /dev/null -w '%{http_code}' -X POST "$API/me/mfa/confirm" -H "Authorization: Bearer $ACCESS2" -H 'Content-Type: application/json' -d "{\"code\":\"$C1\"}")"
STEP=$(post /auth/login "{\"email\":\"$EMAIL2\",\"password\":\"$PW\"}")
echo "password alone -> $(echo "$STEP" | python3 -c 'import sys,json; d=json.load(sys.stdin); print({k:(v[:12]+"..." if isinstance(v,str) else v) for k,v in d.items()})')"
MFA=$(echo "$STEP" | field mfa_token)
echo "reuse code $C1        -> $(post /auth/login/mfa "{\"mfa_token\":\"$MFA\",\"code\":\"$C1\"}" | field code)   (a code works once)"
printf 'waiting for the next code'; while [ "$(totp "$SECRET")" = "$C1" ]; do printf .; sleep 1; done; echo
C2=$(totp "$SECRET")
DONE=$(post /auth/login/mfa "{\"mfa_token\":\"$MFA\",\"code\":\"$C2\"}")
echo "new code $C2          -> signed in"
authed GET /me "$(echo "$DONE" | field access_token)"; echo

step "6. Forged tokens are refused"
H=$(echo "$ACCESS" | cut -d. -f1); P=$(echo "$ACCESS" | cut -d. -f2); S=$(echo "$ACCESS" | cut -d. -f3)
NONE=$(printf '{"alg":"none","typ":"JWT"}' | base64 | tr '+/' '-_' | tr -d '=\n')
echo "alg=none:        $(curl -s -o /dev/null -w '%{http_code}' "$API/me" -H "Authorization: Bearer $NONE.$P.")"
echo "bad signature:   $(curl -s -o /dev/null -w '%{http_code}' "$API/me" -H "Authorization: Bearer $H.$P.${S:0:20}AAAA${S:24}")"
echo "public keys:     $(curl -s "$API/.well-known/jwks.json" | python3 -c 'import sys,json; print([k["kid"][:12]+"..." for k in json.load(sys.stdin)["keys"]])')"

step "7. Changing the password ends every session"
REFRESH2=$(echo "$DONE" | field refresh_token)
ACCESS3=$(echo "$DONE" | field access_token)
echo "change password -> $(curl -s -o /dev/null -w '%{http_code}' -X POST "$API/me/password" -H "Authorization: Bearer $ACCESS3" -H 'Content-Type: application/json' -d "{\"current_password\":\"$PW\",\"new_password\":\"a-brand-new-passphrase\"}")"
echo "old refresh token -> $(post /auth/refresh "{\"refresh_token\":\"$REFRESH2\"}" | field code)"
