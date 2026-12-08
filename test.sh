#!/usr/bin/env bash
set -euo pipefail
app=$(realpath "$(dirname "$0")/sequoia-bash")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir bin
cat > bin/sq <<'MOCK'
#!/usr/bin/env bash
if [[ $1 == --version ]]; then echo 'sq 1.0 (sequoia-openpgp)'; exit; fi
while (($#)); do
 if [[ $1 == --output ]]; then shift; printf 'mock payload' > "$1"; fi
 shift
done
exit "${MOCK_FAIL:-0}"
MOCK
chmod +x bin/sq
export PATH="$work/bin:$PATH"
printf 'data' > input
printf 'key' > key
"$app" --version
"$app" --json encrypt input key | python3 -c 'import json,sys; assert json.load(sys.stdin)["status"] == "success"'
[[ -f input.pgp ]]
[[ $(stat -c %a input.pgp) == 600 ]]
if "$app" --force -o key encrypt input key; then exit 1; fi
[[ $(cat key) == key ]]
if MOCK_FAIL=1 "$app" -o failed decrypt input key; then exit 1; fi
[[ ! -e failed ]]
[[ -z $(find . -name '.sequoia.*') ]]
"$app" --dry-run --log dry.log -o planned encrypt input key
[[ ! -e dry.log && ! -e planned ]]
"$app" --log fresh.log -o another encrypt input key
[[ -s fresh.log ]]
if "$app" --log key -o third encrypt input key; then exit 1; fi
[[ $(cat key) == key ]]
mkdir batch
printf x > batch/document
printf key > batch/key
"$app" batch-sign batch batch/key
[[ -f batch/document.sig && ! -e batch/key.sig ]]
[[ -z $(find . -name '.sequoia.*') ]]
echo 'Mock regression checks passed'
