#!/usr/bin/env bash
# Every test, in independent parts, four at a time (own Chrome, own site, own folder each). Longest parts first.
d=$(mktemp -d); names=(); run() { while [ "$(jobs -rp | wc -l)" -ge 4 ]; do wait -n; done; local n=$1; shift; names+=("$n"); { s=$SECONDS; timeout -k 5 420 "$@" > "$d/$n" 2>&1; echo "$? $((SECONDS - s))" > "$d/$n.r"; } & }
t='node --test-reporter=tap'; b() { run "$1" $t --test-name-pattern="$2" test/browser.test.mjs; }
b links '^link|^socket'; b workers '^worker|^filter|^settle'
for i in 0 1 2; do run examples$i env SHARD=$i/3 $t test/examples.test.mjs; done
for i in 0 1 2 3; do run buttons$i env SHARD=$i/4 $t test/buttons.test.mjs; done
b guard '^guard|^rules'; for i in 0 1 2; do run drag$i env ONLY=move-file REPEAT=8 $t test/examples.test.mjs; done; b parts '^parts|^frame'; b manifest '^manifest|^a slow'; b replay '^CDP|^replay|^an account|^stops|^receipts'
run credentials $t test/credentials-browser.test.mjs; run unit $t test/unit.test.mjs; run logins $t test/credentials.test.mjs
wait; r=0
for x in "${names[@]}"; do read -r code secs < "$d/$x.r"; echo "== $x (${secs} s): $(grep -E '^# (tests|pass|fail|todo) ' $d/$x | tr '\n' ' ')"; [ "$code" = 0 ] || { r=1; echo "exit $code"; grep -vE '^\s+(type:|\.\.\.|---|duration_ms|stack|async )|^\s+(TestHook|Test|node:)' $d/$x | grep -vE '^(ok|# Subtest)' | awk '/^    ok/{p=0} {print}' | cut -c1-700 | head -60; }; done
grep -hE 'SETTLE|PICTURES|BUTTONS' $d/*; echo "total: tests $(cat $d/* | awk '/^# tests /{s+=$3} END{print s}'), pass $(cat $d/* | awk '/^# pass /{s+=$3} END{print s}')"; rm -rf $d; exit $r
