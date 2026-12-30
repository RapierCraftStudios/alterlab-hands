#!/usr/bin/env bash
# The real Linux keychain (GNOME Keyring) in a throwaway container, with invented logins. Needs Docker. Leaves nothing behind.
set -u; here=$(cd "$(dirname "$0")/.." && pwd); C=hands-keychain-test-$$
trap 'docker rm -fv $C >/dev/null 2>&1' EXIT
timeout 240 docker run --rm --name $C --memory 2g --cpus 2 -v "$here":/src:ro --tmpfs /run/user/1000:uid=1000,mode=700 node:22-bookworm bash -c '
  apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq --no-install-recommends gnome-keyring dbus dbus-x11 >/dev/null 2>&1 || { echo "FAIL install"; exit 1; }
  cp -r /src /home/node/w && chown -R node /home/node/w && cd /home/node/w && su node -c "
    export HOME=/home/node XDG_RUNTIME_DIR=/run/user/1000 HANDS_KEYCHAIN_TEST=1
    dbus-run-session -- bash -c \"printf invented | gnome-keyring-daemon --unlock --components=secrets >/dev/null 2>&1; sleep 1; node --test --test-reporter=tap test/keychain-live.test.mjs\""'
