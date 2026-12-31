#!/bin/sh
# Runs a worker and a caller on this machine, over loopback, and makes one
# call the grant allows and one it refuses. Everything is kept in a
# temporary directory that is removed at the end.
#
#   scripts/demo.sh                 uses plink from PATH
#   PLINK=target/debug/plink scripts/demo.sh

set -eu

plink=$(command -v "${PLINK:-plink}") || {
    echo "demo: plink was not found. Build it with 'cargo build' and set PLINK=target/debug/plink" >&2
    exit 1
}
case $plink in
/*) ;;
*) plink=$PWD/$plink ;;
esac

tmp=$(mktemp -d)
worker=
cleanup() {
    [ -n "$worker" ] && kill "$worker" 2>/dev/null && wait "$worker" 2>/dev/null
    rm -rf "$tmp"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }

mkdir "$tmp/shared"
echo "field notes" >"$tmp/shared/notes.txt"
echo "not shared" >"$tmp/shared/private.txt"

step "The caller prints its endpoint ID"
caller=$("$plink" id --dir "$tmp/caller" 2>/dev/null)
echo "$caller"

step "The worker shares one file with it: five calls, for ten minutes"
"$plink" share --dir "$tmp/worker" --bind 127.0.0.1:0 --to "$caller" \
    --tool read_file --arg read_file:path=notes.txt --calls 5 --ttl 10m \
    -- "$plink" toolbox --files "$tmp/shared" >"$tmp/ready" 2>"$tmp/worker.log" &
worker=$!

tries=0
until [ -s "$tmp/ready" ]; do
    tries=$((tries + 1))
    if [ "$tries" -gt 100 ] || ! kill -0 "$worker" 2>/dev/null; then
        echo "demo: the worker did not start:" >&2
        cat "$tmp/worker.log" >&2
        exit 1
    fi
    sleep 0.1
done
invite=$(sed -n 's/.*"invite":"\([^"]*\)".*/\1/p' "$tmp/ready")
echo "invite: $(printf '%s' "$invite" | cut -c 1-60)..."

read_file() {
    printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"%s"}}}\n' "$1" |
        "$plink" connect "$invite" --dir "$tmp/caller" --bind 127.0.0.1:0 2>>"$tmp/caller.log"
}

step "The caller reads notes.txt, which the grant allows"
allowed=$(read_file notes.txt)
echo "$allowed"

step "The caller reads private.txt, which the grant does not allow"
refused=$(read_file private.txt)
echo "$refused"

step "Result"
case $allowed in
*"field notes"*) ;;
*)
    echo "demo: FAILED: the allowed call did not return the file" >&2
    cat "$tmp/worker.log" "$tmp/caller.log" >&2
    exit 1
    ;;
esac
case $refused in
*"not shared"*)
    echo "demo: FAILED: the refused call returned the file" >&2
    exit 1
    ;;
*REFUSED*) ;;
*)
    echo "demo: FAILED: the second call was not refused" >&2
    exit 1
    ;;
esac
echo "ok: the allowed call returned the file, and the other was refused by the gate"
