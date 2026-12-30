#!/bin/sh
# Each patch here takes one defence out. This looks whether TestSecurity still notices all of them.
#
#   sh patches/check.sh                      applies each patch to a copy, and expects what the patch says
#   sh patches/check.sh patches/01*.patch    only this one
#   sh patches/check.sh fits                 only looks whether each patch still fits the code, in a second
#
# To try one yourself:   git apply patches/01*.patch && go test ./app -run TestSecurity
# And to take it back:   git apply -R patches/01*.patch
set -eu
cd "$(dirname "$0")/.."

if [ "${1-}" = fits ]; then
	result=0
	for patch in patches/*.patch; do
		git apply --check "$patch" || { echo "$patch no longer fits the code"; result=1; }
	done
	exit $result
fi

if [ "${1-}" != one ]; then
	[ $# -gt 0 ] || set -- patches/*.patch
	# Three at a time, because each starts a MySQL of its own.
	printf '%s\n' "$@" | xargs -n 1 -P 3 sh patches/check.sh one
	exit
fi

patch=$2
copy=$(mktemp -d)
trap 'rm -rf "$copy"' EXIT
cp -R go.mod go.sum main.go compose.yaml app "$copy"
git -C "$copy" init -q # so that git looks for the files there
git -C "$copy" apply "$PWD/$patch" || { echo "MISFIT  $patch no longer fits the code"; exit 1; }

want=$(sed -n 's/^Expect: //p' "$patch")
# Without GITHUB_ACTIONS, the failures that we want do not get into the summary of the run.
if (cd "$copy" && GITHUB_ACTIONS="" go test -count=1 -run '^TestSecurity$' ./app) >"$copy/report" 2>&1; then
	echo "MISSED  $patch: TestSecurity is green"
	exit 1
fi
# The IDs of all attacks that succeeded, and "snapshot" if the permissions are others.
got=$(sed -n -e 's/^ *BROKEN  \(GHX-[A-Z]*-[0-9]*\).*/\1/p' -e 's/.*the permissions differ from the snapshot.*/snapshot/p' "$copy/report" |
	sort -u | xargs)
if [ "$got" != "$want" ]; then
	cat "$copy/report"
	echo "WRONG   $patch: want $want, got ${got:-something else, see above}"
	exit 1
fi
echo "NOTICED $patch: $got"
