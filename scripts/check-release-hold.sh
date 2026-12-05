#!/usr/bin/env bash
# check-release-hold.sh <package-dir>
#
# Fails when <package-dir>/RELEASE_HOLD exists, so a package that carries
# unreleased work is not published by accident from a guarded checkout.
#
# Exit codes: 0 no hold, 1 hold present, 2 usage error or not a directory.
#
# Where it runs:
#   - .github/workflows/release.yml, directly after checkout in the npm
#     publish job, for the package the release tag names.
#   - a package's own `prepublishOnly` script, for an ordinary
#     `npm publish` from the package directory.
#
# Lifting a hold: a reviewed release PR deletes the marker and removes the
# directory from HELD in scripts/check-release-hold.test.js. There is no
# override flag or environment variable. This script cannot establish that a
# review took place.
#
# Limits. This prevents accidental publication from a guarded checkout. It is
# not a registry-enforced restriction:
#   - `npm publish --ignore-scripts`, or publishing a prebuilt tarball, skips
#     `prepublishOnly`.
#   - A tag-triggered workflow run uses the workflow file at the tag's commit.
#     Commits that predate this guard are not protected, including earlier
#     commits that already contain the unreleased commands. Do not tag those.
#   - Maintenance branches cut from a published tag carry no marker. Keep
#     unreleased commands out of them.

set -euo pipefail

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "usage: check-release-hold.sh <package-dir>" >&2
  exit 2
fi

dir="$1"
if [ ! -d "$dir" ]; then
  echo "check-release-hold: not a directory: $dir" >&2
  exit 2
fi

marker="$dir/RELEASE_HOLD"

# -L catches a dangling symlink, which -e reports as absent.
if [[ -e "$marker" || -L "$marker" ]]; then
  echo "RELEASE HOLD: $dir must not be published from this checkout." >&2
  # Print the reason only from a plain, readable, non-empty file. Never read
  # a directory, a symlink target or a FIFO.
  if [[ ! -L "$marker" && -f "$marker" && -r "$marker" && -s "$marker" ]]; then
    cat "$marker" >&2
  else
    echo "A RELEASE_HOLD marker is present; it carries no readable reason." >&2
  fi
  exit 1
fi

echo "no release hold: $dir"
