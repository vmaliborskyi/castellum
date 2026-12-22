#!/usr/bin/env bash
# Puts the Dart SDK of the version given as $1 (e.g. 3.14.5) on PATH for
# the following CI steps. The SDK is downloaded once from the official
# Dart archive into $HOME/tools/dart-<version>, its SHA-256 checked against
# the archive's checksum file, and reused by later runs.
set -euo pipefail
V="${1:?Dart SDK version required}"
DIR="$HOME/tools/dart-$V/dart-sdk"
if [ ! -x "$DIR/bin/dart" ]; then
  B="https://storage.googleapis.com/dart-archive/channels/stable/release/$V/sdk/dartsdk-linux-x64-release.zip"
  T="$(mktemp -d)"
  curl -sfL "$B" -o "$T/sdk.zip"
  curl -sfL "$B.sha256sum" -o "$T/sum"
  echo "$(cut -d' ' -f1 "$T/sum")  $T/sdk.zip" | sha256sum -c -
  rm -rf "$HOME/tools/dart-$V"; mkdir -p "$HOME/tools/dart-$V"
  unzip -q "$T/sdk.zip" -d "$HOME/tools/dart-$V"
  rm -rf "$T"
fi
echo "$DIR/bin" >> "$GITHUB_PATH"
"$DIR/bin/dart" --version
