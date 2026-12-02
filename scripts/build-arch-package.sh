#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
  printf 'Usage: %s <Mosaic_VERSION_amd64.deb> <output-directory>\n' "$0" >&2
  exit 2
fi

deb=$(realpath "$1")
deb_name=${deb##*/}
if [[ ! "$deb_name" =~ ^Mosaic_([0-9]+\.[0-9]+\.[0-9]+)_amd64\.deb$ ]]; then
  printf 'Unexpected Mosaic package name: %s\n' "$deb_name" >&2
  exit 2
fi
version=${BASH_REMATCH[1]}
repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work_dir=$(mktemp -d)
trap 'rm -rf -- "$work_dir"' EXIT

cp -- "$deb" "$work_dir/$deb_name"
checksum=$(sha256sum "$work_dir/$deb_name")
checksum=${checksum%% *}
sed -e "s/^pkgver=.*/pkgver=$version/" \
  -e "s/^sha256sums_x86_64=.*/sha256sums_x86_64=('$checksum')/" \
  "$repo_dir/packaging/aur/mosaic-vpn-bin/PKGBUILD" > "$work_dir/PKGBUILD"

docker run --rm --network none --user "$(id -u):$(id -g)" \
  --env HOME=/tmp --volume "$work_dir:/build" --workdir /build \
  archlinux:base-devel makepkg --nodeps --noconfirm

mkdir -p -- "$2"
cp -- "$work_dir/mosaic-vpn-bin-$version-1-x86_64.pkg.tar.zst" "$2/"
