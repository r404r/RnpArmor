#!/bin/sh
# Copy pinned MyGo v1.0.0-beta.4 out of the module cache and apply
# third_party/patches/mygo-v1.0.0-beta.4-*.patch. go.mod requires that
# version and replaces it with this copy, so a later plain go build uses
# the same tree as -modfile=out/go.mod. This does not modify the module cache.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"
version=v1.0.0-beta.4
modcache=${GOMODCACHE:-$(go env GOMODCACHE)}
src="$modcache/github.com/egoist/mygo@${version}"
dest="$root/out/mygo-${version}"
modfile="$root/out/go.mod"
sumfile="$root/out/go.sum"
if [ ! -d "$src" ]; then
  echo "prepare-mygo: missing $src" >&2
  exit 1
fi
stamp=$(find "$root/third_party/patches" -name "mygo-${version}-*.patch" -type f -print | sort | xargs sha256sum | sha256sum | awk '{print $1}')
if [ -f "$dest/.rnparmor-stamp" ] && [ "$(cat "$dest/.rnparmor-stamp")" = "$stamp" ] && [ -f "$modfile" ]; then
  exit 0
fi
rm -rf "$dest"
mkdir -p "$root/out"
cp -a "$src" "$dest"
chmod -R u+w "$dest"
# dest is inside this repository. Stop git from using that checkout, or
# apply skips every path that is not a file of RnpArmor itself.
find "$root/third_party/patches" -name "mygo-${version}-*.patch" -type f -print | sort > "$root/out/mygo-patches.list"
while IFS= read -r patch; do
  GIT_CEILING_DIRECTORIES="$root" git -C "$dest" apply --whitespace=nowarn "$patch"
done < "$root/out/mygo-patches.list"
rm -f "$root/out/mygo-patches.list"
printf '%s\n' "$stamp" > "$dest/.rnparmor-stamp"
cp "$root/go.mod" "$modfile"
cp "$root/go.sum" "$sumfile"
if ! grep -q 'github.com/egoist/mygo =>' "$modfile"; then
  printf '\nreplace github.com/egoist/mygo => ./out/mygo-%s\n' "$version" >> "$modfile"
fi
