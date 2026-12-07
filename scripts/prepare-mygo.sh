#!/bin/sh
# Copy pinned MyGo v1.0.0-beta.4 and apply
# third_party/patches/mygo-v1.0.0-beta.4-*.patch. go.mod requires that
# version and replaces it with this copy, so a later plain go build uses
# the same tree as -modfile=out/go.mod. When the module cache does not
# already contain the pin, this downloads github.com/egoist/mygo@v1.0.0-beta.4
# and checks the upstream commit and go.sum. Patches are applied only to
# the build-local copy. The module cache is not patched.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"
version=v1.0.0-beta.4
upstream=12323e4996822ab48ca39cf56a5913c7936841aa
dest="$root/out/mygo-${version}"
modfile="$root/out/go.mod"
sumfile="$root/out/go.sum"

json_string() {
  printf '%s' "$1" | tr -d '\n\r' | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p"
}

json_sum() {
  printf '%s' "$1" | tr -d '\n\r' | sed -n 's/.*"Sum"[[:space:]]*:[[:space:]]*"\([^"]*\)".*"GoModSum".*/\1/p'
}

stamp=$(find "$root/third_party/patches" -name "mygo-${version}-*.patch" -type f -print | sort | xargs sha256sum | sha256sum | awk '{print $1}')
if [ -f "$dest/.rnparmor-stamp" ] && [ "$(cat "$dest/.rnparmor-stamp")" = "$stamp" ] && [ -f "$modfile" ]; then
  exit 0
fi

modcache=${GOMODCACHE:-$(go env GOMODCACHE)}
src="$modcache/github.com/egoist/mygo@${version}"
if [ ! -d "$src" ]; then
  if ! json=$(go mod download -json "github.com/egoist/mygo@${version}"); then
    echo "prepare-mygo: cannot download github.com/egoist/mygo@${version}" >&2
    exit 1
  fi
  got_version=$(json_string "$json" Version)
  got_hash=$(json_string "$json" Hash)
  got_sum=$(json_sum "$json")
  got_dir=$(json_string "$json" Dir)
  want_sum=$(awk -v v="$version" '$1 == "github.com/egoist/mygo" && $2 == v { print $3; exit }' "$root/go.sum")
  if [ "$got_version" != "$version" ] || [ "$got_hash" != "$upstream" ] || [ -z "$want_sum" ] || [ "$got_sum" != "$want_sum" ] || [ -z "$got_dir" ] || [ ! -d "$got_dir" ]; then
    echo "prepare-mygo: pinned download mismatch version=$got_version hash=$got_hash sum=$got_sum dir=$got_dir" >&2
    exit 1
  fi
  case "$got_dir" in
    "$dest"|"$dest"/*)
      echo "prepare-mygo: download resolved the patched tree" >&2
      exit 1
      ;;
  esac
  src=$got_dir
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
