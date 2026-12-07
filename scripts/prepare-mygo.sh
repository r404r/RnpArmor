#!/bin/sh
# Copy pinned MyGo v1.0.0-beta.4 and apply
# third_party/patches/mygo-v1.0.0-beta.4-*.patch. go.mod requires that
# version and replaces it with this copy, so a later plain go build uses
# the same tree as -modfile=out/go.mod. When the module cache does not
# already contain the pin, this downloads github.com/egoist/mygo@v1.0.0-beta.4
# and checks the upstream commit and go.sum. Patches are applied only to
# the build-local copy. The module cache is not patched.
# Patch paths may contain spaces. A newline in a patch path is not supported.
# Hash with sha256sum, or with shasum -a 256 where that is the system tool.
# An empty stamp is never treated as current and is never written.
# A matching patch stamp still rewrites out/go.mod and out/go.sum when
# go.mod or go.sum changed. That refresh does not recopy the patched tree.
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

if command -v sha256sum >/dev/null 2>&1; then
  hash_mode=sha256sum
elif command -v shasum >/dev/null 2>&1; then
  hash_mode=shasum
else
  echo "prepare-mygo: need sha256sum or shasum" >&2
  exit 1
fi

hash_one() {
  if [ "$hash_mode" = sha256sum ]; then
    sha256sum -- "$1"
  else
    shasum -a 256 -- "$1"
  fi
}

hash_digest() {
  printf '%s\n' "$1" | awk 'NR == 1 { print $1 }'
}

write_modfiles() {
  cp "$root/go.mod" "$modfile"
  cp "$root/go.sum" "$sumfile"
  if ! grep -q 'github.com/egoist/mygo =>' "$modfile"; then
    printf '\nreplace github.com/egoist/mygo => ./out/mygo-%s\n' "$version" >> "$modfile"
  fi
}

refresh_modfiles() {
  need=0
  if [ ! -f "$modfile" ] || [ ! -f "$sumfile" ]; then
    need=1
  elif ! cmp -s "$root/go.sum" "$sumfile"; then
    need=1
  else
    expected="$root/out/mygo-modfile.expected"
    cp "$root/go.mod" "$expected"
    if ! grep -q 'github.com/egoist/mygo =>' "$expected"; then
      printf '\nreplace github.com/egoist/mygo => ./out/mygo-%s\n' "$version" >> "$expected"
    fi
    if ! cmp -s "$expected" "$modfile"; then
      need=1
    fi
    rm -f "$expected"
  fi
  if [ "$need" -eq 1 ]; then
    write_modfiles
  fi
}

list="$root/out/mygo-patches.list"
listing="$root/out/mygo-patch-stamp.list"
mkdir -p "$root/out"
trap 'rm -f "$list" "$listing" "$root/out/mygo-modfile.expected"' EXIT
find "$root/third_party/patches" -name "mygo-${version}-*.patch" -type f -print | sort > "$list"
: > "$listing"
while IFS= read -r patch; do
  [ -n "$patch" ] || continue
  line=$(hash_one "$patch") || {
    echo "prepare-mygo: hash failed: $patch" >&2
    exit 1
  }
  digest=$(hash_digest "$line")
  if [ -z "$digest" ]; then
    echo "prepare-mygo: empty hash: $patch" >&2
    exit 1
  fi
  printf '%s  %s\n' "$digest" "$patch" >> "$listing"
done < "$list"
line=$(hash_one "$listing") || {
  echo "prepare-mygo: hash failed: patch stamp" >&2
  exit 1
}
stamp=$(hash_digest "$line")
if [ -z "$stamp" ]; then
  echo "prepare-mygo: empty patch stamp" >&2
  exit 1
fi
saved=
if [ -f "$dest/.rnparmor-stamp" ]; then
  saved=$(tr -d '[:space:]' < "$dest/.rnparmor-stamp")
fi
if [ -n "$saved" ] && [ "$saved" = "$stamp" ] && [ -d "$dest" ]; then
  refresh_modfiles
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
while IFS= read -r patch; do
  [ -n "$patch" ] || continue
  GIT_CEILING_DIRECTORIES="$root" git -C "$dest" apply --whitespace=nowarn "$patch"
done < "$list"
if [ -z "$stamp" ]; then
  echo "prepare-mygo: empty patch stamp" >&2
  exit 1
fi
printf '%s\n' "$stamp" > "$dest/.rnparmor-stamp"
write_modfiles
