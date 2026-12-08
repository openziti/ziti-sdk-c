#!/usr/bin/env bash
# Install ziti CLI releases side by side, one directory per release.
#
#   install-ziti-clis.sh <install dir> <JSON array of version specs>
#
# A spec is what openziti/ziti/setup-cli takes as its `version`: "stable", "active-lts", "maint-lts",
# or a release tag / tag regex such as "v1.6" or "v2.0.[0-9]+$" (the latest matching release; pre-releases
# included). The spec must be followed by "." or "-" or the end of the tag: "v2.1" matches v2.1.0-pre4 and v2.1.3,
# not v2.10.0.
# setup-cli cannot be used for this: it unpacks into one fixed directory, so it installs one version only,
# and an action cannot be called once per element of a list.
#
# Prints "<release tag> <path to the ziti executable>" for each release to stdout, progress goes to stderr.
# Needs gh (authenticated), jq, and tar or unzip.
#
# A native jq.exe on Windows ends its output lines with CRLF, so everything jq prints goes through tr -d '\r'.
set -euo pipefail

dest=$1
specs=$2
repo=openziti/ziti

case "${RUNNER_OS:-$(uname -s)}" in
  Linux) os=linux ;;
  macOS|Darwin) os=darwin ;;
  Windows|MINGW*|MSYS*) os=windows ;;
  *) echo "unsupported OS ${RUNNER_OS:-$(uname -s)}" >&2; exit 1 ;;
esac
arch=$(uname -m)
if [[ $arch == x86_64 ]]; then arch=amd64; elif [[ $arch == aarch64 ]]; then arch=arm64; fi
ext=""
if [[ $os == windows ]]; then ext=".exe"; fi

# the release tag a spec stands for
resolve() {
  local spec=$1 tag="" key minor
  case $spec in
    stable)
      tag=$(gh release view --repo "$repo" --json tagName --jq .tagName) ;;
    active-lts|maint-lts)
      key=active
      if [[ $spec == maint-lts ]]; then key=maintenance; fi
      minor=$(gh api "repos/$repo/contents/lts-versions.json" -H "Accept: application/vnd.github.raw" | jq -r ".${key} // empty" | tr -d '\r')
      if [[ -z $minor ]]; then echo "no ${key} entry in lts-versions.json" >&2; return 1; fi
      tag=$(gh release list --repo "$repo" --limit 200 --json tagName,isPrerelease,publishedAt \
              --jq 'sort_by(.publishedAt) | .[] | select(.isPrerelease==false) | .tagName' | grep -E "^v${minor}\." | tail -1) || true ;;
    *)
      tag=$(gh release list --repo "$repo" --limit 200 --json tagName,publishedAt \
              --jq 'sort_by(.publishedAt) | .[].tagName' | grep -E "^${spec}([.-]|\$)" | tail -1) || true ;;
  esac
  if [[ -z $tag ]]; then echo "no release matches ${spec}" >&2; return 1; fi
  echo "$tag"
}

mkdir -p "$dest"
seen=" "
count=0
while IFS= read -r spec; do
  tag=$(resolve "$spec")
  echo "ziti '$spec' -> $tag" >&2
  if [[ $seen == *" $tag "* ]]; then
    echo "$tag is already installed, skipping '$spec'" >&2
    continue
  fi
  seen+="$tag "

  dir=$dest/$tag
  bundle=$dest/$tag.bundle
  mkdir -p "$dir"
  gh release download "$tag" --repo "$repo" --pattern "ziti-${os}-${arch}-*" --output "$bundle" >&2
  if [[ $os == windows ]]; then
    unzip -q -d "$dir" "$bundle" >&2
  else
    tar -xpf "$bundle" -C "$dir"
  fi
  rm -f "$bundle"
  "$dir/ziti$ext" version >&2

  echo "$tag $dir/ziti$ext"
  count=$((count + 1))
done < <(jq -r '.[]' <<<"$specs" | tr -d '\r')

if [[ $count -eq 0 ]]; then echo "no ziti versions to install in: $specs" >&2; exit 1; fi
