#!/usr/bin/env bash
# Close the open issues linked to the PRs that a published release contains,
# with a "Fixed in <tag>" comment.
#
# usage: close-released-issues.sh <tag>
# env:   GH_REPO  owner/name (required)
#        DRY_RUN  set to print what would be closed without changing anything
set -euo pipefail

tag=${1:?usage: $0 <tag>}
repo=${GH_REPO:?GH_REPO must be set to owner/name}

release=$(gh release view "$tag" --repo "$repo" --json publishedAt,url)
published=$(jq -r .publishedAt <<<"$release")
url=$(jq -r .url <<<"$release")

prev=$(gh release list --repo "$repo" --exclude-drafts --exclude-pre-releases --limit 1000 \
         --json tagName,publishedAt |
       jq -r --arg p "$published" \
         '[.[] | select(.publishedAt < $p)] | sort_by(.publishedAt) | last | .tagName // empty')
if [[ -z $prev ]]; then
  echo "no previous release before $tag"
  exit 0
fi

shas=$(gh api --paginate "repos/$repo/compare/$prev...$tag" --jq '.commits[].sha')

# set -e is off inside $(...) and a loop's status is its last command's,
# so every gh call in a loop exits on failure itself
prs=$(for sha in $shas; do
        gh api "repos/$repo/commits/$sha/pulls" --jq '.[] | select(.merged_at != null) | .number' || exit 1
      done | sort -un)

# shellcheck disable=SC2016 # GraphQL variables, not shell
query='query($owner: String!, $name: String!, $pr: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $pr) {
      closingIssuesReferences(first: 50) {
        nodes { number state repository { nameWithOwner } }
      }
    }
  }
}'

# one "<owner/name> <number> <state>" line per linked issue, deduplicated
issues=$(for pr in $prs; do
           gh api graphql -f query="$query" -f owner="${repo%/*}" -f name="${repo#*/}" -F pr="$pr" \
             --jq '.data.repository.pullRequest.closingIssuesReferences.nodes[] |
                   "\(.repository.nameWithOwner) \(.number) \(.state)"' || exit 1
         done | sort -u -k2,2n -k1,1)

echo "$tag: $(wc -w <<<"$prs" | tr -d ' ') PRs since $prev"

while read -r issue_repo number state; do
  [[ -n $number ]] || continue
  if [[ $issue_repo != "$repo" ]]; then
    echo "#$number skip: other repo $issue_repo"
  elif [[ $state != OPEN ]]; then
    echo "#$number skip: $state"
  elif [[ -n ${DRY_RUN:-} ]]; then
    echo "#$number would close"
  else
    gh issue close "$number" --repo "$repo" --reason completed --comment "Fixed in [$tag]($url)" </dev/null
    echo "#$number close"
  fi
done <<<"$issues"
