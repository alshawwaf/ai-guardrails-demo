#!/usr/bin/env bash
# Push a tested image to the registry. Only the publish job of .github/workflows/ci.yml
# runs this, for a commit on main or a version tag.
#
#   publish_image.sh LOCAL_IMAGE
#
# Pushes REGISTRY_IMAGE with these tags:
#   the commit    always
#   1.2.3         for the git tag v1.2.3
#   latest        when the commit is on main, and is not older than the published one:
#                 two runs can finish in the wrong order
#
# Needs docker (signed in), gh with GH_TOKEN, and REGISTRY_IMAGE, GITHUB_REPOSITORY,
# GITHUB_SHA, GITHUB_REF.
set -euo pipefail

local_image="$1"
: "${REGISTRY_IMAGE:?}" "${GITHUB_REPOSITORY:?}" "${GITHUB_SHA:?}" "${GITHUB_REF:?}"

# How commit $2 relates to commit $1: ahead, behind, identical or diverged.
compare() {
  gh api "repos/$GITHUB_REPOSITORY/compare/$1...$2" --jq .status
}

tags=("$GITHUB_SHA")
case "$GITHUB_REF" in
  refs/tags/v*) tags+=("${GITHUB_REF#refs/tags/v}") ;;
  refs/heads/main) ;;
  *) echo "Images are published for main and for version tags only, not for $GITHUB_REF." >&2; exit 1 ;;
esac

on_main="$(compare main "$GITHUB_SHA")"
case "$on_main" in
  identical | behind)
    # Empty for a first image, or for one from before this label existed.
    published="$(docker buildx imagetools inspect "$REGISTRY_IMAGE:latest" \
      --format '{{ index .Image.Config.Labels "org.opencontainers.image.revision" }}' 2>/dev/null || true)"
    relation=unknown
    if [[ "$published" =~ ^[0-9a-f]{40}$ ]]; then
      # A commit that the repository no longer has cannot be newer.
      relation="$(compare "$published" "$GITHUB_SHA")" || relation=unknown
    fi
    if [ "$relation" = behind ]; then
      echo "latest stays at $published, which is newer."
    else
      tags+=(latest)
    fi
    ;;
  *) echo "This commit is not on main, so latest stays as it is." ;;
esac

# latest goes last: when it moves, the tag of the commit exists already.
for tag in "${tags[@]}"; do
  docker tag "$local_image" "$REGISTRY_IMAGE:$tag"
  docker push "$REGISTRY_IMAGE:$tag"
done
echo "Published $REGISTRY_IMAGE: ${tags[*]}"
