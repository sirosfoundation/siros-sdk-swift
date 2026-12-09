#!/bin/bash
set -euo pipefail

cd ..

# On a release tag (v0.21.0), the version comes from the tag, so a stale
# MARKETING_VERSION in project.yml cannot ship under the wrong number.
# Xcode Cloud sets CI_TAG on tag-triggered builds and sets the build
# number itself.
if [ -n "${CI_TAG:-}" ]; then
    if [[ ! "$CI_TAG" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
        echo "error: tag '$CI_TAG' is not of the form vX.Y.Z" >&2
        exit 1
    fi
    version="${BASH_REMATCH[1]}"
    sed -i '' -E "s/^([[:space:]]*MARKETING_VERSION:).*/\1 \"${version}\"/" project.yml
    grep -q "MARKETING_VERSION: \"${version}\"" project.yml || {
        echo "error: could not set MARKETING_VERSION in project.yml" >&2
        exit 1
    }
    echo "MARKETING_VERSION=${version}"
fi

# Pinned: every build otherwise compiles whatever is on the default branch.
git clone --depth 1 --branch 2.49.0 https://github.com/yonaskolb/XcodeGen.git

cd XcodeGen

swift run xcodegen -s ../project.yml

