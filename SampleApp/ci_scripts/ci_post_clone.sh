#!/bin/bash
set -euo pipefail

cd ..

# Pinned: every build otherwise compiles whatever is on the default branch.
git clone --depth 1 --branch 2.49.0 https://github.com/yonaskolb/XcodeGen.git

cd XcodeGen

swift run xcodegen -s ../project.yml
