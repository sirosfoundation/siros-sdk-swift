#!/bin/bash
set -euo pipefail

cd ..

# Pinned: every build otherwise compiles whatever is on the default branch.
git clone --depth 1 --branch 2.49.0 https://github.com/yonaskolb/XcodeGen.git

cd XcodeGen

swift run xcodegen -s ../project.yml

cd ..

# We do this ourselves, because Xcode Cloud will not resolve
# dependencies when Package.swift is missing. (Which it is, because of XcodeGen.)
xcodebuild -resolvePackageDependencies \
    -project SirosSampleApp.xcodeproj \
    -scheme SirosSampleApp \
    -derivedDataPath /Volumes/workspace/DerivedData
