#!/bin/bash
set -euo pipefail

cd ..

git clone --depth 1 https://github.com/yonaskolb/XcodeGen.git

cd XcodeGen

swift run xcodegen -s ../SampleApp/project.yml
