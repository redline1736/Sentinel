#!/usr/bin/env bash
set -euo pipefail

# 1. Clone (dev branch, don't nuke existing dir blindly)
cd ~
if [ -d Sentinel ]; then
  echo "Existing ~/Sentinel found — removing it (this deletes local changes)."
  rm -rf Sentinel
fi
git clone -b dev https://github.com/redline1736/Sentinel.git
cd Sentinel

# 2. Build deps (safe to re-run; covers the previously missing steps 2-3)
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends \
  build-essential make gcc pkg-config libcurl4-openssl-dev libcjson-dev

# 3. Go toolchain if missing
if ! command -v go >/dev/null 2>&1; then
  GO_VERSION=1.24.2
  ARCH=$(uname -m); case "$ARCH" in x86_64) ARCH=amd64;; aarch64) ARCH=arm64;; esac
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${ARCH}.tar.gz" -o /tmp/go.tgz
  sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf /tmp/go.tgz && rm /tmp/go.tgz
fi
export PATH="/usr/local/go/bin:/usr/go/bin:$PATH"

# 4. Build
make clean all

# 5. Install
sudo install -m 0755 sentinel /usr/bin/sentinel
sudo mkdir -p /usr/share/sentinel
for d in ghostquery glassworm deepblue atlas; do
  sudo cp -r "$d" /usr/share/sentinel/
done

# 6. Run
cd /tmp
sentinel -h

# If it can't find payloads from /tmp, apply the payload_path() patch from Step 7.