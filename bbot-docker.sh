#!/usr/bin/env bash
# OUTPUTS SCAN DATA TO ~/.bbot/scans

image="blacklanternsecurity/bbot:stable"

# Run the image built for this machine's architecture if one is published, and the linux/amd64
# image (under emulation) if not.
case "$(uname -m)" in
    arm64 | aarch64) arch="arm64" ;;
    *) arch="amd64" ;;
esac
platform="linux/amd64"
if [ "$arch" != "amd64" ] && docker manifest inspect "$image" 2>/dev/null | grep -q "\"architecture\": \"$arch\""; then
    platform="linux/$arch"
fi

docker run --rm -it -v "$HOME/.bbot/scans:/root/.bbot/scans" -v "$HOME/.config/bbot:/root/.config/bbot" --platform "$platform" "$image" "$@"
