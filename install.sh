#!/usr/bin/env bash
# Installs for the current user only. No sudo. Undo with: ./install.sh --uninstall
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
app="$HOME/.local/share/tattlebox"
bin="$HOME/.local/bin/tattlebox"

if [[ "${1:-}" == "--uninstall" ]]; then
  rm -f "$bin" "$app/tattlebox" "$app/box/Containerfile" "$app/box/proxy.py" "$app/box/need" "$app/box/Basefile" "$app/box/versions.json"
  rmdir "$app/box" "$app" 2>/dev/null || true
  echo "Removed. Receipts, settings, the image and the saved login are kept; see the README to delete them."
  exit 0
fi

for tool in python3 podman git; do
  command -v "$tool" >/dev/null || { echo "Please install $tool first." >&2; exit 1; }
done
mkdir -p "$app/box" "$(dirname "$bin")"
install -m 755 "$here/tattlebox" "$app/tattlebox"
install -m 644 "$here/box/Basefile" "$here/box/versions.json" "$here/box/Containerfile" "$here/box/proxy.py" "$app/box/"
install -m 755 "$here/box/need" "$app/box/"
ln -sfn "$app/tattlebox" "$bin"
echo "Installed. cd into a project and run: tattlebox"
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo "Note: add $HOME/.local/bin to your PATH." ;; esac
