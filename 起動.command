#!/bin/bash
cd "$(dirname "$0")" || exit 1
shopt -s nullglob
for candidate in "$HOME"/.nvm/versions/node/v24.*/bin/node "$(command -v node)"; do
  if [[ -x "$candidate" ]] && "$candidate" -e 'process.exit(Number(process.versions.node.split(".")[0])>=24?0:1)'; then
    "$candidate" scripts/start.mjs --open
    result=$?
    if [[ $result -ne 0 ]]; then read -r -p 'Enterキーで閉じます。'; fi
    exit "$result"
  fi
done
echo 'Node.js 24 以上をインストールしてください。'
read -r -p 'Enterキーで閉じます。'
exit 1
