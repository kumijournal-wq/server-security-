#!/bin/zsh
set -eu
cd -- "${0:A:h}"
address_file=.runtime/cloudflare/public-url.txt
if [[ -r "$address_file" ]]; then
  address=$(<"$address_file")
  if [[ "$address" =~ '^https://[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com/?$' ]]; then
    print -r -- "$address"
    exec /usr/bin/open "$address"
  fi
fi
print -u2 -- '公開URLを取得できませんでした。Cloudflareの公開サービスが起動するまでお待ちください。'
exit 1
