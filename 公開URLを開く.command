#!/bin/zsh
set -eu
if (( $# == 0 )); then
  address='https://site-signal-127.onrender.com/'
  print -r -- "$address"
  exec /usr/bin/open "$address"
fi
if (( $# != 1 )) || [[ "$1" != --cloudflare ]]; then
  print -u2 -- '使い方: 公開URLを開く.command [--cloudflare]'
  exit 2
fi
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
