# Unprivileged unfsd must let the owner write a file whose mode dropped owner
# write after CREATE: the macOS client does exactly this for `cp <0444 file>`.
{ pkgs, unfs3 }:

pkgs.runCommandCC "check-unfs3-owner-write" {
  buildInputs = [ pkgs.libnfs ];
} ''
  set -euo pipefail
  $CC -Wall -Werror -o client ${./owner-write-client.c} -lnfs

  mkdir export
  printf '"%s" 127.0.0.1(rw,insecure,no_root_squash)\n' "$PWD/export" > exports
  ${unfs3}/bin/unfsd -u -d -e "$PWD/exports" -n 12049 -m 12048 -t -p -s -l 127.0.0.1 &
  unfsd=$!
  for _ in $(seq 100); do
    (exec 3<>/dev/tcp/127.0.0.1/12049 && exec 4<>/dev/tcp/127.0.0.1/12048) 2>/dev/null && break
    sleep 0.1
  done

  ./client "$PWD/export" 12049 12048 ro payload
  kill "$unfsd"

  test "$(cat export/ro)" = payload
  test "$(stat -c %a export/ro)" = 444
  touch $out
''
