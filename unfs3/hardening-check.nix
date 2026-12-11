# Untrusted clients must stay inside the rw export: no sibling-prefix exports,
# no symlink escapes, no setuid/setgid files.
{ pkgs, unfs3 }:

pkgs.runCommandCC "check-unfs3-hardening" {
  buildInputs = [ pkgs.libnfs ];
} ''
  $CC -Wall -Werror -o client ${./hardening-client.c} -lnfs
  mkdir work && cd work
  bash ${./hardening-check.sh} ${unfs3}/bin/unfsd ../client
  touch $out
''
