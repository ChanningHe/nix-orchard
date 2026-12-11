# Untrusted NFS clients (root builds in the guest) must not reach outside the
# rw export, and must not mint setuid/setgid files on the host.
# usage: hardening-check.sh <unfsd> <client>   (runs in an empty directory)
set -uo pipefail
unfsd=$1 client=$2
failed=0

expect() {
  local name=$1 want=$2 got=$3
  if [ "$got" = "$want" ]; then
    echo "PASS $name"
  else
    echo "FAIL $name: want '$want', got '$got'"
    failed=1
  fi
}

mkdir -p store/out/d store/outx outside
printf original > store/out.lock
printf '"%s" 127.0.0.1(ro,insecure,no_root_squash)\n' "$PWD/store" > exports
printf '"%s" 127.0.0.1(rw,insecure,no_root_squash)\n' "$PWD/store/out" >> exports

# usage: start [VAR=value...]   (environment for unfsd)
start() {
  env "$@" "$unfsd" -u -d -e "$PWD/exports" -n 12049 -m 12048 -t -p -s -l 127.0.0.1 &
  pid=$!
  for _ in $(seq 100); do
    (exec 3<>/dev/tcp/127.0.0.1/12049 && exec 4<>/dev/tcp/127.0.0.1/12048) 2>/dev/null && break
    sleep 0.1
  done
}
stop() { kill $pid; wait $pid 2>/dev/null; }
start
trap 'kill $pid' EXIT

nfs() { "$client" "$1" 12049 12048 "${@:2}" || exit 1; }
ro=$PWD/store rw=$PWD/store/out

nfs "$rw" create d/f payload
expect "rw export still writable below its root" payload "$(cat store/out/d/f 2>&1)"

nfs "$ro" write out.lock evil
expect "export match stops at a path component (NFS)" original "$(cat store/out.lock)"

nfs "$PWD/store/outx" create f evil
expect "export match stops at a path component (MOUNT)" absent "$(test -e store/outx/f && echo present || echo absent)"

printf secret > outside/chm && chmod 0400 outside/chm
nfs "$rw" link-chmod "$PWD/outside/chm"
expect "SETATTR mode on a symlink leaves its target alone" 400 "$(stat -c %a outside/chm)"
rm store/out/l

printf secret > outside/trunc
nfs "$rw" link-truncate "$PWD/outside/trunc"
expect "SETATTR size on a symlink leaves its target alone" secret "$(cat outside/trunc)"
rm store/out/l

printf secret > outside/creat
nfs "$rw" link-create "$PWD/outside/creat"
expect "CREATE over a symlink leaves its target alone" secret "$(cat outside/creat)"
rm store/out/l

mkdir outside/dir
nfs "$rw" link-dir "$PWD/outside/dir"
expect "a symlink handle is not a directory" absent "$(test -e outside/dir/x && echo present || echo absent)"
rm store/out/l

mkdir outside/list && printf secret > outside/list/secret
nfs "$rw" link-readdir "$PWD/outside/list" > readdir.out
expect "READDIR on a symlink handle lists nothing outside" absent "$(grep -qx 'entry secret' readdir.out && echo present || echo absent)"
rm store/out/l

mkdir outside/forge
nfs "$rw" link-forge "$PWD/outside" $(stat -c '%d %i' outside/forge) > forge.out
expect "a forged handle through a symlink does not resolve" refused "$(grep -q '^link-forge getattr: nfsstat3 0$' forge.out && echo resolved || echo refused)"
expect "a forged handle through a symlink is not a directory" absent "$(test -e outside/forge/x && echo present || echo absent)"
rm store/out/l

mkdir store/out/empty
nfs "$rw/empty" rmdir-dot -
expect "RMDIR . keeps the directory" present "$(test -d store/out/empty && echo present || echo absent)"

nfs "$rw" create-mode suid 6755
expect "CREATE drops setuid/setgid" 755 "$(stat -c %a store/out/suid)"

nfs "$rw" create-mode plain 0644
nfs "$rw" chmod plain 6755
expect "SETATTR drops setuid/setgid" 755 "$(stat -c %a store/out/plain)"

# A restored VM snapshot brings back handles of an earlier unfsd; they come
# back through a preload file recorded at capture time.
mkdir -p store/out/x/y store/out/sub/forge store/out/esc/dir
for f in target dot empty rel; do printf t > store/out/x/y/$f; done
stop
start UNFSD_FH_RECORD="$PWD/fh.rec"
for f in target dot empty rel; do nfs "$rw" write x/y/$f t; done
nfs "$rw" create sub/forge/seen t
nfs "$rw" create esc/dir/seen t
stop
mv store/out/sub outside/sub && ln -s ../../outside/sub store/out/sub
mv store/out/esc outside/esc
# usage: entry <recorded path> <preloaded path>: the recorded dev ino gen
entry() { echo "$(grep -E " $1\$" fh.rec | head -1 | cut -d' ' -f1-3) $2"; }
{
  entry "$rw/x/y/target" "$rw/x/y/target"
  entry "$rw/sub/forge" "$rw/sub/forge"
  entry "$rw/esc/dir" "$rw/x/../../../outside/esc/dir"
  entry "$rw/x/y/dot" "$rw/x/./y/dot"
  entry "$rw/x/y/empty" "$rw/x//y/empty"
  entry "$rw/x/y/rel" "${rw#/}/x/y/rel"   # unfsd runs in /
} > fh.preload
start UNFSD_FH_PRELOAD="$PWD/fh.preload"
# usage: forged <host path>: the nfsstat3 of GETATTR on a forged handle for it.
# A rejected entry leaves the handle unknown: NFS3ERR_STALE (70), not an
# answer about the preloaded path (0, or NFS3ERR_ACCES from the export check).
forged() {
  nfs "$rw" link-forge "$PWD/outside" $(stat -c '%d %i' "$1") > forge.out
  rm store/out/l
  sed -n 's/^link-forge getattr: nfsstat3 //p' forge.out
}
expect "a preloaded handle resolves without its path hashes" 0 "$(forged store/out/x/y/target)"
expect "a preloaded path through a symlink is rejected" 70 "$(forged outside/sub/forge)"
expect "a preloaded path through a symlink is not a directory" absent "$(test -e outside/sub/forge/x && echo present || echo absent)"
expect "a preloaded path with .. is rejected" 70 "$(forged outside/esc/dir)"
expect "a preloaded path with . is rejected" 70 "$(forged store/out/x/y/dot)"
expect "a preloaded path with an empty component is rejected" 70 "$(forged store/out/x/y/empty)"
expect "a relative preloaded path is rejected" 70 "$(forged store/out/x/y/rel)"

exit $failed
