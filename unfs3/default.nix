{ pkgs }:

pkgs.unfs3.overrideAttrs (old: {
  patches = (old.patches or [ ]) ++ [
    ./owner-write.patch
    ./export-component.patch
    ./symlink-nofollow.patch
    ./symlink-dirfh.patch
    ./no-setid.patch
    ./dot-names.patch
    ./fh-preload.patch
  ];
})
