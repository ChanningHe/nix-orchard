{ pkgs }:

pkgs.unfs3.overrideAttrs (old: {
  patches = (old.patches or [ ]) ++ [ ./owner-write.patch ];
})
