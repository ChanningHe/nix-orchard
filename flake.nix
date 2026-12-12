{
  description = "nix-orchard: headless aarch64-darwin Nix remote builder on ARM64 Linux via xnulinux-nopac";

  inputs = {
    nixpkgs.url = "https://channels.nixos.org/nixpkgs-unstable/nixexprs.tar.zst";
    xnulinux-nopac.url = "github:ChanningHe/xnulinux-nopac";
    xnulinux-nopac.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { self, nixpkgs, xnulinux-nopac }:
    let
      system = "aarch64-linux";
      pkgs = import nixpkgs { inherit system; };
      guestKernel = pkgs.linuxPackages.kernel;
      kmods = xnulinux-nopac.packages.${system}.xnulinux-kmods;

      orchardPkg = import ./crates/orchard { inherit pkgs; };

      guestBaseInitrd = import ./image/mk-guest-initrd.nix {
        inherit pkgs guestKernel kmods;
      };

      prepareRootfs = pkgs.writeShellApplication {
        name = "nix-orchard-prepare-rootfs";
        runtimeInputs = [
          xnulinux-nopac.packages.${system}.rewrite-macho-tree
          pkgs.coreutils
          pkgs.gnutar
        ];
        text = ''
          export ORCHARD_IMAGE_DIR=${./image}
          ${builtins.readFile ./image/prepare-builder-rootfs.sh}
        '';
      };

      buildHfsImage = pkgs.writeShellApplication {
        name = "nix-orchard-build-hfs-image";
        runtimeInputs = with pkgs; [
          qemu_kvm
          gptfdisk
          hfsprogs
          cpio
          gzip
          xz
          gnutar
          coreutils
          gnugrep
          glibc.bin
        ];
        text = ''
          export GUEST_KERNEL="${guestKernel}/Image"
          export GUEST_MODS="${guestKernel.modules}/lib/modules/${guestKernel.modDirVersion}/kernel"
          export BUSYBOX_BIN="${pkgs.pkgsStatic.busybox}/bin/busybox"
          export SGDISK_BIN="${pkgs.gptfdisk}/bin/sgdisk"
          export MKFS_HFS_BIN="${pkgs.hfsprogs}/bin/mkfs.hfsplus"
          ${builtins.readFile ./image/build-hfs-image.sh}
        '';
      };

      guestTools = import ./guest-tools { inherit pkgs; };

      unfs3Pkg = import ./unfs3 { inherit pkgs; };

      provisionInitrd = import ./image/mk-provision-initrd.nix {
        inherit pkgs guestKernel guestTools;
        rewriteMachoTree = xnulinux-nopac.packages.${system}.rewrite-macho-tree;
        rewriteDyldCache = xnulinux-nopac.packages.${system}.rewrite-dyld-cache;
      };

      prepareExternalRootfs = pkgs.writeShellApplication {
        name = "nix-orchard-prepare-external-rootfs";
        runtimeInputs = [
          xnulinux-nopac.packages.${system}.rewrite-macho-tree
          pkgs.coreutils
        ];
        text = ''
          export ORCHARD_IMAGE_DIR=${./image}
          export ORCHARD_GUEST_TOOLS_BIN=${guestTools}/bin
          ${builtins.readFile ./image/prepare-external-rootfs.sh}
        '';
      };

      evalCheck = name: moduleCfg: extraChecks:
        let
          eval = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              {
                boot.loader.grub.enable = false;
                fileSystems."/" = { device = "none"; fsType = "tmpfs"; };
                system.stateVersion = "25.05";
                services.nix-orchard = moduleCfg;
              }
            ];
          };
          svc = eval.config.systemd.services.nix-orchard;
          cfgJson = eval.config.environment.etc."nix-orchard/config.json".source;
        in
        pkgs.runCommand "check-nix-orchard-${name}" {
          nativeBuildInputs = [ orchardPkg pkgs.gnugrep pkgs.coreutils ];
        } ''
          set -euo pipefail
          test "${svc.serviceConfig.Type}" = "notify"
          test "${svc.serviceConfig.User}" = "nix-orchard"
          test "${svc.serviceConfig.Group}" = "nix-orchard"
          test -f "${cfgJson}"
          # Prove Rust orchard parses and validates the NixOS-generated config.json
          orchard --config "${cfgJson}" status --json > "$out"
          ${extraChecks eval cfgJson}
        '';
    in
    {
      nixosModules.default = import ./modules/nix-orchard.nix {
        inherit xnulinux-nopac;
      };
      nixosModules.nix-orchard = self.nixosModules.default;

      packages.${system} = {
        default = orchardPkg;
        orchard = orchardPkg;
        guest-tools = guestTools;
        guest-base-initrd = guestBaseInitrd;
        provision-initrd = provisionInitrd;
        prepare-rootfs = prepareRootfs;
        prepare-external-rootfs = prepareExternalRootfs;
        build-hfs-image = buildHfsImage;
        rewrite-macho-tree = xnulinux-nopac.packages.${system}.rewrite-macho-tree;
        xnulinux-kmods = kmods;
      };

      checks.${system} = {
        unfs3-owner-write = import ./unfs3/owner-write-check.nix {
          inherit pkgs;
          unfs3 = unfs3Pkg;
        };
        unfs3-hardening = import ./unfs3/hardening-check.nix {
          inherit pkgs;
          unfs3 = unfs3Pkg;
        };

        # Verify minimal 2-line zero-config external-builder auto-provisioning
        module-eval-zero-config = evalCheck "zero-config" {
          enable = true;
          acceptAppleLicense = true;
        } (eval: cfgJson: ''
          grep -q '"mode": "external-builder"' "$out"
          grep -q '"backend": "cloud-hypervisor"' "$out"
          grep -q '"enabled": true' "${cfgJson}"
          grep -q '"snapshot_auto_warm": true' "${cfgJson}"
          grep -q 'apple-kc-kit/kc-free.bin' "${cfgJson}"
          grep -q 'orchard-provision-initrd.cpio.gz' "${cfgJson}"
          ! grep -q '/nix/store/.*qemu' "${cfgJson}"
          printf '%s\n' '${eval.config.nix.settings.external-builders}' | grep -q '"aarch64-darwin"'
        '');

        # Verify ssh-ng cloud-hypervisor + passt backend
        module-eval-ch = evalCheck "ch" {
          enable = true;
          mode = "ssh-ng";
          backend = "cloud-hypervisor";
          diskImage = "/var/lib/nix-orchard/macos.img";
          kernelCollection = "/var/lib/nix-orchard/kc-apple.bin";
          rootUuid = "11111111-2222-3333-4444-555555555555";
          cpus = 16;
          memoryGiB = 16;
          nix.autoRegisterBuildMachine = true;
        } (eval: cfgJson: ''
          grep -q '"mode": "ssh-ng"' "$out"
          grep -q '"backend": "cloud-hypervisor"' "$out"
          # Ensure cloud-hypervisor config does not pull qemu store paths
          ! grep -q '/nix/store/.*qemu' "${cfgJson}"
          printf '%s\n' '${eval.config.programs.ssh.extraConfig}' | grep -q 'Host orchard'
        '');

        # Verify ephemeral on-demand mode with warm snapshot restore + watchdog
        module-eval-ephemeral = evalCheck "ephemeral" {
          enable = true;
          mode = "ssh-ng";
          backend = "cloud-hypervisor";
          lifecycle = {
            mode = "ephemeral";
            idleTimeoutSeconds = 120;
            snapshot.enable = true;
          };
          diskImage = "/var/lib/nix-orchard/macos.img";
          kernelCollection = "/var/lib/nix-orchard/kc-apple.bin";
          cpus = 16;
          memoryGiB = 16;
          nix.autoRegisterBuildMachine = true;
          watchdog.enable = true;
        } (eval: _cfgJson: ''
          test "${eval.config.systemd.services.nix-orchard.serviceConfig.WatchdogSec}" = "60s"
          grep -q '"lifecycle": "ephemeral"' "$out"
        '');

        # Verify external-builder mode with explicit local disk + Cloud Hypervisor warm snapshot
        module-eval-external-builder = evalCheck "external-builder" {
          enable = true;
          mode = "external-builder";
          backend = "cloud-hypervisor";
          diskImage = "/var/lib/nix-orchard/macos-ext.img";
          kernelCollection = "/var/lib/nix-orchard/kc-free.bin";
          cpus = 8;
          memoryGiB = 8;
          lifecycle.snapshot.enable = true;
          externalBuilder.maxConcurrentVms = 3;
        } (eval: cfgJson: ''
          grep -q '"mode": "external-builder"' "$out"
          grep -q '"max_concurrent_vms": 3' "$out"
          # Module sizing must equal Resources::min_vm_memory_mib (memoryGiB=8 -> cma 9216)
          grep -q '"vm_memory_mib": 13184' "${cfgJson}"
          # Explicit diskImage must not pull ipsw/provision-initrd into closure
          ! grep -q 'orchard-provision-initrd' "${cfgJson}"
          printf '%s\n' '${eval.config.nix.settings.external-builders}' | grep -q '"aarch64-darwin"'
          printf '%s\n' '${eval.config.nix.settings.external-builders}' | grep -q 'external-build'
          printf '%s\n' '${eval.config.nix.settings.external-builders}' | grep -q '/etc/nix-orchard/config.json'
          # Nix runs external builders as nixbldN keeping only its supplementary
          # groups; every build user must reach the 0660 socket and 0750 stateDir
          ${nixpkgs.lib.concatMapStrings (n: ''
            printf '%s\n' ${nixpkgs.lib.escapeShellArg (toString eval.config.users.users."nixbld${toString n}".extraGroups)} | grep -qw nix-orchard
          '') (nixpkgs.lib.range 1 eval.config.nix.nrBuildUsers)}
        '');

        # Verify fallback qemu backend + overlay + autoRegisterBuildMachine
        module-eval-qemu = evalCheck "qemu" {
          enable = true;
          mode = "ssh-ng";
          backend = "qemu";
          diskImage = "/var/lib/nix-orchard/macos.img";
          kernelCollection = "/var/lib/nix-orchard/kc.bin";
          rootUuid = "11111111-2222-3333-4444-555555555555";
          cpus = 16;
          memoryGiB = 16;
          nix.autoRegisterBuildMachine = true;
        } (_eval: cfgJson: ''
          grep -q '"backend": "qemu"' "$out"
          grep -q '/nix/store/.*qemu-system-aarch64' "${cfgJson}"
        '');

        # Verify remote URL mode + sha256 + extractMember + extra store disk + watchdog
        module-eval-url = evalCheck "url" {
          enable = true;
          mode = "ssh-ng";
          diskImage = {
            url = "https://artifacts.example.com/macos-27.2.img.zst";
            sha256 = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
            headersFile = "/run/secrets/orchard-headers";
          };
          kernelCollection = {
            url = "https://github.com/AFK-surf/xnulinux/releases/download/v2026.12.5/apple-kc-kit.tar.gz";
            extractMember = "apple-kc-kit/kc-free.bin";
            sha256 = "0000000000000000000000000000000000000000000000000000000000000000";
          };
          rootUuid = "11111111-2222-3333-4444-555555555555";
          storage.extraStoreDiskSizeGiB = 100;
          watchdog.enable = true;
          nix.autoRegisterBuildMachine = true;
        } (eval: cfgJson: ''
          test "${eval.config.systemd.services.nix-orchard.serviceConfig.WatchdogSec}" = "60s"
          grep -q '"extract_member": "apple-kc-kit/kc-free.bin"' "${cfgJson}"
          grep -q '"extra_store_disk_gib": 100' "${cfgJson}"
        '');

        # Verify Rust crate tests & release build cleanly offline with -D warnings
        orchard-cargo-test = pkgs.runCommand "check-orchard-cargo-test" {
          nativeBuildInputs = [ orchardPkg pkgs.coreutils ];
        } ''
          orchard --version > "$out"
          grep -q '^orchard 0\.2\.0$' "$out"
        '';

        # Verify all Darwin arm64 Mach-O guest tools (magic 0xfeedfacf -> cffaedfe)
        # and run host Linux unit test of orchard-ext-ctl framed protocol
        guest-tools-unit = pkgs.runCommand "check-guest-tools" {
          nativeBuildInputs = [ guestTools pkgs.gcc pkgs.python3 pkgs.coreutils pkgs.nix ];
        } ''
          set -euo pipefail
          for bin in orchard-ifconfig orchard-mount-nfs orchard-ext-ctl dyld-prewarm orchard-store; do
            test -x "${guestTools}/bin/$bin"
            MAGIC=$(od -An -tx1 -N4 "${guestTools}/bin/$bin" | tr -d ' \n')
            test "$MAGIC" = "cffaedfe"
          done

          # dyld-prewarm's Mach-O and fd-3 record guards, compiled natively on Linux
          cc -O2 -Wall -o "$TMPDIR/dyld-prewarm-test" ${./guest-tools}/dyld-prewarm-test.c
          "$TMPDIR/dyld-prewarm-test"

          # orchard-store's stream protocol and NAR codec, natively with sanitizers; nix-store is the oracle
          cc -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
            -o "$TMPDIR/orchard-store" ${toString guestTools.orchardStoreSources}
          ORCHARD_STORE="$TMPDIR/orchard-store" PYTHONPATH=${./guest-tools/tests} PYTHONDONTWRITEBYTECODE=1 \
            python3 -m unittest -v test_orchard_store

          # Compile orchard-ext-ctl natively on Linux and verify framed FPING/FWARM/FCHECK/FRUN
          cc -O2 -Wall -Wextra -o "$TMPDIR/ext-ctl" ${./guest-tools/orchard-ext-ctl.c}
          cat > "$TMPDIR/mock-runner.sh" <<'EOF'
          #!/bin/sh
          if [ "$1" = "--warm" ]; then
            echo "warm-ok:$#:$2:$3"
            if [ "$3" != "-" ]; then
              sed 's/^/root:/' "$3"
            fi
            exit 0
          fi
          if [ "$1" = "--check" ]; then
            echo "check-ran"
            exit 5
          fi
          if [ "$1" = "--fill" ]; then
            echo "fill-args:$#:$2"
            exit 0
          fi
          if [ "$1" = "--run" ]; then
            echo "UNPACKING" >&3
            echo "run-args:$#:$2"
            echo "RUNNING" >&3
            exit 0
          fi
          exit 2
          EOF
          chmod +x "$TMPDIR/mock-runner.sh"

          python3 - "$TMPDIR/ext-ctl" "$TMPDIR/mock-runner.sh" <<'PYEOF'
          import os, socket, struct, subprocess, sys, time

          ctl, runner = sys.argv[1], sys.argv[2]
          s0 = socket.socket()
          s0.bind(("127.0.0.1", 0))
          port = s0.getsockname()[1]
          s0.close()

          roots_file = os.path.join(os.environ["TMPDIR"], "prewarm.roots")
          p = subprocess.Popen([ctl, str(port), runner, roots_file], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
          try:
              def connect():
                  for _ in range(50):
                      try:
                          return socket.create_connection(("127.0.0.1", port), timeout=3)
                      except OSError:
                          time.sleep(0.02)
                  raise RuntimeError("connect timeout")

              def send_framed(sock, cmd):
                  b = cmd.encode()
                  sock.sendall(struct.pack(">BI", 0x01, len(b)) + b)

              def recv_exact(sock, n):
                  buf = b""
                  while len(buf) < n:
                      chunk = sock.recv(n - len(buf))
                      if not chunk:
                          return None
                      buf += chunk
                  return buf

              def recv_frame(sock):
                  hdr = recv_exact(sock, 5)
                  if hdr is None:
                      return None
                  ft, flen = struct.unpack(">BI", hdr)
                  payload = recv_exact(sock, flen) if flen else b""
                  return ft, payload

              # 1. Framed FPING
              c = connect()
              send_framed(c, "FPING")
              ft, pl = recv_frame(c)
              assert ft == 0x15 and pl == b"ready", (ft, pl)
              c.close()

              # 2. A connection that does not start with a frame is closed without a reply
              # (an RST when the rest of the line is still unread)
              c = connect()
              c.sendall(b"PING\n")
              try:
                  assert c.recv(32) == b"", "unframed command answered"
              except ConnectionResetError:
                  pass
              c.close()

              def run_framed(cmd):
                  c = connect()
                  send_framed(c, cmd)
                  logs = b""
                  while True:
                      fr = recv_frame(c)
                      if fr is None:
                          raise RuntimeError("no DONE for " + cmd)
                      if fr[0] == 0x12:
                          logs += fr[1]
                      if fr[0] == 0x13:
                          c.close()
                          return fr[1], logs

              # 3. Framed FWARM without roots (the form orchard sends when nothing is hot)
              done, logs = run_framed("FWARM 8")
              assert done == b"0" and b"warm-ok:3:8:-" in logs, logs
              assert b"root:" not in logs, logs

              # 3b. Framed FWARM with one guest root per line after the command line
              done, logs = run_framed("FWARM 4\n/nix/store/aaa-x\n/nix/store/bbb-y\n")
              assert done == b"0", (done, logs)
              assert ("warm-ok:3:4:" + roots_file).encode() in logs, logs
              assert b"root:/nix/store/aaa-x\nroot:/nix/store/bbb-y\n" in logs, logs

              # 3c. Framed FCHECK reports the runner's exit status
              done, logs = run_framed("FCHECK")
              assert (done, logs) == (b"5", b"check-ran\n"), (done, logs)

              # 4. FRUN and FFILL only take a 32-digit lower-case hex nonce
              nonce = "0123456789abcdef0123456789abcdef"
              for bad in ["FFILL", "FFILL " + nonce.upper(), "FFILL " + nonce + " extra"]:
                  c = connect()
                  send_framed(c, bad)
                  ft, _ = recv_frame(c)
                  assert ft == 0x14, (bad, ft)
                  c.close()

              # 4a. FFILL runs the fill and the agent keeps serving: the capture pre-warms next
              done, logs = run_framed("FFILL " + nonce)
              assert (done, logs) == (b"0", ("fill-args:2:" + nonce + "\n").encode()), (done, logs)
              for bad in ["FRUN 0", "FRUN 0 " + nonce.upper(), "FRUN 0 " + nonce[:-1], "FRUN 0 " + nonce + "0",
                          "FRUN 0 " + nonce[:-1] + "g", "FRUN 0 " + nonce + " extra"]:
                  c = connect()
                  send_framed(c, bad)
                  ft, _ = recv_frame(c)
                  assert ft == 0x14, (bad, ft)
                  c.close()

              # 4b. Framed FRUN
              c = connect()
              send_framed(c, "FRUN 0 " + nonce)
              assert recv_frame(c) == (0x10, b"")
              stages, logs, done = [], b"", None
              while True:
                  fr = recv_frame(c)
                  if fr is None:
                      break
                  ft, pl = fr
                  if ft == 0x11:
                      stages.append(pl.decode())
                  elif ft == 0x12:
                      logs += pl
                  elif ft == 0x13:
                      done = pl.decode()
                      break
              c.close()
              assert stages == ["UNPACKING", "RUNNING"], stages
              assert ("run-args:2:" + nonce).encode() in logs, logs
              assert done == "0", done
              assert p.wait(timeout=5) == 0
          finally:
              if p.poll() is None:
                  p.kill()
                  p.wait()
          PYEOF
          echo "ok" > "$out"
        '';

        # orchard stream-put/stream-get against the guest's orchard-store (native) and the
        # wire format's reference implementation; nix-store is the NAR oracle
        stream-interop = pkgs.runCommand "check-stream-interop" {
          nativeBuildInputs = [ orchardPkg pkgs.gcc pkgs.python3 pkgs.nix ];
        } ''
          set -euo pipefail
          cc -O1 -g -Wall -Wextra -Werror -o "$TMPDIR/orchard-store" ${toString guestTools.orchardStoreSources}
          ORCHARD=${orchardPkg}/bin/orchard ORCHARD_STORE="$TMPDIR/orchard-store" \
            PYTHONPATH=${./guest-tools/tests}:${./crates/orchard/tests} PYTHONDONTWRITEBYTECODE=1 \
            python3 -m unittest -v stream_interop
          echo ok > "$out"
        '';

        # Verify pure-Nix build-time guest-base-initrd contents
        guest-base-initrd-unit = pkgs.runCommand "check-guest-base-initrd" {
          nativeBuildInputs = [ pkgs.gzip pkgs.cpio pkgs.coreutils pkgs.gnugrep ];
        } ''
          set -euo pipefail
          test -s "${guestBaseInitrd}"
          gzip -dc "${guestBaseInitrd}" | cpio -t --quiet > "$TMPDIR/toc.txt"
          for entry in init bin/busybox lib/modules/llc.ko lib/modules/stp.ko lib/modules/bridge.ko lib/modules/fki.ko lib/modules/xnu.ko; do
            grep -qx "$entry" "$TMPDIR/toc.txt"
          done
          cp "$TMPDIR/toc.txt" "$out"
        '';

        # Verify pure-Nix build-time provision-initrd contents
        provision-initrd-unit = pkgs.runCommand "check-provision-initrd" {
          nativeBuildInputs = [ pkgs.gzip pkgs.cpio pkgs.coreutils pkgs.gnugrep ];
        } ''
          set -euo pipefail
          test -s "${provisionInitrd}"
          gzip -dc "${provisionInitrd}" | cpio -t --quiet > "$TMPDIR/toc.txt"
          for entry in init bin/busybox bin/apfs-fuse bin/mkfs.hfsplus bin/rewrite-macho-tree \
                       bin/rewrite-dyld-cache \
                       lib/modules/fuse.ko lib/modules/hfsplus.ko \
                       overlay/sbin/orchard-ifconfig overlay/sbin/orchard-mount-nfs overlay/sbin/orchard-ext-ctl \
                       overlay/sbin/dyld-prewarm overlay/sbin/orchard-store dyld/DarwinVariant.plist \
                       overlay/private/etc/orchard-ext-init.sh \
                       overlay/System/Library/LaunchDaemons/com.nix-orchard.external.plist; do
            grep -qx "$entry" "$TMPDIR/toc.txt"
          done
          cp "$TMPDIR/toc.txt" "$out"
        '';

        # Verify orchard daemon starts, serves status --json over control.sock, and exits cleanly on SIGTERM
        orchard-daemon-rpc-unit = pkgs.runCommand "check-orchard-daemon-rpc" {
          nativeBuildInputs = [ orchardPkg pkgs.coreutils pkgs.gnugrep ];
        } ''
          set -euo pipefail
          mkdir -p "$TMPDIR/state" "$TMPDIR/run" "$TMPDIR/log"
          touch "$TMPDIR/mock.img" "$TMPDIR/mock.kc"
          cat > "$TMPDIR/config.json" <<EOF
          {
            "version": 1,
            "mode": "external-builder",
            "backend": "cloud-hypervisor",
            "state_dir": "$TMPDIR/state",
            "runtime_dir": "$TMPDIR/run",
            "control_socket": "$TMPDIR/run/control.sock",
            "console_log_file": "$TMPDIR/log/console.log",
            "disk_image": "$TMPDIR/mock.img",
            "kernel_collection": "$TMPDIR/mock.kc",
            "root_uuid": "11111111-2222-3333-4444-555555555555",
            "resources": {
              "cpus": 4,
              "vm_vcpus": 6,
              "vm_memory_mib": 8448,
              "cma_mib": 4608,
              "fki_reserve_mib": 4096,
              "xnu_ram_mib": 3584,
              "boot_args": "amfi_get_out_of_my_way=1 cs_enforcement_disable=1 lp-sip0=2050"
            },
            "lifecycle": {
              "snapshot_auto_warm": false
            },
            "external_builder": {
              "max_concurrent_vms": 2,
              "timeout_sec": 60,
              "restore_mode": "auto"
            }
          }
          EOF

          orchard --config "$TMPDIR/config.json" daemon &
          DPID=$!
          trap 'kill "$DPID" 2>/dev/null || true' EXIT

          for _ in $(seq 1 100); do
            [ -S "$TMPDIR/run/control.sock" ] && break
            sleep 0.05
          done
          test -S "$TMPDIR/run/control.sock"

          for _ in $(seq 1 60); do
            orchard --config "$TMPDIR/config.json" status --json > "$out"
            grep -q '"provisioning_ready": true' "$out" && break
            sleep 0.05
          done
          grep -q '"daemon_running": true' "$out"
          grep -q '"provisioning_phase": "ready"' "$out"
          grep -q '"mode": "external-builder"' "$out"
          grep -q '"max_concurrent_vms": 2' "$out"

          kill -TERM "$DPID"
          wait "$DPID"
          test ! -e "$TMPDIR/run/control.sock"
        '';
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          orchardPkg
          cargo
          rustc
          prepareRootfs
          prepareExternalRootfs
          buildHfsImage
          xnulinux-nopac.packages.${system}.rewrite-macho-tree
          cloud-hypervisor
          passt
          unfs3Pkg
          qemu_kvm
          openssh
          gptfdisk
          hfsprogs
          apfs-fuse
          ipsw
        ];
      };
    };
}
