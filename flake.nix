{
  description = "PhiLia093 UEFI bootloader (fork of Edera Sprout) with declarative NixOS Secure Boot integration";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    elyos-formal.url = "github:tyler274/elysian-realm?dir=nix/formal-toolchain";
  };

  outputs =
    {
      self,
      nixpkgs,
      fenix,
      elyos-formal,
    }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
      # Keep in sync with rust-toolchain.toml (1.99.1 + x86_64/aarch64-unknown-uefi).
      toolchainHash = "sha256-+xUr6Al1wZSqX8aEsq7DpuFOK4Ve/i+qTl+K5uWQ9GM=";
      cargoOutputHashes = {
        "elymalloc-core-3.7.2" = "sha256-vo5O2PSQxbOvdcDhO0X2fF30kTM7Emr5ziMy+NRFG0Y=";
        "elysia-zfs-0.1.0" = "sha256-gsIOBhC5motkBBqricU1dZPK6hIFgZPwbwb/B+TgEiU=";
      };
      mkPhilia093Efi =
        {
          pkgs,
          rustToolchain,
          uefiTarget,
          efiArch,
        }:
        pkgs.stdenv.mkDerivation {
          pname = "philia093-efi-${efiArch}";
          version = "0.0.31";
          src = pkgs.lib.cleanSource self;

          cargoDeps = pkgs.rustPlatform.importCargoLock {
            lockFile = ./Cargo.lock;
            outputHashes = cargoOutputHashes;
          };

          nativeBuildInputs = [
            rustToolchain
            pkgs.rustPlatform.cargoSetupHook
          ];

          # Host build scripts (philia093-build) run on the build platform via cc.
          buildPhase = ''
            runHook preBuild
            cargo build --release --frozen --offline --target ${uefiTarget} --bin philia093 --bin philia093-memtest
            runHook postBuild
          '';

          doCheck = false;

          installPhase = ''
            runHook preInstall
            mkdir -p "$out/share/philia093" "$out/share/sprout"
            install -m 0644 "target/${uefiTarget}/release/philia093.efi" \
              "$out/share/philia093/philia093-${efiArch}.efi"
            install -m 0644 "target/${uefiTarget}/release/philia093-memtest.efi" \
              "$out/share/philia093/philia093-memtest-${efiArch}.efi"
            ln -s "../philia093/philia093-${efiArch}.efi" \
              "$out/share/sprout/sprout-${efiArch}.efi"
            ln -s "../philia093/philia093-memtest-${efiArch}.efi" \
              "$out/share/sprout/sprout-memtest-${efiArch}.efi"
            runHook postInstall
          '';

          meta = {
            description = "PhiLia093 UEFI bootloader PE32+ binary (${uefiTarget})";
            license = pkgs.lib.licenses.asl20;
            platforms = supportedSystems;
          };
        };
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          rustToolchain = fenix.packages.${system}.fromToolchainFile {
            file = ./rust-toolchain.toml;
            sha256 = toolchainHash;
          };
          efiArch =
            if system == "x86_64-linux" then
              "x86_64"
            else if system == "aarch64-linux" then
              "aarch64"
            else
              throw "unsupported system: ${system}";
          uefiTarget = "${efiArch}-unknown-uefi";
        in
        {
          philia093-efi = mkPhilia093Efi {
            inherit
              pkgs
              rustToolchain
              uefiTarget
              efiArch
              ;
          };
          # Cross-compiled aarch64 UEFI bootloader (e.g. Surface Pro 11 X1E80100).
          philia093-efi-aarch64 = mkPhilia093Efi {
            inherit pkgs rustToolchain;
            uefiTarget = "aarch64-unknown-uefi";
            efiArch = "aarch64";
          };
          # Backward-compatibility alias for consumers referencing sprout-efi.
          sprout-efi = self.packages.${system}.philia093-efi;
          philia093-nixos-tool = pkgs.rustPlatform.buildRustPackage {
            pname = "philia093-nixos-tool";
            version = "0.0.31";
            src = ./crates/nixos-tool;
            cargoLock.lockFile = ./crates/nixos-tool/Cargo.lock;
            meta = {
              description = "Declarative NixOS installer, UKI builder, and Secure Boot signer for PhiLia093";
              mainProgram = "philia093-nixos-tool";
              license = pkgs.lib.licenses.asl20;
            };
          };
          # Backward-compatibility alias for consumers referencing sprout-nixos-tool.
          sprout-nixos-tool = self.packages.${system}.philia093-nixos-tool;
          default = self.packages.${system}.philia093-nixos-tool;
        }
      );

      nixosModules = {
        philia093 =
          {
            lib,
            pkgs,
            ...
          }:
          {
            imports = [ ./nix/modules/philia093.nix ];
            boot.philia093.package =
              lib.mkDefault
                self.packages.${pkgs.stdenv.hostPlatform.system}.philia093-efi;
            boot.philia093.nixosToolPackage =
              lib.mkDefault
                self.packages.${pkgs.stdenv.hostPlatform.system}.philia093-nixos-tool;
          };
        # Backward-compatibility alias forwarding boot.sprout -> boot.philia093.
        sprout =
          {
            lib,
            pkgs,
            ...
          }:
          {
            imports = [ ./nix/modules/sprout.nix ];
            boot.philia093.package =
              lib.mkDefault
                self.packages.${pkgs.stdenv.hostPlatform.system}.philia093-efi;
            boot.philia093.nixosToolPackage =
              lib.mkDefault
                self.packages.${pkgs.stdenv.hostPlatform.system}.philia093-nixos-tool;
          };
        default = self.nixosModules.philia093;
      };

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell (
            {
              packages =
                (with pkgs; [
                  dosfstools
                  mtools
                  openssl
                  parted
                  python3
                  python3Packages.virt-firmware
                  qemu
                  sbctl
                  sbsigntool
                  swtpm
                ])
                ++ [ elyos-formal.packages.${system}.lean4 ];
            }
            # The Secure Boot harnesses in hack/dev/secureboot boot x86_64 q35 with this firmware.
            // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
              OVMF_CODE_PATH = "${pkgs.OVMFFull.fd}/FV/OVMF_CODE.fd";
              OVMF_VARS_PATH = "${pkgs.OVMFFull.fd}/FV/OVMF_VARS.fd";
            }
          );
        }
      );

      checks = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          dummyMossEfi = pkgs.writeText "dummy-moss.efi" "placeholder";
          dummyLinuxKernel = pkgs.writeText "dummy-bzImage" "placeholder";
          dummyDriverEfi = pkgs.writeText "dummy-driver.efi" "placeholder";

          evaledSystem = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.sprout
              (
                { lib, ... }:
                {
                  fileSystems."/" = {
                    device = "rpool/root";
                    fsType = "zfs";
                  };
                  networking.hostId = "69e5e3ea";
                  boot.zfs.requestEncryptionCredentials = [ "rpool" ];
                  boot.loader.efi.efiSysMountPoint = "/boot";
                  boot.loader.systemd-boot.enable = lib.mkDefault true;

                  boot.sprout = {
                    enable = true;
                    pkiBundle = "/var/lib/sbctl";
                    configurationLimit = 20;
                    menuStyle = "graphical";
                    bootCounting = {
                      enable = true;
                      tries = 3;
                    };
                    tpm2.stablePcr5 = true;
                    rescueProfile.enable = true;
                    drivers.ext4 = {
                      path = dummyDriverEfi;
                      provides = "filesystems";
                    };
                    extraProfiles = {
                      elysia = {
                        kind = "elysia";
                        title = "Elysia Kernel (x86_64)";
                        efiBinary = dummyMossEfi;
                        sortKey = "elysia";
                        options = [ "console=ttyS0" ];
                      };
                      moss = {
                        kind = "moss";
                        title = "Elysia Kernel (legacy alias)";
                        efiBinary = dummyMossEfi;
                        sortKey = "moss";
                        options = [ "console=ttyS0" ];
                      };
                      linux-alt = {
                        kind = "linux-uki";
                        title = "Linux Alternate UKI";
                        kernel = dummyLinuxKernel;
                        cmdline = "console=ttyS0";
                      };
                    };
                  };

                  system.stateVersion = "25.11";
                }
              )
            ];
          };
          efiArch = if system == "x86_64-linux" then "x86_64" else "aarch64";
          expectedMachine = if system == "x86_64-linux" then "0x8664" else "0xaa64";
          efiPkg = self.packages.${system}.philia093-efi;
          pe32CheckScript = pkgs.writeText "check-pe32plus.py" ''
            import pathlib
            import struct
            import sys

            data = pathlib.Path(sys.argv[1]).read_bytes()
            expected = int(sys.argv[2], 16)
            assert data[:2] == b"MZ", "missing DOS MZ header"
            pe_off = struct.unpack_from("<I", data, 0x3C)[0]
            assert data[pe_off:pe_off + 4] == b"PE\x00\x00", "missing PE signature"
            machine = struct.unpack_from("<H", data, pe_off + 4)[0]
            opt_magic = struct.unpack_from("<H", data, pe_off + 24)[0]
            assert machine == expected, f"unexpected COFF machine: 0x{machine:04x} != 0x{expected:04x}"
            assert opt_magic == 0x020B, f"expected PE32+ (0x020b), got 0x{opt_magic:04x}"
            print(f"PE32+ OK: machine=0x{machine:04x} size={len(data)}")
          '';
        in
        {
          nixos-module-eval =
            assert evaledSystem.config.boot.sprout.enable == true;
            assert evaledSystem.config.boot.philia093.efiBinaryPath == null;
            assert evaledSystem.config.boot.philia093.package == efiPkg;
            assert evaledSystem.config.boot.loader.systemd-boot.enable == false;
            assert evaledSystem.config.boot.zfs.requestEncryptionCredentials == [ "rpool" ];
            assert evaledSystem.config.boot.sprout.pkiBundle == "/var/lib/sbctl";
            assert evaledSystem.config.boot.sprout.configurationLimit == 20;
            assert evaledSystem.config.boot.sprout.bootCounting.enable == true;
            assert evaledSystem.config.boot.sprout.bootCounting.tries == 3;
            assert evaledSystem.config.boot.sprout.tpm2.stablePcr5 == true;
            assert evaledSystem.config.boot.sprout.rescueProfile.enable == true;
            assert evaledSystem.config.boot.sprout.extraProfiles.elysia.kind == "elysia";
            assert evaledSystem.config.boot.sprout.extraProfiles.moss.kind == "moss";
            assert evaledSystem.config.boot.sprout.extraProfiles.linux-alt.kind == "linux-uki";
            pkgs.runCommand "sprout-nixos-module-eval-check" { } ''
              test -x "${evaledSystem.config.system.build.installBootLoader}"
              test -s "${efiPkg}/share/philia093/philia093-${efiArch}.efi"
              test -L "${efiPkg}/share/sprout/sprout-${efiArch}.efi"
              touch "$out"
            '';
          philia093-efi-pe32plus = pkgs.runCommand "philia093-efi-pe32plus-check" { } ''
            ${pkgs.python3}/bin/python3 "${pe32CheckScript}" \
              "${efiPkg}/share/philia093/philia093-${efiArch}.efi" "${expectedMachine}"
            ${pkgs.python3}/bin/python3 "${pe32CheckScript}" \
              "${efiPkg}/share/philia093/philia093-memtest-${efiArch}.efi" "${expectedMachine}"
            touch "$out"
          '';
        }
      );
    };
}
