{
  description = "TinyMachines headless builder image recipes";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/b6018f87da91d19d0ab4cf979885689b469cdd41";

  outputs = { nixpkgs, ... }:
    let
      inherit (nixpkgs.lib) nameValuePair;
      targets = [ "aarch64-linux" "x86_64-linux" ];
      hosts = {
        aarch64-linux = { assembler = "aarch64-linux"; target = "aarch64-linux"; };
        x86_64-linux = { assembler = "x86_64-linux"; target = "x86_64-linux"; };
        aarch64-darwin = { assembler = "x86_64-linux"; target = "aarch64-linux"; };
        x86_64-darwin = { assembler = "x86_64-linux"; target = "x86_64-linux"; };
      };
      profiles = {
        builder = ./toolchains/nix;
        bitbake = ./toolchains/bitbake;
      };
      packagesFor = { assembler, target }:
        let
          host = import nixpkgs { system = assembler; };
          mk = profile: guestSystem:
            import ./image {
              inherit host guestSystem;
              toolchain = import profiles.${profile} {
                inherit host guestSystem;
                guest = import nixpkgs { system = guestSystem; };
              };
            };
          names = profile: builtins.listToAttrs (map
            (guest: nameValuePair "${profile}-${guest}" (mk profile guest)) targets);
          images = names "builder" // names "bitbake";
        in images // { default = images."builder-${target}"; };
    in {
      # Darwin selects a Linux derivation; it never assembles these images locally.
      packages = builtins.mapAttrs (_: packagesFor) hosts;
    };
}
