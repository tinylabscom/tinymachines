# Pre-provision the offline Nix compiler closure, not host tools.
{ host, guest, guestSystem }:
let
  compiler = guest.pkgsStatic.stdenv.cc;
  compile = host.replaceVars ./compile.nix.in {
    inherit guestSystem;
    shell = guest.bash;
    cc = compiler;
    tools = guest.coreutils;
    ccName = "${compiler.targetPrefix}cc";
  };
  rootfs = host.replaceVars ./rootfs.nix.in {
    inherit guestSystem;
    shell = guest.bash;
    tools = guest.coreutils;
    find = guest.findutils;
    cpio = guest.cpio;
  };
  init = host.replaceVars ./init.nix.in {
    inherit guestSystem;
    shell = guest.bash;
    cc = compiler;
    tools = guest.coreutils;
    cpio = guest.cpio;
    zlib = zlib.out;
    zlibDev = zlib.dev;
    ccName = "${compiler.targetPrefix}cc";
  };
  zlib = guest.pkgsStatic.zlib;
in {
  name = "nix";
  diskSize = "1G";
  rootPaths = [ guest.nix guest.bash guest.coreutils guest.findutils guest.cpio compiler zlib.out zlib.dev ];
  stage = closure: ''
    mkdir -p root/nix/var
    test -x '${compiler}/bin/${compiler.targetPrefix}cc'
    install -m 0444 ${closure}/registration root/etc/tinymachines/nix-registration
    install -m 0444 ${closure}/registration "$out/nix-inputs.lock"
    install -m 0644 ${compile} root/etc/tinymachines/compile.nix
    install -m 0644 ${rootfs} root/etc/tinymachines/rootfs.nix
    install -m 0644 ${init} root/etc/tinymachines/init.nix
    ln -s ${guest.bash}/bin/bash root/bin/sh
    for tool in nix nix-store; do
      ln -s "${guest.nix}/bin/$tool" "root/bin/$tool"
    done
  '';
}
