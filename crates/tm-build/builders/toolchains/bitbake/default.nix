# Pinned offline BitBake toolchain base. Job sources and build caches are not
# baked into this image; they must be staged and pinned separately.
{ host, guest, ... }:
let
  poky = host.fetchurl {
    url = "https://codeload.github.com/yoctoproject/poky/tar.gz/72983ac391008ebceb45edc7a8f0f6d5f4fe715c";
    sha256 = "5e6f0016659791a302a6ab650ab5f37c650802cd02097d4f2adc2263759b1c8f";
  };
  compiler = guest.pkgsStatic.stdenv.cc;
  fixture = host.replaceVars ./fixture/recipes/tm-entrypoint_1.0.bb.in {
    compiler = "${compiler}/bin/${compiler.targetPrefix}cc";
  };
  locale = host.glibcLocales.override {
    allLocales = false;
    locales = [ "en_US.UTF-8/UTF-8" ];
  };
  tools = host.symlinkJoin {
    name = "tinymachines-bitbake-guest-toolbox";
    paths = with guest; [ bash coreutils python3 cpio diffstat gawk gcc git gnugrep
      gnumake gnused gnutar gzip lz4 patch socat texinfo unzip wget xz zstd
      bzip2 chrpath diffutils e2fsprogs file findutils which ];
  };
in {
  name = "bitbake";
  diskSize = "2G";
  rootPaths = [ tools compiler ];
  stage = _: ''
    mkdir -p root/opt/poky root/usr/lib/locale
    install -m 0444 ${locale}/lib/locale/locale-archive root/usr/lib/locale/locale-archive
    tar -xzf ${poky} --strip-components=1 -C root/opt/poky
    mkdir -p root/opt/tm-bitbake-fixture/{conf,classes,recipes}
    install -m 0444 ${./fixture/conf/bitbake.conf} root/opt/tm-bitbake-fixture/conf/bitbake.conf
    install -m 0444 ${./fixture/conf/layer.conf} root/opt/tm-bitbake-fixture/conf/layer.conf
    install -m 0444 ${./fixture/conf/bblayers.conf} root/opt/tm-bitbake-fixture/conf/bblayers.conf
    install -m 0444 ${./fixture/classes/base.bbclass} root/opt/tm-bitbake-fixture/classes/base.bbclass
    install -m 0444 ${fixture} root/opt/tm-bitbake-fixture/recipes/tm-entrypoint_1.0.bb
    # A small exact dependency declaration is staged alongside the verified image.
    printf '%s\n' '${poky}' '${tools}' '${compiler}' '${fixture}' \
      '${./fixture/conf/bitbake.conf}' '${./fixture/conf/bblayers.conf}' \
      '${./fixture/conf/layer.conf}' '${./fixture/classes/base.bbclass}' > "$out/bitbake-inputs.lock"
    install -m 0444 "$out/bitbake-inputs.lock" root/etc/tinymachines/bitbake-inputs.lock
    for tool in ${tools}/bin/*; do
      ln -s "$tool" "root/bin/$(basename "$tool")"
    done
    test -x root/bin/python3
    test -f root/opt/poky/oe-init-build-env
    test -x root/opt/poky/bitbake/bin/bitbake
    if [ ! -e root/bin/sh ]; then ln -s ${guest.bash}/bin/bash root/bin/sh; fi
    ln -s ../bin root/usr/bin
  '';
}
