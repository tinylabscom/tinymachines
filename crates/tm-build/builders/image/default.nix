# Shared filesystem assembly only. Toolchains choose their own closure and staging.
{ host, guestSystem, toolchain }:
let
  closure = host.closureInfo { inherit (toolchain) rootPaths; };
in host.runCommand "tinymachines-builder-${toolchain.name}-${guestSystem}" {
  nativeBuildInputs = [ host.e2fsprogs host.fakeroot ];
  SOURCE_DATE_EPOCH = "1796515677";
} ''
  export LC_ALL=C TZ=UTC E2FSPROGS_FAKE_TIME="$SOURCE_DATE_EPOCH"
  export uuid=7a9021e5-5f36-4250-8b30-51dd6e5015dd
  mkdir -p "$out" root/{bin,dev,etc/tinymachines,nix/store,proc,run,sys,tmp,work}
  while IFS= read -r member; do
    cp -a --no-preserve=ownership "$member" root/nix/store/
  done < ${closure}/store-paths

  ${toolchain.stage closure}

  printf '2\n' > root/etc/tinymachines/builder-boot-abi
  printf '${toolchain.name}\n' > root/etc/tinymachines/toolchain
  printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:Builder probe:/tmp:/bin/false\n' > root/etc/passwd
  printf 'root:x:0:\nnogroup:x:65534:\n' > root/etc/group
  printf 'passwd: files\ngroup: files\n' > root/etc/nsswitch.conf
  chmod 1777 root/tmp
  find root -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

  image="$out/builder-rootfs.ext4"
  export image
  truncate -s ${toolchain.diskSize} "$image"
  fakeroot -- sh -eu -c '
    chown -hR 0:0 root
    mke2fs -q -F -t ext4 -b 4096 -m 0 -U "$uuid" \
      -E "root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0,hash_seed=$uuid" \
      -d root "$image"
  '
  e2fsck -fn "$image"
  debugfs -R 'stat /etc/tinymachines/builder-boot-abi' "$image" 2>/dev/null |
    grep -Eq 'User: +0 +Group: +0 '
  test "$(debugfs -R 'cat /etc/tinymachines/builder-boot-abi' "$image" 2>/dev/null)" = 2
''
