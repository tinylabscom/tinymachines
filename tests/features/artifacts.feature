Feature: Signing and checking artifacts, without booting anything

Background:
  When I run "trust enroll"
  Given a file "kernel" containing "kernel"
  And a file "app" containing "application"
  And a file "provenance" containing "built by a scenario"
  And a guest archive "base.cpio" containing "init"
  And a guest archive "extra.cpio" containing "opt/tinymachine/extra"
  When I run "base seal-fixture --kernel kernel --initramfs base.cpio --provenance provenance --key home/state/keys/app.pkcs8 base.boot"
  And I save the base digest of "base.boot" as "base"
  And I run "package seal-fixture --app app --base-digest ${base} app.tinymachine"

Scenario: a base bundle is sealed once from inputs that exist
  When I run "base seal-fixture --kernel kernel --initramfs base.cpio --provenance provenance --key home/state/keys/app.pkcs8 second.boot"
  Then it succeeds
  When I run "base seal-fixture --kernel absent --initramfs base.cpio --provenance provenance --key home/state/keys/app.pkcs8 third.boot"
  Then it is refused

Scenario: a base that mounts software disks takes no program without one
  Given an owner config for a "aarch64" base
  And a file "script" containing "#!/bin/sh"
  When I run "base seal-fixture --software-mount --kernel kernel --initramfs base.cpio --provenance provenance --key owner/boot-signer/state/keys/app.pkcs8 owner/mounting.boot"
  Then it succeeds
  When I save the base digest of "owner/mounting.boot" as "mounting"
  And I replace "mailbox.boot" with "mounting.boot" in "owner/owner-build.toml"
  And I run "package seal --program script --config owner/owner-build.toml bare.tinymachine"
  Then it is refused

Scenario: an application is sealed once and verifies for its publisher
  When I run "package seal-fixture --app app --base-digest ${base} second.tinymachine"
  Then it succeeds
  When I run "package seal-fixture --app app --base-digest ${base} second.tinymachine"
  Then it is refused
  When I run "package verify app.tinymachine --trust home/state/keys/app.trust --publisher fixture --arch aarch64 --abi linux-mailbox-v1 --minimum-generation 1"
  Then it succeeds
  And the output contains "not admitted"

Scenario: a changed application does not verify
  Given I change the last byte of "app.tinymachine"
  When I run "package verify app.tinymachine --trust home/state/keys/app.trust --publisher fixture --arch aarch64 --abi linux-mailbox-v1 --minimum-generation 1"
  Then it is refused

Scenario: another publisher's name does not verify the application
  When I run "package verify app.tinymachine --trust home/state/keys/app.trust --publisher someone-else --arch aarch64 --abi linux-mailbox-v1 --minimum-generation 1"
  Then it is refused

Scenario: trust older than the required generation is refused
  When I run "package verify app.tinymachine --trust home/state/keys/app.trust --publisher fixture --arch aarch64 --abi linux-mailbox-v1 --minimum-generation 2"
  Then it is refused

Scenario: a package can be inspected without being admitted
  When I run "--json package inspect app.tinymachine --trust home/state/keys/app.trust --publisher fixture --arch aarch64 --abi linux-mailbox-v1 --minimum-generation 1"
  Then it succeeds
  And the field "admitted" is "false"
  When I run "package inspect base.boot --trust home/state/keys/app.trust --publisher fixture --arch aarch64 --abi linux-mailbox-v1 --minimum-generation 1"
  Then it is refused

Scenario: the package store is listed when no directory is named
  When I run "package list"
  Then it succeeds
  And the output contains "0 package candidate(s)"
  Given a private directory "home/packages"
  And I copy "app.tinymachine" to "home/packages/stored.tinymachine"
  When I run "--json package list"
  Then it succeeds
  And the output contains "stored.tinymachine"

Scenario: packages in a directory are listed
  When I run "package list --dir ."
  Then it succeeds
  And the output contains "app.tinymachine"
  When I run "package list --dir absent"
  Then it is refused

Scenario: the published packs are searched by name
  When I run "package search PYTH"
  Then it succeeds
  And the output contains "python https://"
  When I run "package search no-such-pack"
  Then it succeeds
  And the output contains "0 published pack(s)"
  When I run "--json package search"
  Then it succeeds
  And the field "status" is "discovered"
  When I run "package search python claude"
  Then it is refused

Scenario: a pack is named by the URL it was installed from
  Given an owner config for a "x86_64" base
  And a "x86_64" typed pack in that config
  And a file "script" containing "#!/bin/sh"
  # The entry a pack fetched from that URL would have, so nothing is fetched here.
  And I replace "[pack_sources.typed" with "[pack_sources.url-60be69d1404c7356" in "owner/owner-build.toml"
  When I run "package seal --program script --pack https://example.invalid/tools.tinypack --config owner/owner-build.toml url.tinymachine"
  Then it succeeds
  When I run "package seal --program script --pack http://example.invalid/x.tinypack --config owner/owner-build.toml plain.tinymachine"
  Then it is refused
  And the output contains "over https only"
  When I run "package seal --program script --pack https://example.invalid/tools.tinypack#abc --config owner/owner-build.toml short.tinymachine"
  Then it is refused
  And the output contains "whole key ID"

Scenario: a project cannot name a pack by URL
  Given an owner config for a "x86_64" base
  When I run "init hello"
  And I replace "entrypoint = " with "packs = ['https://example.invalid/x.tinypack']\nentrypoint = " in "hello/tinymachine.toml"
  When I run "build hello --config owner/owner-build.toml"
  Then it is refused
  And the output contains "packs must contain build-time selectors"

Scenario: a build or a seal with a pack nobody has is refused
  Given an owner config for a "x86_64" base
  And a file "script" containing "#!/bin/sh"
  When I run "package seal --program script --pack no-such-pack --config owner/owner-build.toml x.tinymachine"
  Then it is refused
  When I run "build . --pack no-such-pack --config owner/owner-build.toml"
  Then it is refused

Scenario: an init is not built without a builder or its sources
  When I run "base build-init --sources absent --config absent init"
  Then it is refused

Scenario: a builder is sealed into a new directory only
  When I run "base seal-builder --toolchain nix --publisher builder --kernel kernel --payload app --base base.cpio --lock provenance --key home/state/keys/app.pkcs8 builder"
  Then it succeeds
  When I run "base seal-builder --toolchain nix --publisher builder --kernel kernel --payload app --base base.cpio --lock provenance --key home/state/keys/app.pkcs8 builder"
  Then it is refused

Scenario: a builder is sealed only for the architecture builds support
  When I run "base seal-builder --architecture aarch64 --toolchain nix --publisher builder --kernel kernel --payload app --base base.cpio --lock provenance --key home/state/keys/app.pkcs8 arm"
  Then it succeeds
  When I run "base seal-builder --architecture x86_64 --toolchain nix --publisher builder --kernel kernel --payload app --base base.cpio --lock provenance --key home/state/keys/app.pkcs8 x86"
  Then it is refused

Scenario: a pack is signed once and only from contents a build accepts
  When I run "--json package seal-pack --pack-version 1 --name tools --publisher tools --rootfs extra.cpio --input utf8 --reply utf8 --key home/state/keys/app.pkcs8 tools.tinypack"
  Then it succeeds
  And the field "status" is "sealed"
  And the field "version" is "1"
  When I run "package seal-pack --name tools --publisher tools --rootfs extra.cpio --key home/state/keys/app.pkcs8 unversioned.tinypack"
  Then it is refused
  When I run "package seal-pack --pack-version R2 --name tools --publisher tools --rootfs extra.cpio --key home/state/keys/app.pkcs8 capital.tinypack"
  Then it is refused
  When I run "package seal-pack --pack-version 1 --name tools --publisher tools --rootfs extra.cpio --key home/state/keys/app.pkcs8 tools.tinypack"
  Then it is refused
  When I run "--json package seal-pack --pack-version 1 --name tools --publisher tools --arch x86_64 --rootfs extra.cpio --key home/state/keys/app.pkcs8 x86.tinypack"
  Then it succeeds
  When I run "package seal-pack --pack-version 1 --name tools --publisher tools --arch riscv64 --rootfs extra.cpio --key home/state/keys/app.pkcs8 other.tinypack"
  Then it is refused
  When I run "package seal-pack --pack-version 1 --name tools --publisher tools --rootfs base.cpio --key home/state/keys/app.pkcs8 unsafe.tinypack"
  Then it is refused
  When I run "package seal-pack --pack-version 1 --name tools --publisher tools --key home/state/keys/app.pkcs8 empty.tinypack"
  Then it is refused

Scenario: a pack is not built from a recipe with a mistake or without its lock
  Given a file "tool.toml" containing "name = 'tool'"
  When I run "package build tool.toml"
  Then it is refused
  And the output contains "missing field"
  Given I add "version = '1'" to "tool.toml"
  And I add "publisher = 'me'" to "tool.toml"
  And I add "alpine = '3.25'" to "tool.toml"
  And I add "packages = ['musl']" to "tool.toml"
  When I run "package build --check tool.toml"
  Then it is refused
  And the output contains "tool.lock"

Scenario: a recipe whose lock needs no download makes the same disks on every host
  Given a file "texts.toml" containing "name = 'texts'"
  And I add "version = '1'" to "texts.toml"
  And I add "publisher = 'me'" to "texts.toml"
  And I add "alpine = '3.25'" to "texts.toml"
  And I add "packages = []" to "texts.toml"
  And I add "licenses = ['MIT']" to "texts.toml"
  And a file "MIT" containing "do as you like"
  And a file "texts.lock" containing "request = 'alpine 3.25'"
  And I add "[aarch64]" to "texts.lock"
  And I add "disk = '34e02bbd6f15652c015506b16fd7d054faea9dc3b9f5a75e9a184776b0b71a06'" to "texts.lock"
  And I add "packages = {}" to "texts.lock"
  And I add "[x86_64]" to "texts.lock"
  And I add "disk = '34e02bbd6f15652c015506b16fd7d054faea9dc3b9f5a75e9a184776b0b71a06'" to "texts.lock"
  And I add "packages = {}" to "texts.lock"
  When I run "package build --check texts.toml"
  Then it succeeds
  And the output contains "both disks match the lock"
  And there is no "texts-aarch64.tinypack"
  When I run "package build texts.toml"
  Then it succeeds
  And the output contains "sealed ./texts-aarch64.tinypack"
  And the output contains "pack.public"
  When I run "key generate packs"
  And I run "--json package build --key packs.key texts.toml again"
  Then it succeeds
  And the field "status" is "sealed"
  And the field "version" is "1"
  When I run "package build texts.toml"
  Then it is refused
  Given a file "MIT" containing "do not"
  When I run "package build --check texts.toml"
  Then it is refused
  And the output contains "--update"

Scenario: a rootfs is added to a base only when its digest matches
  Given I copy "home/state/keys/app.trust" to "base.trust"
  And I replace "publisher = 'fixture'" with "publisher = 'boot-fixture'" in "base.trust"
  When I save the SHA-384 of "extra.cpio" as "rootfs"
  And I run "base prepare-rootfs --rootfs extra.cpio --rootfs-digest ${rootfs} --base base.boot --base-digest ${base} --base-trust base.trust --base-publisher boot-fixture --key home/state/keys/app.pkcs8 prepared.boot"
  Then it succeeds
  And the output contains "path: prepared.boot"
  When I run "base prepare-rootfs --rootfs extra.cpio --rootfs-digest ${rootfs} --base base.boot --base-digest ${base} --base-trust base.trust --base-publisher boot-fixture --base-minimum-generation 1 --key home/state/keys/app.pkcs8 current.boot"
  Then it succeeds
  When I run "base prepare-rootfs --rootfs extra.cpio --rootfs-digest ${rootfs} --base base.boot --base-digest ${base} --base-trust base.trust --base-publisher boot-fixture --base-minimum-generation 2 --key home/state/keys/app.pkcs8 newer.boot"
  Then it is refused
  When I run "base prepare-rootfs --rootfs extra.cpio --rootfs-digest ${base} --base base.boot --base-digest ${base} --base-trust base.trust --base-publisher boot-fixture --key home/state/keys/app.pkcs8 refused.boot"
  Then it is refused

Scenario: a compiled program and a signed pack are sealed without a builder
  Given an owner config for a "x86_64" base
  And a "x86_64" typed pack in that config
  And a file "script" containing "#!/bin/sh"
  When I run "--json package seal --program script --pack typed --config owner/owner-build.toml app2.tinymachine"
  Then it succeeds
  And the field "status" is "sealed"
  And the field "arch" is "x86_64"
  When I run "package seal --program script --pack typed --config owner/owner-build.toml app2.tinymachine"
  Then it is refused
  When I run "package seal --program app --config owner/owner-build.toml other.tinymachine"
  Then it is refused
  And the output contains "not a Linux ELF"
  When I run "package seal --program script --pack absent --config owner/owner-build.toml other.tinymachine"
  Then it is refused

Scenario: a pack run takes a model key, and refuses a bad one before anything else
  Given an owner config for a "x86_64" base
  And a file "token" containing "sk-scenario"
  When I run "machine run --pack absent --config owner/owner-build.toml --model-credential missing -- app"
  Then it is refused
  And the output contains "credential refused"
  When I run "machine run --pack absent --config owner/owner-build.toml --model-credential token -- app"
  Then it is refused
  And the output contains "absent"
  When I run "machine run --pack absent --config owner/owner-build.toml --model-credential token --max-vcpus 2 -- app"
  Then it is refused
  And the output contains "launch settings"
  When I run "machine run --config owner/owner-build.toml --model-credential token -- app"
  Then it is refused
  And the output contains "launch settings"
  When I run "machine run --pack absent --config owner/owner-build.toml -- app" with "TINYMACHINES_MODEL_CREDENTIAL" set to "missing"
  Then it is refused
  And the output contains "credential refused"
  When I run "machine run owner --pack absent --config owner/owner-build.toml" with "TINYMACHINES_MODEL_CREDENTIAL" set to "missing"
  Then it is refused
  And the output contains "credential refused"

Scenario: a publisher's pack is installed once its key ID is given
  Given an owner config for a "x86_64" base
  And a "x86_64" typed pack in that config
  And a file "script" containing "#!/bin/sh"
  When I run "package seal-pack --pack-version 1 --name tools --publisher tools-publisher --arch x86_64 --rootfs extra.cpio --key owner/pack-signer/state/keys/app.pkcs8 tools.tinypack"
  And I save the SHA-384 of "owner/pack-signer/state/keys/app.public" as "publisher"
  And I run "package seal-pack --pack-version 1 --name asks --publisher tools-publisher --arch ${arch} --rootfs extra.cpio --key owner/pack-signer/state/keys/app.pkcs8 asks.tinypack"
  And I run "machine run --pack asks.tinypack --config owner/owner-build.toml -- script"
  Then it is refused
  And the output contains "pass --key with its public key file to `machine run`"
  When I run "--json package install tools.tinypack --key owner/pack-signer/state/keys/app.public --key-id ${publisher} --config owner/owner-build.toml"
  Then it succeeds
  And the field "status" is "installed"
  And the field "version" is "1"
  And the field "publisher" is "tools-publisher"
  When I run "audit operations"
  Then the output contains "${publisher}"
  When I run "package seal --program script --pack tools --config owner/owner-build.toml tools.tinymachine"
  Then it succeeds
  When I run "package install tools.tinypack --key owner/pack-signer/state/keys/app.public --key-id ${publisher} --config owner/owner-build.toml"
  Then it is refused
  And the output contains "already names a pack tools"
  When I run "package seal-pack --pack-version 1 --name more --publisher tools-publisher --arch x86_64 --rootfs extra.cpio --key owner/pack-signer/state/keys/app.pkcs8 more.tinypack"
  Then the output contains "version: 1"
  When I run "package install more.tinypack --key owner/pack-signer/state/keys/app.public --key-id ${publisher} --config owner/owner-build.toml"
  Then it succeeds
  And the output contains "installed pack more 1 from tools-publisher"
  When I run "package seal --program script --pack more --pack typed --config owner/owner-build.toml more.tinymachine"
  Then it succeeds

Scenario: a pack that is altered or signed by someone else is not installed
  Given an owner config for a "x86_64" base
  And a "x86_64" typed pack in that config
  And a file "script" containing "#!/bin/sh"
  When I run "package seal-pack --pack-version 1 --name tools --publisher tools --arch x86_64 --rootfs extra.cpio --key owner/pack-signer/state/keys/app.pkcs8 tools.tinypack"
  And I save the SHA-384 of "owner/pack-signer/state/keys/app.public" as "publisher"
  And I save the SHA-384 of "home/state/keys/app.public" as "stranger"
  And I run "package install tools.tinypack --key owner/pack-signer/state/keys/app.public --key-id ${stranger} --config owner/owner-build.toml"
  Then it is refused
  And the output contains "does not have the given key ID"
  When I run "package install tools.tinypack --key home/state/keys/app.public --key-id ${stranger} --config owner/owner-build.toml"
  Then it is refused
  And the output contains "signed with another key"
  When I copy "tools.tinypack" to "altered.tinypack"
  And I change the last byte of "altered.tinypack"
  And I run "package install altered.tinypack --key owner/pack-signer/state/keys/app.public --key-id ${publisher} --config owner/owner-build.toml"
  Then it is refused
  When I run "audit operations"
  Then the output does not contain "${publisher}"
  When I run "package seal --program script --pack tools --config owner/owner-build.toml tools.tinymachine"
  Then it is refused
  When I run "package install tools.tinypack --key owner/pack-signer/state/keys/app.public --key-id ${publisher} --config owner/owner-build.toml"
  Then it succeeds
  When I run "package seal-pack --pack-version 1 --name imposter --publisher tools --arch x86_64 --rootfs extra.cpio --key home/state/keys/app.pkcs8 imposter.tinypack"
  And I run "package install imposter.tinypack --key home/state/keys/app.public --key-id ${stranger} --config owner/owner-build.toml"
  Then it is refused
  And the output contains "trusts another key for tools"

Scenario: a pack made for another architecture is not sealed onto a base
  Given an owner config for a "aarch64" base
  And a "x86_64" typed pack in that config
  And a file "script" containing "#!/bin/sh"
  When I run "package seal --program script --pack typed --config owner/owner-build.toml other.tinymachine"
  Then it is refused
  When I run "package seal --program script --config owner/owner-build.toml plain.tinymachine"
  Then it succeeds
  And the output contains "for aarch64"

Scenario: an application is verified only for the architecture it was sealed for
  When I run "package seal-fixture --app app --arch x86_64 --key home/state/keys/app.pkcs8 --base-digest ${base} x86.tinymachine"
  Then it succeeds
  When I run "package verify x86.tinymachine --trust home/state/keys/app.trust --publisher fixture --arch x86_64 --abi linux-mailbox-v1 --minimum-generation 1"
  Then it succeeds
  When I run "package verify x86.tinymachine --trust home/state/keys/app.trust --publisher fixture --arch aarch64 --abi linux-mailbox-v1 --minimum-generation 1"
  Then it is refused

Scenario: a machine is sealed onto the base it names, for that base's architecture
  Given an owner config for a "aarch64" base
  And a file "script" containing "#!/bin/sh"
  When I run "base seal-fixture --arch x86_64 --kernel kernel --initramfs base.cpio --provenance provenance --key owner/boot-signer/state/keys/app.pkcs8 owner/other.boot"
  Then it succeeds
  When I save the base digest of "owner/other.boot" as "other"
  And I add "[custom_bases]" to "owner/owner-build.toml"
  And I add "other = { archive = 'other.boot', pin = '${other}', trust = { snapshot = 'boot-trust.toml', publisher = 'boot-fixture', minimum_generation = 1 } }" to "owner/owner-build.toml"
  And I run "--json package seal --program script --base other --config owner/owner-build.toml other.tinymachine"
  Then it succeeds
  And the field "arch" is "x86_64"
  When I run "--json package seal --program script --base default --config owner/owner-build.toml default.tinymachine"
  Then it succeeds
  And the field "arch" is "aarch64"
  When I run "package seal --program script --base absent --config owner/owner-build.toml absent.tinymachine"
  Then it is refused
  And the output contains "selected workload base is unavailable"

Scenario: a pack's default memory is used, and its minimum is enforced
  Given an owner config for a "aarch64" base
  And a "aarch64" typed pack in that config
  And a file "script" containing "#!/bin/sh"
  When I run "--json package seal-pack --pack-version 1 --name typed --publisher pack-fixture --rootfs extra.cpio --default-memory-mib 96 --minimum-memory-mib 64 --key owner/pack-signer/state/keys/app.pkcs8 owner/sized.tinypack"
  Then it succeeds
  When I save "archive_pin" as "sized"
  And I replace "typed.tinypack" with "sized.tinypack" in "owner/owner-build.toml"
  And I replace "${pin}" with "${sized}" in "owner/owner-build.toml"
  And I run "--json package seal --program script --pack typed --config owner/owner-build.toml default.tinymachine"
  Then it succeeds
  And the field "memory_mib" is "96"
  When I run "--json package seal --program script --pack typed --memory-mib 64 --config owner/owner-build.toml least.tinymachine"
  Then it succeeds
  And the field "memory_mib" is "64"
  When I run "package seal --program script --pack typed --memory-mib 63 --config owner/owner-build.toml less.tinymachine"
  Then it is refused
  And the output contains "does not meet a signed pack minimum"

Scenario: package seal does not sign a pack's larger size on its own
  Given an owner config for a "aarch64" base
  And a "aarch64" typed pack in that config
  And a file "script" containing "#!/bin/sh"
  And a software disk
  When I run "--json package seal-pack --pack-version 1 --name typed --publisher pack-fixture --disk owner/disk.ext4 --default-memory-mib 768 --key owner/pack-signer/state/keys/app.pkcs8 owner/large.tinypack"
  Then it succeeds
  When I save "archive_pin" as "large"
  And I replace "typed.tinypack" with "large.tinypack" in "owner/owner-build.toml"
  And I replace "${pin}" with "${large}" in "owner/owner-build.toml"
  And I run "base seal-fixture --software-mount --kernel kernel --initramfs base.cpio --provenance provenance --key owner/boot-signer/state/keys/app.pkcs8 owner/mounting.boot"
  And I save the base digest of "owner/mounting.boot" as "mounting"
  And I add "[custom_bases]" to "owner/owner-build.toml"
  And I add "disk-packs = { archive = 'mounting.boot', pin = '${mounting}', trust = { snapshot = 'boot-trust.toml', publisher = 'boot-fixture', minimum_generation = 1 } }" to "owner/owner-build.toml"
  And I run "package seal --program script --pack typed --config owner/owner-build.toml asked.tinymachine"
  Then it is refused
  And the output contains "run again with --memory-mib 768"
  When I run "--json package seal --program script --pack typed --memory-mib 768 --config owner/owner-build.toml asked.tinymachine"
  Then it succeeds
  And the field "memory_mib" is "768"

Scenario: a software disk is signed only in whole blocks
  Given a software disk
  When I run "--json package seal-pack --pack-version 1 --name tools --publisher tools --disk owner/disk.ext4 --key home/state/keys/app.pkcs8 disk.tinypack"
  Then it succeeds
  And the field "artifact" is "pack"
  When I run "package seal-pack --pack-version 1 --name tools --publisher tools --disk app --key home/state/keys/app.pkcs8 other.tinypack"
  Then it is refused
  And the output contains "size limit"

Scenario: the installed publishers show what a machine and its packs declare
  Given a sealed machine that cannot boot
  When I run "package inspect owner/app.tinymachine"
  Then it succeeds
  And the output contains "mailbox: utf8 input, utf8 reply"
  When I run "--json package inspect owner/app.tinymachine"
  Then it succeeds
  And the field "packs_verified" is "true"
  And the field "admitted" is "false"
  Given I replace "publisher = 'pack-fixture'" with "publisher = 'someone-else'" in "home/installed.toml"
  When I run "package inspect owner/app.tinymachine"
  Then it is refused

Scenario: a refused launch leaves a receipt that verifies from its own start
  Given a sealed machine that cannot boot
  And I change the last byte of "owner/app.tinymachine"
  When I run "init"
  And I run "--json machine run owner/app.tinymachine --config owner/run.toml"
  Then it is refused
  And the field "reason" is "boot_bundle_unverified"
  When I save "attempt_id" as "first"
  And I save "execution_receipt" as "receipt"
  And I run "--json machine run owner/app.tinymachine --config owner/run.toml"
  Then it is refused
  When I save "attempt_id" as "second"
  And I run "audit verify ${receipt} --trust-key home/state/keys/evidence.public --prior-checkpoint home/state/evidence/${first}/audit/initial.root --show-log"
  Then it succeeds
  And the output contains "Refused"
  And the output contains "audit record 0"
  When I run "audit verify ${receipt} --trust-key home/state/keys/evidence.public --prior-checkpoint home/state/evidence/${second}/audit/initial.root"
  Then it is refused
  When I run "machine inspect ${first} --evidence-root home/state/evidence --trust home/state/keys/evidence.public"
  Then it succeeds
  And the output contains "guest work may have run: no"
  And the output does not contain "Admitted"
  When I run "machine inspect ${first} --evidence-root home/state/evidence --trust home/state/keys/app.public"
  Then it is refused

Scenario: no way of launching runs a machine the operator did not pin
  Given a sealed machine that cannot boot
  And I replace "${app}" with "${base}" in "owner/run.toml"
  And I replace "${app}" with "${base}" in "home/installed.toml"
  When I run "init"
  And I run "--json machine run owner/app.tinymachine"
  Then it is refused
  And the field "reason" is "application_digest_mismatch"
  When I run "--json machine run owner/app.tinymachine --detach --config owner/run.toml"
  Then it is refused
  And the field "reason" is "application_digest_mismatch"
  When I run "--json machine warm owner/app.tinymachine --config owner/run.toml"
  Then it is refused
  And the field "reason" is "application_digest_mismatch"
  When I run "machine ps"
  Then the output contains "no runs"

Scenario: a new key signs a pack and is never overwritten
  When I run "key generate publisher"
  Then it succeeds
  And the output contains "key id"
  When I run "package seal-pack --pack-version 1 --name tools --publisher me --rootfs extra.cpio --key publisher.key tools.tinypack"
  Then it succeeds
  When I run "key generate publisher"
  Then it is refused

Scenario: a pack sealed without a key gets this machine's pack key, made once
  When I run "package seal-pack --pack-version 1 --name tools --publisher me --rootfs extra.cpio tools.tinypack"
  Then it succeeds
  And the output contains "state/keys/pack.public"
  When I save the SHA-384 of "home/state/keys/pack.public" as "publisher"
  And I run "package seal-pack --pack-version 2 --name tools --publisher me --rootfs extra.cpio again.tinypack"
  Then it succeeds
  And the output contains "${publisher}"

Scenario: a lost pack key is not replaced by a new one
  When I run "package seal-pack --pack-version 1 --name tools --publisher me --rootfs extra.cpio tools.tinypack"
  Then it succeeds
  When I remove "home/state/keys/pack.pkcs8"
  And I run "package seal-pack --pack-version 2 --name tools --publisher me --rootfs extra.cpio again.tinypack"
  Then it is refused
  And the output contains "refusing to replace it"

Scenario: a script runs with a pack file in one command
  Given an owner config for a "${arch}" base
  And a "${arch}" typed pack in that config
  And a file "script" containing "#!/bin/sh"
  When I run "package seal-pack --pack-version 1 --name tools --publisher tools-publisher --arch ${arch} --rootfs extra.cpio --key owner/pack-signer/state/keys/app.pkcs8 tools.tinypack"
  And I save the SHA-384 of "owner/pack-signer/state/keys/app.public" as "publisher"
  And I run "machine run --config owner/owner-build.toml --pack tools.tinypack -- script"
  Then it is refused
  And the output contains "--key"
  When I run "audit operations"
  Then the output does not contain "${publisher}"
  When I run "machine run --config owner/owner-build.toml --pack tools.tinypack --key owner/pack-signer/state/keys/app.public -- script"
  Then it is refused
  And the output contains "Sealing script and signing it with this machine's key."
  And the output contains "attempt"
  When I run "audit operations"
  Then the output contains "${publisher}"
  When I run "machine run --config owner/owner-build.toml --pack tools.tinypack --key owner/pack-signer/state/keys/app.public -- script"
  Then it is refused
  And the output does not contain "Sealing script"
  And the output contains "attempt"
  Given a file "script" containing "#!/bin/dash"
  When I run "machine run --config owner/owner-build.toml --pack tools.tinypack --key owner/pack-signer/state/keys/app.public -- script"
  Then it is refused
  And the output contains "Sealing script"

Scenario: what a script run cannot take is refused before anything is installed
  Given an owner config for a "${arch}" base
  And a "${arch}" typed pack in that config
  And a file "script" containing "#!/bin/sh"
  And a file "app" containing "not a script"
  When I run "package seal-pack --pack-version 1 --name tools --publisher tools-publisher --arch ${arch} --rootfs extra.cpio --key owner/pack-signer/state/keys/app.pkcs8 tools.tinypack"
  And I copy "tools.tinypack" to "again.tinypack"
  And I save the SHA-384 of "owner/pack-signer/state/keys/app.public" as "publisher"
  And I run "machine run --config owner/owner-build.toml --key owner/pack-signer/state/keys/app.public --pack tools.tinypack --pack again.tinypack -- script"
  Then it is refused
  And the output contains "two packs named tools"
  When I run "machine run --config owner/owner-build.toml --pack nonesuch -- script"
  Then it is refused
  And the output contains "no pack named nonesuch is published"
  When I run "machine run --config owner/owner-build.toml --key owner/pack-signer/state/keys/app.public --pack tools.tinypack --env LD_PRELOAD=x -- script"
  Then it is refused
  And the output contains "is not an environment value that can be passed"
  When I run "machine run --config owner/owner-build.toml --key owner/pack-signer/state/keys/app.public --pack tools.tinypack -- app"
  Then it is refused
  And the output contains "not an application of these packs or a #! script"
  When I run "machine run . --pack tools.tinypack -- script"
  Then it is refused
  And the output contains "names no other target"
  When I run "machine run sealed.tinymachine -- script"
  Then it is refused
  And the output contains "names no other target"
  When I run "machine run sealed --pack tools.tinypack"
  Then it is refused
  And the output contains "or script after --"
  When I run "machine run sealed.tinymachine --pack tools.tinypack"
  Then it is refused
  And the output contains "a .tinymachine already holds its packs"
  When I run "audit operations"
  Then the output does not contain "${publisher}"

Scenario: a disk pack declares the programs it offers
  Given a private directory "owner"
  And a software disk
  And a file "apps.toml" containing "application = [{ name = 'show', program = 'show' }]"
  And a file "loader.toml" containing "application = [{ name = 'show', program = 'show', env = ['LD_PRELOAD'] }]"
  When I run "package seal-pack --pack-version 1 --name tools --publisher tools --disk owner/disk.ext4 --applications apps.toml --key home/state/keys/app.pkcs8 tools.tinypack"
  Then it succeeds
  When I run "package seal-pack --pack-version 1 --name tools --publisher tools --disk owner/disk.ext4 --applications loader.toml --key home/state/keys/app.pkcs8 other.tinypack"
  Then it is refused

Scenario: a machine is sealed to run a pack's application
  Given an owner config for a "aarch64" base
  And a "aarch64" typed pack in that config
  And a software disk
  And a file "apps.toml" containing "application = [{ name = 'show', program = 'show', takes_args = true, env = ['K'] }]"
  And a file "script" containing "#!/bin/sh"
  When I run "base seal-fixture --software-mount --kernel kernel --initramfs base.cpio --provenance provenance --key owner/boot-signer/state/keys/app.pkcs8 owner/mounting.boot"
  Then it succeeds
  When I save the base digest of "owner/mounting.boot" as "mounting"
  And I add "[custom_bases]" to "owner/owner-build.toml"
  And I add "disk-packs = { archive = 'mounting.boot', pin = '${mounting}', trust = { snapshot = 'boot-trust.toml', publisher = 'boot-fixture', minimum_generation = 1 } }" to "owner/owner-build.toml"
  And I run "package seal-pack --pack-version 1 --name tools --publisher tools-publisher --arch aarch64 --disk owner/disk.ext4 --applications apps.toml --key owner/pack-signer/state/keys/app.pkcs8 owner/tools.tinypack"
  And I save the SHA-384 of "owner/pack-signer/state/keys/app.public" as "publisher"
  And I run "package install owner/tools.tinypack --key owner/pack-signer/state/keys/app.public --key-id ${publisher} --config owner/owner-build.toml"
  Then it succeeds
  When I run "package seal --pack tools --env K=v --config owner/owner-build.toml shown.tinymachine -- show one"
  Then it succeeds
  When I run "package seal --pack tools --config owner/owner-build.toml absent.tinymachine -- shwo"
  Then it is refused
  And the output contains "tools offers: show"
  When I run "package seal --pack tools --env K=v --program script --config owner/owner-build.toml both.tinymachine"
  Then it is refused
  When I run "package seal --pack tools --program script --config owner/owner-build.toml both.tinymachine -- show"
  Then it is refused
  When I run "package seal --pack tools --config owner/owner-build.toml neither.tinymachine"
  Then it is refused
