@images
Feature: The command of a public image, on the image's own files

Scenario: public image: an empty home is set up from the published files
  Given a file "script" containing "print(6 * 7)"
  When I pipe "script" into "machine run python:3.12-slim"
  Then it succeeds
  And the output contains "Setting up this machine: downloading"
  And the output contains "42"
  When I pipe "script" into "machine run python:3.12-slim"
  Then it succeeds
  And the output contains "42"
  And the output does not contain "Setting up"

@macos
Scenario: public image: a setup that cannot download changes nothing
  When I run "machine run alpine:3.21" with the network cut
  Then it is refused
  And the output contains "cannot download https://github.com/tinylabscom/tinymachines/releases/download/"
  And there is no "home/owner-build.toml"

Scenario: public image: two tags of one image each run on their own disk
  Given a file "script" containing "cat /etc/alpine-release; id -u; exit 7"
  When I pipe "script" into "machine run alpine:3.20 --config ${image_config}"
  Then it exits with status "7"
  And the output contains "Pulling alpine:3.20"
  And the output contains "no publisher's signature was checked"
  And the output contains "Running image alpine:3.20 (sha256:"
  And the output contains "3.20."
  When I pipe "script" into "machine run alpine:3.21 --config ${image_config}"
  Then it exits with status "7"
  And the output contains "3.21."
  When I pipe "script" into "machine run alpine:3.20 --config ${image_config}"
  Then it exits with status "7"
  And the output contains "3.20."
  And the output contains "Running image alpine:3.20 (sha256:"
  And the output does not contain "Pulling"

Scenario: public image: Python reads its program from the input
  Given a file "script" containing "import sys; print('sum', 6 * 7); sys.exit(5)"
  When I pipe "script" into "machine run python:3.12-slim --config ${image_config}"
  Then it exits with status "5"
  And the output contains "sum 42"

Scenario: public image: Debian's shell reads its script from the input
  Given a file "script" containing "cat /etc/debian_version; exit 3"
  When I pipe "script" into "machine run debian:12-slim --config ${image_config}"
  Then it exits with status "3"
  And the output contains "12."

Scenario: public image: --pull asks the registry again
  Given a file "script" containing "echo from busybox"
  When I run "machine run busybox --config ${image_config}"
  Then it succeeds
  When I pipe "script" into "machine run busybox --config ${image_config} --pull"
  Then it succeeds
  And the output contains "Pulling busybox"
  And the output contains "from busybox"

Scenario: public packages: a recipe makes the same signed packs again from its lock
  Given a file "tool.toml" containing "name = 'tool'"
  And I add "version = '1'" to "tool.toml"
  And I add "publisher = 'me'" to "tool.toml"
  And I add "alpine = '3.25'" to "tool.toml"
  And I add "packages = ['jq']" to "tool.toml"
  When I run "package build tool.toml"
  Then it succeeds
  And the output contains "sealed ./tool-aarch64.tinypack"
  And the output contains "sealed ./tool-x86_64.tinypack"
  When I run "package build --check tool.toml"
  Then it succeeds
  And the output contains "both disks match the lock"
  When I run "key generate packs"
  And I run "--json package build --update --key packs.key tool.toml again"
  Then it succeeds
  And the field "status" is "sealed"
  When I run "package build tool.toml"
  Then it is refused

Scenario: public packages: Python starts by name and for a script from a recipe's pack
  Given a file "python.toml" containing "name = 'python'"
  And I add "version = '1'" to "python.toml"
  And I add "publisher = 'me'" to "python.toml"
  And I add "memory_mib = 512" to "python.toml"
  And I add "alpine = '3.25'" to "python.toml"
  And I add "packages = ['python3']" to "python.toml"
  And I add "[[application]]" to "python.toml"
  And I add "name = 'python'" to "python.toml"
  And I add "program = 'usr/bin/python3'" to "python.toml"
  And I add "takes_args = true" to "python.toml"
  When I run "package build python.toml"
  Then it succeeds
  When I run "machine run --pack python-${arch}.tinypack --key home/state/keys/pack.public -- python -c print(12345*6789)"
  Then it succeeds
  And the output contains "83810205"
  Given a file "main.py" containing "#!/usr/bin/env python3"
  And I add "import ctypes, sqlite3, ssl" to "main.py"
  And I add "print('script ran', ssl.OPENSSL_VERSION)" to "main.py"
  When I run "machine run --pack python-${arch}.tinypack --key home/state/keys/pack.public -- main.py"
  Then it succeeds
  And the output contains "script ran OpenSSL 3."

Scenario: public packages: a pack holding a downloaded tarball gives a prefix to publish
  Given a file "web.toml" containing "name = 'web'"
  And I add "version = '1'" to "web.toml"
  And I add "publisher = 'me'" to "web.toml"
  And I add "alpine = '3.25'" to "web.toml"
  And I add "packages = []" to "web.toml"
  And I add "[[source]]" to "web.toml"
  And I add "into = '/lib'" to "web.toml"
  And I add "aarch64 = 'https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz'" to "web.toml"
  And I add "x86_64 = 'https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz'" to "web.toml"
  When I run "package build web.toml"
  Then it succeeds
  And the output contains "never a pack"
  And the output contains "web-aarch64.tinypack-prefix"
  When I run "package build --check web.toml"
  Then it succeeds
