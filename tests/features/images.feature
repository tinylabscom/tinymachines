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
