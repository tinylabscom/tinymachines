@vm
Feature: An ordinary program run on its input

Scenario: --input becomes stdin, and the streams and status come back
  Given a built machine from the "filter" project
  And a file "input" containing "tm input"
  When I run "machine run owner/app.tinymachine --input input"
  Then it succeeds
  And the standard output is the same as "input"
  And the output contains "filtered 8 bytes"
  And the output contains "source: cold"

Scenario: piped data is used without --input
  Given a built machine from the "filter" project
  And a file "input" containing "piped"
  When I pipe "input" into "machine run owner/app.tinymachine"
  Then it succeeds
  And the standard output is the same as "input"

Scenario: empty input still ends
  Given a built machine from the "filter" project
  And a file "input" containing ""
  When I run "machine run owner/app.tinymachine --input input"
  Then it succeeds
  And the standard output is the same as "input"
  And the output contains "filtered 0 bytes"

Scenario: with no --input the program runs on empty input and prints its output
  Given a built machine from the "filter" project
  When I run "machine run owner/app.tinymachine"
  Then it succeeds
  And the output contains "filtered 0 bytes"

Scenario: a program has a /tmp and loopback without any pack
  Given a built machine from the "local" project
  When I run "machine run owner/app.tinymachine"
  Then it succeeds
  And the output contains "tmp and loopback work"

Scenario: the program's own status is the command's
  Given a built machine from the "filter" project
  And a file "input" containing "x"
  When I run "machine run owner/app.tinymachine --input input"
  Then it exits with status "3"
  And it is refused
  And the standard output is the same as "input"

Scenario: a program written for calls is not run as a filter
  Given a built machine from the "service" project
  And a file "input" containing "hi"
  When I run "machine run owner/app.tinymachine --input input"
  Then it exits with status "141"
  And it is refused

Scenario: --json holds 64 MiB of output and no more
  Given a built machine from the "flood" project
  And a file "fits" containing "67108864"
  And a file "over" containing "200000000"
  When I run "machine run owner/app.tinymachine --input fits --json"
  Then it succeeds
  When I run "machine run owner/app.tinymachine --input over --json"
  Then it is refused
  And the field "output_complete" is "false"
  And the output contains "machine run without --json to stream it"

@macos
Scenario: a reader that stops partway ends the run quietly on a Mac
  Given a built machine from the "flood" project
  And a file "input" containing "200000000"
  And a file "prefix" containing "aaaaaa"
  When I read "6" bytes from "machine run owner/app.tinymachine --input input" and stop
  Then it exits with status "141"
  And it is refused
  And the standard output is the same as "prefix"

@linux
Scenario: a reader that stops partway is not recorded as a clean stop on Linux
  Given a built machine from the "flood" project
  And a file "input" containing "200000000"
  And a file "prefix" containing "aaaaaa"
  When I read "6" bytes from "machine run owner/app.tinymachine --input input" and stop
  Then it exits with status "1"
  And it is refused
  And the standard output is the same as "prefix"
  And the output contains "StopFailed"
  And the output does not contain "VM stopped"

Scenario: the guest reaches no network
  Given a built machine from the "isolated" project
  And a file "input" containing ""
  When I run "machine run owner/app.tinymachine --input input"
  Then it succeeds
  And the output contains "interfaces: lo"
  And the output does not contain "interfaces: lo "
  And the output contains "external connection: no route"
  And the output contains "vsock: refused"
  And the output contains "unix socket pair: yes"
