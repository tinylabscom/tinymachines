@vm
Feature: Launch time

# The test-only launch budget is shared with mailbox readiness. This times the
# whole `run` process, from start to a confirmed VM stop.
@launch-trace
Scenario: a built machine answers within the cold-launch target
  Given a built machine
  And a file "input" containing "hi"
  When I run "machine run owner/app.tinymachine --input input"
  Then it succeeds
  And it finishes within "${launch_budget_ms}" ms
  When I run "machine run owner/app.tinymachine --input input"
  Then it succeeds
  And it finishes within "${launch_budget_ms}" ms
  When I run "machine run owner/app.tinymachine --input input"
  Then it succeeds
  And it finishes within "${launch_budget_ms}" ms

# `run --detach` returns once the machine is serving, so this is its readiness.
Scenario: a background machine is serving within the launch target
  Given a built machine
  When I run "--json machine run owner/app.tinymachine --detach"
  Then it succeeds
  And it finishes within "${launch_budget_ms}" ms
  When I save "run_id" as "id"
  And I run "machine stop ${id}"
  Then it succeeds

# The 50 ms target is until the VM is ready, and `just bench-launch` checks it.
# This times the whole run, as above, against about twice what the KVM runner takes.
@linux
Scenario: a machine kept warm answers within its limit
  Given a built machine
  And a file "input" containing "hi"
  When I start "--json machine warm owner/app.tinymachine"
  And it reports "warm" "1" times
  And I run "machine run owner/app.tinymachine --require-warm --input input"
  Then it succeeds
  And it finishes within "100" ms
  When it reports "warm" "2" times
  And I run "machine run owner/app.tinymachine --require-warm --input input"
  Then it succeeds
  And it finishes within "100" ms
  When it reports "warm" "3" times
  And I run "machine run owner/app.tinymachine --require-warm --input input"
  Then it succeeds
  And it finishes within "100" ms
