@vm
Feature: A machine kept running in the background

Scenario: start, call, read the output and stop
  Given a built machine from the "service" project
  And a file "input" containing "hi"
  When I run "--json machine run owner/app.tinymachine --detach"
  Then it succeeds
  When I save "run_id" as "id"
  And I save "name" as "name"
  And I run "machine ps"
  Then it succeeds
  And the output contains "${id}"
  And the output contains "${name}"
  When I run "machine call ${id} --input input"
  Then it succeeds
  And the output contains "hello"
  When I run "machine call ${id} --input input --stream"
  Then it succeeds
  And the output contains "attached at stdout"
  And the output contains "hello"
  When I run "machine send ${id} --input input"
  Then it succeeds
  And the output contains "accepted"
  When I run "machine logs ${id}"
  Then it succeeds
  When I run "machine stop ${id}"
  Then it succeeds
  When I run "machine wait ${id}"
  Then it succeeds
  When I run "machine ps"
  Then the output contains "no running machines"
  When I run "machine ps --all"
  Then it succeeds
  And the output contains "${id}"
  And the output contains "stopped"

Scenario: a machine is reached by the name it was given
  Given a built machine from the "service" project
  And a file "input" containing "hi"
  When I run "--json machine run owner/app.tinymachine --detach --name builder"
  Then it succeeds
  And the field "name" is "builder"
  When I run "machine run owner/app.tinymachine --detach --name builder"
  Then it is refused
  And the output contains "already named builder"
  When I pipe "input" into "machine call builder"
  Then it succeeds
  And the output contains "hello"
  When I pipe "input" into "machine send builder"
  Then it succeeds
  When I run "machine stop builder"
  Then it succeeds
  When I run "machine wait builder"
  Then it succeeds
  When I run "machine inspect builder"
  Then it succeeds
  When I run "machine call builder"
  Then it is refused

Scenario: an explicit run configuration serves the same machine
  Given a built machine from the "service" project
  And a file "input" containing "hi"
  When I run "--json machine run --detach owner/app.tinymachine --config owner/run.toml"
  Then it succeeds
  When I save "run_id" as "id"
  And I run "machine call ${id} --input input"
  Then it succeeds
  And the output contains "hello"
  When I run "machine logs ${id}"
  Then it succeeds
  When I run "machine send ${id} --input input"
  Then it succeeds
  When I run "machine stop ${id}"
  Then it succeeds
  When I run "machine wait ${id}"
  Then it succeeds

Scenario: a refused start records no run and says why
  Given a built machine from the "service" project
  And I replace "${app}" with "${base}" in "owner/run.toml"
  When I run "--json machine run --detach owner/app.tinymachine --config owner/run.toml"
  Then it is refused
  When I save "attempt_id" as "attempt"
  And I run "--json machine inspect ${attempt}"
  Then it succeeds
  And the field "diagnosis.stage" is "admission"
  And the field "diagnosis.guest_may_have_run" is "false"
  When I run "machine ps"
  Then the output contains "no runs"

Scenario: only the key a machine was started with may use it, and inspect says who sent what
  Given a built machine from the "service" project
  And a file "input" containing "hi"
  When I run "--json machine run owner/app.tinymachine --detach"
  Then it succeeds
  When I save "run_id" as "id"
  And I set aside this host's sender key
  And I run "machine call ${id} --input input"
  Then it is refused
  When I run "machine send ${id} --input input"
  Then it is refused
  When I run "machine logs ${id}"
  Then it is refused
  When I run "machine wait ${id}"
  Then it is refused
  When I run "machine stop ${id}"
  Then it is refused
  When I put back this host's sender key
  And I run "machine call ${id} --input input"
  Then it succeeds
  When I run "machine inspect ${id}"
  Then it succeeds
  And the output contains "owner  call  Mailbox(Replied)"
  And the output contains "unverified  call  Mailbox(Refused(WrongCaller))"
  And the output contains "unverified  stop"
  When I run "machine stop ${id}"
  Then it succeeds

Scenario: an owner that dies is never reported stopped
  Given a built machine from the "service" project
  When I run "--json machine run owner/app.tinymachine --detach"
  Then it succeeds
  When I save "run_id" as "id"
  And I kill the owner of the detached run
  And I run "machine wait ${id}"
  Then it is refused
  And the output contains "not confirmed"

Scenario: a lost virtual machine is never reported stopped
  Given a built machine from the "service" project
  And a file "input" containing "hi"
  When I run "--json machine run owner/app.tinymachine --detach"
  Then it succeeds
  When I save "run_id" as "id"
  And I kill the virtual machine of the detached run
  And I run "machine call ${id} --input input"
  Then it is refused
  When I run "machine wait ${id}"
  Then it is refused
  When I run "--json machine inspect ${id}"
  Then it succeeds
  And the field "outcome.kind" is "unknown"
  And the field "outcome.reason" is "stop_unconfirmed"

Scenario: a sender listed in senders.toml sends, and the log names them
  Given a built machine from the "service" project
  And a file "input" containing "hi"
  And a file "home/senders.toml" containing "sender = [{ name = 'release-bot', key = 'bot.key' }]"
  When I run "--json machine run owner/app.tinymachine --detach"
  Then it succeeds
  When I save "run_id" as "id"
  And I run "machine call ${id} --input input" as "release-bot"
  Then it succeeds
  And the output contains "hello"
  When I run "machine logs ${id}" as "release-bot"
  Then it succeeds
  When I run "machine stop ${id}" as "release-bot"
  Then it is refused
  When I run "machine call ${id} --input input" as "deploy"
  Then it is refused
  And the output contains "lists no sender deploy"
  When I let others read "home/bot.key"
  And I run "machine call ${id} --input input" as "release-bot"
  Then it is refused
  And the output contains "readable only by you"
  When I run "machine call ${id} --input input"
  Then it succeeds
  When I run "machine stop ${id}"
  Then it succeeds
  When I run "machine wait ${id}"
  Then it succeeds
  When I run "machine inspect ${id}"
  Then it succeeds
  And the output contains "release-bot"

Scenario: a sender list that cannot be trusted is refused
  Given a built machine from the "service" project
  And a file "input" containing "hi"
  When I run "--json machine run owner/app.tinymachine --detach"
  Then it succeeds
  When I save "run_id" as "id"
  And I run "machine call ${id} --input input" as "release-bot"
  Then it is refused
  And the output contains "lists no sender release-bot"
  Given a file "home/senders.toml" containing "sender = [{ name = 'owner', key = 'bot.key' }]"
  When I run "machine call ${id} --input input" as "release-bot"
  Then it is refused
  And the output contains "senders.toml is not a valid sender list"
  Given a file "home/senders.toml" containing "sender = [{ name = 'release-bot', key = 'bot.key' }]"
  When I let others read "home/senders.toml"
  And I run "machine call ${id} --input input" as "release-bot"
  Then it is refused
  And the output contains "readable only by you"
  When I run "machine stop ${id}"
  Then it succeeds
