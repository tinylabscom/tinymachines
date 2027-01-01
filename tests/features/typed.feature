@vm
Feature: A machine whose signed pack fixes the types of its calls

Scenario: text goes in and comes back, and nothing else crosses
  Given a built machine with a typed contract
  And a file "input" containing "hi"
  And a file "binary" that is not text
  And a file "wrong" containing "bad"
  When I run "--json machine run owner/app.tinymachine --detach"
  Then it succeeds
  When I save "run_id" as "id"
  And I run "--json machine call ${id} --input input"
  Then it succeeds
  And the output contains "hello"
  When I run "--json machine call ${id} --input binary"
  Then it is refused
  And the field "outcome.kind" is "refused"
  And the field "outcome.reason" is "invalid_protocol"
  When I save "attempt_id" as "refused"
  And I run "--json machine inspect ${refused}"
  Then it succeeds
  And the field "diagnosis.guest_may_have_run" is "false"
  When I run "--json machine call ${id} --input wrong"
  Then it is refused
  And the field "outcome.kind" is "failed"
  And the field "outcome.reason" is "result_withheld"
  When I run "--json machine call ${id} --input input"
  Then it succeeds
  And the output contains "hello"
  When I run "machine stop ${id}"
  Then it succeeds
  When I run "machine wait ${id}"
  Then it succeeds

@linux
Scenario: a script runs with the interpreter its signed pack brought
  Given a file "script" containing "#!/software/typed/show"
  And a machine that runs the script "script"
  When I run "machine run owner/app.tinymachine"
  Then it succeeds
  And the standard output is the same as "script"

@linux
Scenario: a script runs with a pack file in one command, on the interpreter it brought
  Given a file "script" containing "#!/software/typed/show"
  And a machine that runs the script "script"
  And the pack is not yet named in that config
  When I run "machine run --config owner/owner-build.toml --pack owner/typed.tinypack --key owner/pack-signer/state/keys/app.public -- script"
  Then it succeeds
  And the standard output is the same as "script"

Scenario: a program reads the software disk its signed pack brought
  Given a built machine with a software disk
  And a file "input" containing "hi"
  When I run "--json machine run owner/app.tinymachine --detach"
  Then it succeeds
  When I save "run_id" as "id"
  And I run "--json machine call ${id} --input input"
  Then it succeeds
  And the output contains "hello"
  When I run "machine stop ${id}"
  Then it succeeds
  When I run "package seal --program hello/app.c --config owner/owner-build.toml bare.tinymachine"
  Then it is refused
  And the output contains "selected workload base is unavailable"

@linux
Scenario: a script is given its arguments and environment
  Given a file "script" containing "#!/software/typed/show"
  And a machine that runs the script "script"
  When I run "machine run --config owner/owner-build.toml --pack typed --env K=v -- script one -v"
  Then it succeeds
  And the output contains "one"
  And the output contains "-v"
  And the output contains "K=v"

@linux
Scenario: a pack's application runs with its arguments, without a script
  Given a file "script" containing "#!/software/typed/show"
  And a machine that runs the script "script"
  And the pack is not yet named in that config
  When I run "machine run --config owner/owner-build.toml --pack owner/typed.tinypack --key owner/pack-signer/state/keys/app.public --env K=v -- show one two"
  Then it succeeds
  And the output contains "one"
  And the output contains "two"
  And the output contains "K=v"
  When I run "machine run --config owner/owner-build.toml --pack typed --env OTHER=v -- show"
  Then it is refused
  And the output contains "is not an environment value that can be passed"
  When I run "--json package seal --config owner/owner-build.toml --pack typed --memory-mib 512 shown.tinymachine -- show sealed-word"
  Then it succeeds
  Given that sealed machine is installed
  When I run "machine run shown.tinymachine"
  Then it succeeds
  And the output contains "sealed-word"

Scenario: a machine with a software disk runs at the size it was sealed with
  Given a built machine with a software disk from the "memory" project with "768" MiB
  And a file "input" containing "hi"
  When I run "machine run owner/app.tinymachine --input input"
  Then it succeeds
  And the output contains "more than 600 MiB"
  When I run "machine run owner/app.tinymachine --memory-mib 768"
  Then it is refused
  And the output contains "already holds its memory size"

@macos
Scenario: run takes the memory size when it builds with a software disk
  Given a built machine with a software disk from the "memory" project with "768" MiB
  And a file "input" containing "hi"
  When I run "machine run --config owner/owner-build.toml --pack typed hello --input input"
  Then it succeeds
  And the output contains "at most 512 MiB"
  When I run "machine run --config owner/owner-build.toml --pack typed --memory-mib 768 hello --input input"
  Then it succeeds
  And the output contains "more than 600 MiB"
  # A project is not trusted to take more than the default on its own say.
  Given the project "hello" asks for "768" MiB
  When I run "machine run --config owner/owner-build.toml --pack typed hello --input input"
  Then it is refused
  And the output contains "run again with --memory-mib 768"

@macos
Scenario: build does not sign a project's larger size on its own
  Given a built machine with a software disk from the "memory" project with "768" MiB
  And the project "hello" asks for "768" MiB
  When I run "build hello --config owner/owner-build.toml --base default --pack typed --output owner/asked.tinymachine"
  Then it is refused
  And the output contains "run again with --memory-mib 768"
  When I run "--json build hello --config owner/owner-build.toml --base default --pack typed --memory-mib 768 --output owner/asked.tinymachine"
  Then it succeeds
  And the field "memory_mib" is "768"

@macos
Scenario: run refuses a memory size for a build without a software disk
  Given a built machine
  When I run "machine run --config owner/owner-build.toml --memory-mib 768 hello"
  Then it is refused
  And the output contains "only a machine with a software disk"

@linux
Scenario: a pack's application gets the memory the run asks for
  Given a file "script" containing "#!/software/typed/show"
  And a machine that runs the script "script"
  When I run "machine run --config owner/owner-build.toml --pack typed -- show memory"
  Then it succeeds
  And the output contains "at most 512 MiB"
  When I run "machine run --config owner/owner-build.toml --pack typed --memory-mib 768 -- show memory"
  Then it succeeds
  And the output contains "more than 600 MiB"

Scenario: a larger machine with a software disk is kept warm at its size
  Given a built machine with a software disk from the "memory" project with "768" MiB
  And a file "input" containing "hi"
  When I start "--json machine warm owner/app.tinymachine"
  And it reports "warm" "1" times
  And I run "--json machine run owner/app.tinymachine --require-warm --input input"
  Then it succeeds
  And the field "source" is "warm"
  And the output contains "more than 600 MiB"
