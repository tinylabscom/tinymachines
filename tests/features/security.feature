@vm
Feature: A launch refuses what it should, and leaves evidence

Background:
  Given a built machine
  And a file "input" containing "tm-private-input"

Scenario: only the pinned application launches
  Given I replace "${app}" with "${base}" in "owner/run.toml"
  When I run "machine run owner/app.tinymachine --config owner/run.toml --input input"
  Then it is refused

Scenario: a changed machine does not launch
  Given I change the last byte of "owner/app.tinymachine"
  When I run "machine run owner/app.tinymachine --config owner/run.toml --input input"
  Then it is refused

Scenario: trust cannot be rolled back
  Given I copy "owner/app-trust.toml" to "older.toml"
  And I replace "generation = 1" with "generation = 2" in "owner/app-trust.toml"
  When I run "machine run owner/app.tinymachine --config owner/run.toml --input input"
  Then it succeeds
  Given I copy "older.toml" to "owner/app-trust.toml"
  When I run "machine run owner/app.tinymachine --config owner/run.toml --input input"
  Then it is refused
  And the output contains "older than this host already accepted"

Scenario: the receipt verifies, holds no input, and cannot be altered
  When I run "--json machine run owner/app.tinymachine --config owner/run.toml --input input"
  Then it succeeds
  When I save "execution_receipt" as "receipt"
  And I run "audit verify ${receipt} --trust-key home/state/keys/evidence.public --show-log"
  Then it succeeds
  And the output contains "ConfirmedStop"
  And the output does not contain "tm-private-input"
  When I run "audit verify ${receipt} --trust-key home/state/keys/app.public"
  Then it is refused
  Given I copy "${receipt}" to "altered.receipt"
  And I change the last byte of "altered.receipt"
  When I run "audit verify altered.receipt --trust-key home/state/keys/evidence.public"
  Then it is refused
