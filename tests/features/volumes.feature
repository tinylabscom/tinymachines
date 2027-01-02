Feature: named volumes

Scenario: a volume is created once and listed
  When I run "volume create notes --size 8M"
  Then it succeeds
  And the output contains "created volume notes"
  When I run "volume ls"
  Then it succeeds
  And the output contains "8388608 bytes"
  When I run "--json volume ls"
  Then it succeeds
  And the output contains "8388608"
  When I run "volume create notes --size 8M"
  Then it is refused
  And the output contains "already named notes"

Scenario: a volume is removed once
  When I run "volume create notes --size 4096"
  And I run "volume rm notes"
  Then it succeeds
  And the output contains "removed volume notes"
  When I run "volume rm notes"
  Then it is refused
  And the output contains "no volume named notes"

Scenario: volumes are not listed where their folder is not private
  Given a private directory "home/state"
  And a file "home/state/volumes" writable by others containing "x"
  When I run "volume ls"
  Then it is refused
