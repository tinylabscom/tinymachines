#!/bin/sh
# A worker that says its VM is loaded, and then only waits for its owner to go.
printf '\0'
exec cat >/dev/null
