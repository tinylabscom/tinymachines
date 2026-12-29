# Release keys

Who holds a signing key decides what every installed machine will trust. This is
the procedure for the keys that sign what we publish. It describes what the
owner does; no agent, CI job or repository ever holds a private release key.

## Why a key matters

A signing key is your signature stamp: anyone holding a copy can sign as you.

1. We publish the Python pack, signed with our key.
2. Someone installs it and tells their computer to trust what `tinylabscom` signed.
3. From then on their computer accepts anything that key signed. It cannot tell
   who did the signing.
4. Someone else gets a copy of the key file, puts their own code in a "Python"
   pack and signs it.
5. They get it to that person, say through a false download link or a hijacked
   repository. It passes every check, and their code goes into that machine.

The key is a plain file. An agent runs commands as its user, so it can read what
that user can, and so can anything it runs or is tricked into running.

Replacing a key is cheap while nobody depends on it: make a new one and sign the
releases again. Afterwards every user has to change their own trust settings.

## The keys

| Key | Signs | Public half |
| --- | --- | --- |
| Official pack publisher `tinylabscom` | packs | `tinylabscom.public` in the packs repository |
| Base and application publisher | released bases and programs | not made yet |
| Apple Developer ID | the macOS program and disk image | Apple's certificate |

Each is used for one thing. A development key is never reused as a release key.

## Make one

On a machine or user account where no agent runs, with OpenSSL 3.5 or newer:

```sh
umask 077
openssl genpkey -algorithm ML-DSA-87 -outform DER -out NAME-key.der
openssl pkey -in NAME-key.der -inform DER -pubout -outform DER | tail -c 2592 > NAME.public
shasum -a 384 NAME.public   # the key ID
```

`NAME-key.der` is not encrypted: keep it on an encrypted volume that is mounted
only to sign. Publish `NAME.public`, and give the key ID through a second channel.

## Back it up

```sh
openssl pkey -in NAME-key.der -inform DER -aes-256-cbc -out NAME-key.backup.pem
```

Choose a long passphrase. Store the backup offline, apart from the passphrase,
and restore it once to check that it gives the same key ID.

## Lost or stolen

No revocation is pushed to installed machines: a signed revocation feed is not
built. Each operator acts on their own trust file.

- **Stolen:** announce it through the second channel. Operators add the key ID to
  `revoked_keys`, raise `generation`, and name the new key. Launch then refuses
  everything the old key signed, so publish it again under the new key first.
- **Lost:** restore the backup. Without one, make a new key, and operators name
  it with a higher `generation`.

[Rolled-back trust is refused](../../docs/operators.md#rolled-back-trust-is-refused).

## Before anything is public

- The first pass of the [security review](security-review-brief.md) is done and
  its serious findings are fixed.
- The private key has never been on a machine where an agent runs. If it has,
  replace it before the first public release.
