# restic-age-key

Use asymmetric [age](https://age-encryption.org/) keys instead of a password on your [restic](https://restic.net) repository.

## Usage

### `list`

List keys:

```sh
restic-age-key list \
  --repo /tmp/restic-repo \
  --identity-file key.txt

 ID        Age Pubkey                                               User  Host  Created
---------------------------------------------------------------------------------------------------
 abcd1234  age1pq1437yt7eqtzk8vg66e2694xuqrlu4d95rd[...]0jdsx8etwg  john  foo   2025-01-01 12:00:00
 efgh5678  age1pq1savr5swz2zee33keh8qaywkp2gn8vg94j[...]ctyurxsr02  john  bar   2025-01-01 12:00:00
 ijkl9012                                                           john  baz   2025-01-01 12:00:00
---------------------------------------------------------------------------------------------------
```

### `add`

Add first age key using existing password:

```sh
restic-age-key add \
  --repo /tmp/restic-repo \
  --password secret \
  --recipient age1pq1437yt7eqtzk8vg66e2694xuqrlu4d95rd...
```

Add subsequent age keys using another age key:

```sh
restic-age-key add \
  --repo /tmp/restic-repo \
  --identity-file key.txt \
  --recipient age1pq1437yt7eqtzk8vg66e2694xuqrlu4d95rd...
```

### `set`

Update and replace all age keys with a given recipients file:

```sh
restic-age-key set \
  --repo /tmp/restic-repo \
  --recipients-file recipients.json
```

### `password`

This can be used as your `RESTIC_PASSWORD_COMMAND` value.

```sh
restic-age-key password \
  --repo /tmp/restic-repo \
  --identity-file key.txt
```

`restic-age-key` uses the same standard environment variables which allows you to configure your backup scripts using something like:

```
export RESTIC_REPOSITORY=/path/to/repo
export RESTIC_PASSWORD_COMMAND='restic-age-key password'
export RESTIC_AGE_IDENTITY_FILE=/path/to/key.txt

restic backup
```

The repository can also be given with `-r`, or read from a file with
`--repository-file` / `RESTIC_REPOSITORY_FILE`, just like restic.

Backend configuration is passed through the same way as restic: `-o`/`--option` for
extended backend options, `--key-hint`, `--cacert`, `--tls-client-cert`,
`--insecure-tls`, `--http-user-agent`, `--stuck-request-timeout`, and
`--limit-upload`/`--limit-download`.

Should you need to recover your password without `restic-age-key`, you can use a few standard unix tools.

```sh
cat /tmp/restic-repo/keys/123abc | \
  jq --raw-output '."age-data"' | \
  base64 --decode | \
  age --decrypt --identity "your-age-identity.txt" | \
  xxd --plain --cols 64
```
