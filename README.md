# sekey.sh

<p align="center"><img src="./access-ssh-key-confirmation.png" width=372 /></p>

A shell script for managing SSH keypairs stored in Apple Secure Enclave. Inspired by
[SeKey](https://github.com/sekey/sekey).

_Disclosure: I operate the coding agent to produce this program._

Worked on:

- macOS 26 and newer.
- MacBook with TouchID (tested on MacBook Pro M1 Pro).

## Installation

### Manually

Run make in the repository root:

```
make
```

Take the `./build/sekey.sh` and run it on your terminal. You can put its location in `$PATH` to
run it anywhere without the full path.

For P-384 support, run:

```
make p384
```

Install sekey provider to allowed path for default SSH agent:

```
sudo mkdir -p -m 755 /usr/local/lib
sudo install -o root -g wheel -m 755 "./build/sekey-pkcs11.dylib" /usr/local/lib/sekey-pkcs11.dylib
```

### MacPorts

Put the port inside `./macports/` to local ports tree, then install:

```
port install sekey-sh
```

For P-384 support, use `+p384` variant:

```
port install sekey-sh +p384
```

### Homebrew

```
brew tap cavoirom/sekey-sh https://github.com/cavoirom/sekey-sh
brew install cavoirom/sekey-sh/sekey-sh
```

For P-384 support, use `--with-p384` option:

```
brew tap cavoirom/sekey-sh https://github.com/cavoirom/sekey-sh
brew install cavoirom/sekey-sh/sekey-sh --with-p384
```

## Usage

Run `./build/sekey.sh -h` to see how to use it. This script works similar to
[SeKey](https://github.com/sekey/sekey).

Create the keypair with a memorizable label:

```
./sekey.sh -c <label>
```

This creates a P-256 key by default.

To request a P-384 key (when built with P-384 support), use:

```
./sekey.sh -c <label> --p384
```

Note: `--p384` option is available only when build with P-384 support.

List the created keypairs:

```
./sekey.sh -l
```

Example list output, here we have 2 keypair already generated:

```
Hash: F4FE56............................37E833
Label: ssh__test_sekey
Fingerprint: SHA256:SsTE9P...............................fM7tGs

Hash: B19DF0............................425DF4
Label: ssh__test_sekey_1
Fingerprint: SHA256:ItzOCx...............................2nEf3U
```

Export the public key for adding to the remote host:

```
./sekey.sh -e <hash>
```

Example public key output:

```
sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBIJ6j+dlYUoEo+pn3dAzwZsHWzAhHME1hBDbWAyVjEKn72A5wIlqcGcyzXY3fsIU8yv7HH/3HQUzcwuJez6+A2oAAAAEc3NoOg== ssh:
```

Add the identities to SSH agent, so that we can do authentication via Secure Enclave:

```
./sekey.sh -a
```

Delete a keypair:

```
./sekey.sh -d <hash>
```

## References

**sekey.sh** is heavily inspired by [SeKey](https://github.com/sekey/sekey). I hoped its author
continue the work so that I didn't need to write this script. The implementation could not exist
without great information from
[arianvp](https://gist.github.com/arianvp/5f59f1783e3eaf1a2d4cd8e952bb4acf) and
[gatezh](https://gatezh.com/posts/macos-secure-enclave-ssh-keys/).

Thank you for the great works.

## License

[Unlicense](https://unlicense.org/) - public domain. Except files in `./vendor` have their own licenses.
