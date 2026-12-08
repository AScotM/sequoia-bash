# Sequoia Bash 3.0

GPLv3 Bash wrapper for Sequoia OpenPGP. Requires Bash, GNU coreutils, findutils, awk and a compatible Sequoia `sq`. Python 3 is required for JSON mode only.

```bash
chmod +x sequoia-bash
./sequoia-bash doctor
./sequoia-bash --help
./sequoia-bash generate 'Example User' user@example.org
./sequoia-bash encrypt document.txt recipient.cert.pgp
./sequoia-bash decrypt document.txt.pgp secret.key.pgp
./sequoia-bash sign document.txt secret.key.pgp
./sequoia-bash verify document.txt document.txt.sig recipient.cert.pgp
./test.sh
```

## Safety model

Private destination-local staging directories are tracked in the calling shell and removed on ordinary exit or handled signals. No-clobber publication uses a hard link; force uses rename. Key generation refuses force and publishes the secret key first: if certificate publication fails, recover the certificate from the saved key using the appropriate sq command. Two-file publication is not atomic. Use only trusted directories and trusted PATH; Bash path checks do not protect against hostile concurrent directory changes. SIGKILL or power loss can leave staging data. Deletion is not secure erasure. Verify recipient and signer fingerprints independently. Decryption alone does not establish sender authenticity.

Logging is limited to single cryptographic operations and requires a new file. Dry-run does not create logs. Batch operations snapshot immediate regular files, exclude common key/signature suffixes and the supplied credential inode; use a dedicated directory containing only intended documents. Batch dry-run is not supported. JSON mode supports cryptographic operation results and info; batch results are JSON Lines. Other commands reject JSON. Fingerprint extraction depends on the human-readable sq inspect format.

## Compatibility and tests

The wrapper retains the original sq command syntax with a limited verify option probe. Different sq releases may require additional adapters. The local sq executable was unrelated to Sequoia; real cryptographic operations were not tested. test.sh uses a mock executable and checks wrapper behavior only. Run real round-trip and tampered-signature tests with disposable keys on your distribution before using valuable material. No claim of comprehensive security audit is made.
