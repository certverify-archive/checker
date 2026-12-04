# Test vectors

- `ct-merkle.json`: the RFC 6962 Merkle tree test vectors (leaves, roots for sizes 1 to 8, inclusion
  and consistency proofs) of the `transparency-dev/merkle` repository (tag v0.0.1, files
  `testonly/constants.go` and `proof/verify_test.go`), Copyright 2017 and 2019 Google LLC,
  licensed under the Apache License, Version 2.0. The licence text is in
  `LICENSE-transparency-dev-merkle.txt`. Only the values were copied, into JSON; nothing else
  was changed.
- `hello.txt`: a small text file of our own. The OpenTimestamps calendars could not be reached
  while this checker was built, so the `.ots` round-trip test uses a proof for this file that
  `src/ots.js` writes itself; the real vectors (`hello.txt.pending.ots`, `hello.txt.ots`,
  `hello.block.json`) are to be added from the first confirmed production head.
- `test-key.mjs`: a fixed Ed25519 key pair for the tests only (never in `LOG_KEYS`).
