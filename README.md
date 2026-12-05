# CertVerify proof checker

A free, open-source checker for CertVerify documents and proof receipts. It proves, using only
public Bitcoin data, that a document was registered in CertVerify's public log on or before a given
date, and whether it was withdrawn. With a proof receipt it needs no CertVerify server; with only
the PDF it asks CertVerify for the document's public proof, sending only the file's fingerprint.

MIT licence. No dependencies.

## What a proof receipt is

On a document's check page at certverify.app, "Download proof receipt" saves a file
`certverify-proof-{code}.json`. It holds, for every issued record with that code:

- the log entries about it (registered, withdrawn, reinstated, expiry changed), each with its
  position in the log;
- the proof that each entry is in a log summary (an RFC 6962 Merkle inclusion proof);
- that summary (its size, root and time), signed by CertVerify with an Ed25519 key;
- the summary's OpenTimestamps proof, which ties its root to a Bitcoin block.

It contains no title, people's names, email addresses or reasons for withdrawal. Documents registered since December 2026 also carry the issuer's verified domain, when it has one.

## How to use it

**In a browser, offline:** open `dist/certverify-checker.html` (one self-contained file; it needs
the internet to fetch the document's public proof from CertVerify and for the Bitcoin lookups, or
only for the Bitcoin lookups if you add a proof receipt). Choose the document's PDF (and, if you
have one, its proof receipt), then click **Check**. A copy is also hosted at
https://www.certverify.app/checker/.

**On the command line** (Node 20 or later), with the PDF alone or with a proof receipt:

```
node cli.js document.pdf
node cli.js certverify-proof-CERT-AB12CD.json [document.pdf]
```

The PDF form sends only the file's SHA-256 fingerprint to CertVerify, to fetch the document's
public proof, and then checks that proof like a receipt. With a receipt, nothing is sent to
CertVerify.

To use your own Bitcoin node instead of the public explorers (with either form):

```
node cli.js receipt.json --bitcoin-rpc http://127.0.0.1:8332/ --rpc-cookie ~/.bitcoin/.cookie
node cli.js receipt.json --bitcoin-rpc http://127.0.0.1:8332/ --rpc-user NAME --rpc-password PASSWORD
```

Exit codes: 0 valid, 1 NOT valid, 2 could not be checked completely, 3 nothing anchored in
Bitcoin yet (download the receipt again later), 4 usage error or unreadable file, 5 no record of
this file (PDF form), 6 the file is registered but its public proof is not ready yet (PDF form;
check again within a day), 7 could not reach CertVerify (PDF form).

## If CertVerify is unreachable

When CertVerify gives no usable proof for a PDF (it cannot be reached, says the file is not
registered or its proof is not ready yet, or its proof is found invalid), the checker also asks the
independent copy at certverify-archive.github.io/proofs. That copy holds an encrypted copy of every
document's proof, under a name derived from the file's fingerprint and readable only with that
fingerprint, so only someone holding the file can find and read its copy. Every proof found there is
checked exactly like one from CertVerify, against CertVerify's published keys and Bitcoin.

A copy is usually made within a day; on very busy days it can take longer. The checker says the
date of the copy it used. A proof, from CertVerify or from the copy, only shows what was true when it
was made, so a withdrawal made later may be missing from both.

A copy of this checker that does not depend on CertVerify's site is at
https://certverify-archive.github.io/checker/ (the offline file, served by GitHub Pages).

On the command line:

```
node cli.js document.pdf --mirror URL     # ask this address for the independent copy instead
node cli.js document.pdf --no-mirror      # never ask the independent copy
node cli.js document.pdf --mirror-only    # ask only the independent copy, never CertVerify
```

`--mirror-only` is the option to use once CertVerify is gone: its old address may then answer with
anything. With `--mirror-only`, exit code 7 means the independent copy could not be read, and exit
code 2 means it has no proof for this exact file (without `--mirror-only`, exit code 2 also means
CertVerify could not be reached and the copy has no proof for this exact file).

The browser can only read the encrypted copies in a secure context: over HTTPS, or the offline file
opened from disk. An offline file served over plain `http://`, for example on an intranet, shows
"independent copy unreadable" for every copy.

## What it checks

For each record in the receipt:

1. (if a PDF is given) the PDF's SHA-256, or that of an earlier revision of it (the file before a
   signature or annotation was appended), equals the record's fingerprint;
2. the receipt's entries are consistent (same code, record and fingerprint, one registration first,
   ascending log positions, nothing repeated);

and for each entry:

3. the entry's contents match its leaf hash (SHA-256 of `0x00` and its canonical JSON, RFC 8785);
4. the entry is in its log summary (RFC 6962 inclusion proof);
5. the OpenTimestamps proof is for that summary's root;
6. a Bitcoin block confirms it: the block's Merkle root is fetched from **both** blockstream.info
   and mempool.space (or from your own node), so no single third party is trusted;
7. the summary is signed by CertVerify with a key that was valid at that time (the keys are in
   `src/config.js`). A key this copy does not know gives "could not check": download the latest
   checker.

The checker never trusts the receipt's `bitcoin` field; the date it shows is the time of the
lowest Bitcoin block that verified, as the explorers report it.

## Limits

- A receipt proves the entries it contains. **A receipt with later entries cut out cannot be
  detected from the receipt alone**: check the document on certverify.app, or download a fresh
  receipt, to see newer changes.
- A receipt does not prove that its summaries belong to one unforked log. That is what outside
  monitors check, with CertVerify's public endpoints `/api/log/heads` (every signed summary with
  its OpenTimestamps proof) and `/api/log/consistency` (proofs that the log only ever grew).
- The browser page checks signatures with WebCrypto (Ed25519). A browser without Ed25519 support
  gives "could not check"; use the command-line checker then.

## Checking with the official OpenTimestamps tools

Every log summary's root is timestamped directly (no extra nonce). Save the base64 `ots` value of
an entry as a file and run:

```
base64 -d > head.ots   # paste the ots value, then Ctrl-D
ots verify -d <root hex> head.ots
```

## How it is built

- `src/` holds plain ES modules with no dependencies: `sha256.js` (synchronous SHA-256),
  `canonical.js` (RFC 8785 and leaf hashes), `merkle.js` (RFC 6962), `ots.js` (the parts of the
  OpenTimestamps format used), `explorers.js` (block lookups), `verify.js` (the checks and every
  line of the result) and `config.js` (keys and settings). CertVerify's server uses the same
  `canonical.js`, `merkle.js` and `ots.js`.
- `node build.mjs` concatenates them with the page's script from `page.html` into
  `dist/certverify-checker.html`, and writes the same file as `dist/index.html`, which
  `.github/workflows/pages.yml` publishes on GitHub Pages.
- `node --test` runs the tests in `test/` (Merkle test vectors from Certificate Transparency, see
  `test/vectors/NOTICE.md`).
