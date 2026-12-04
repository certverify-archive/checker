// A fixed Ed25519 key pair FOR TESTS ONLY. It signs the log summaries of the test suites and is
// never in LOG_KEYS: no real receipt can ever pass check 7 with it. The main repository's tests
// import it from here; nothing in checker/ imports from the main repository.

/** PKCS#8 DER of the private key, base64 (the form of the LOG_SIGNING_KEY setting). */
export const TEST_PRIVATE_KEY_PKCS8 = 'MC4CAQAwBQYDK2VwBCIEIHWcvzTx4P3j8lTGpgw7w9VOyNCFWge4m8DceI6BLs03';

/** The raw 32-byte public key, base64. */
export const TEST_PUBLIC_KEY = 'nHN/uMQEgC+JMMU2R7PPsRFM5qMZzQl6m6Rd/x6Nklo=';

/** The first 8 hex characters of the SHA-256 of the raw public key. */
export const TEST_KEY_ID = 'b7d70fd4';

/** The test key in the LOG_KEYS shape. */
export const testKey = { keyId: TEST_KEY_ID, publicKey: TEST_PUBLIC_KEY, validFrom: '2000-01-01T00:00:00.000Z', validTo: null };
