# Vault conformance fixtures

`canonical-payload.json` is an arbitrary certificate-shaped document (with deliberately unsorted
keys, a whole float, nested arrays, unicode and escapes). Every canonical-JSON implementation, the
one here and Typalog's own server and browser code, must encode it to bytes whose SHA-256 is
exactly `canonical-payload.sha256`. Here it is checked by the tests in `vault/src/canon_json.rs`.

If one of these ever disagrees, existing signatures on that platform are unverifiable. Fix the
implementation, never the fixture.
