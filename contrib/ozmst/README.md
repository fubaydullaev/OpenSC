# O‘zMSt token capability inventory

This is the local roadmap's read-only capability collection step. It does not
implement an O‘zMSt OpenSC driver, assign PKCS#11 mechanisms, or establish hardware
support. The source checkout is upstream OpenSC master at
12729b63919678cf193d35f403d95757d9639220, in a separate repository outside Styx.
The collector and synthetic test module use the repository's LGPL-2.1-or-later
license. No proprietary Styx implementation or supplied standards PDF is included.

## Source capability inventory

At that exact revision, `src/libopensc/card-epass2003.c` registers RSA sizes
512/768/1024/2048 and a 256-bit EC algorithm in its initialization path
(lines 1845–1855). The signing environment dispatches RSA and EC
(lines 2298–2312). These are observations of driver registration, not approved
key-size recommendations, O‘zMSt arithmetic equivalence or a statement about every
ePass model. No OZMST, OZDST/UZDST or 1.2.860 assignments were found in the public
C/header source inventory at this revision.

OpenSC's hardware list includes ePass2003 and ePass3000 families; a family name
alone does not identify the user's token, firmware or application.
The ePass2003 reference test data includes GOSTR3411 among exposed mechanisms,
but mechanism availability may include host-side software. Neither that name
nor a generic EC algorithm establishes O‘zMSt key/curve or signing support.
`CKF_HW` is a reported capability, not independent proof of device execution.

Primary sources:

- https://github.com/OpenSC/OpenSC/blob/12729b63919678cf193d35f403d95757d9639220/src/libopensc/card-epass2003.c
- https://github.com/OpenSC/OpenSC/blob/12729b63919678cf193d35f403d95757d9639220/src/tests/p11test/epass2003_ref.json
- https://github.com/OpenSC/OpenSC/wiki/Supported-hardware-%28smart-cards-and-USB-tokens%29
- https://github.com/OpenSC/OpenSC/wiki/Feitian-ePass2003

No driver bug, vulnerability, upstream acceptance or unsupported-card verdict is
asserted. This is an implementation-readiness inventory.

## Collect public slot/mechanism observations

Use Python 3.8+ and an explicit compatible `pkcs11-tool` executable and PKCS#11
module of the same architecture. Run without an administrator role:

```text
python inventory.py --tool /absolute/path/pkcs11-tool --module /absolute/path/module.so --output slots.json
python inventory.py --tool /absolute/path/pkcs11-tool --module /absolute/path/module.so --slot 0x11 --output slot-11.json
```

The first command lists slots only. The second additionally lists mechanisms for
the caller-selected **slot ID**, not its list index. Slot 0x11 is a synthetic test
example; select an actual ID from the first observation. Windows accepts explicit
.exe/.dll paths with normal shell quoting for spaces.

The collector executes only `--list-slots` and, when an exact slot is supplied,
`--list-mechanisms`. There is no login, PIN input, object reading, key creation,
signing, deletion, token initialization or card personalization option. Child
stdin is closed. The caller's module still executes code during loading and
metadata initialization. Record its provenance as well as the observations.

The JSON records exact argv, stdout/stderr, exit codes, timeouts and before/after
SHA-256 values for the executable and module. Output files are created exclusively;
existing observations are never overwritten. A module failure stops collection;
content changes, timeouts and nonzero tool exits produce `complete: false` and
exit status 1. Invalid setup/output failures return 2. Completion describes the
requested metadata collection only: `ozmst_support` always remains `unassessed`.
Unknown/vendor mechanism numbers are preserved as raw output; no translation into
O‘zMSt algorithms, key types, OIDs or GOST parameters is attempted.

## Validation

Four Python tests pass on Windows and native Linux. They cover exact argument
selection, explicit slot parsing, opaque vendor values, closed stdin, failure and
timeout propagation, changed input binaries and destination non-overwrite.

The instrumented `metadata_fixture.c` is a synthetic PKCS#11 2.40 module exposing
one slot (17), SHA256 metadata and an opaque test vendor mechanism 0x80001234.
The vendor number has no production meaning. It performs no cryptography. Its
call audit rejects any operation outside the metadata allowlist; session/login
callbacks explicitly report forbidden use. It is test code, not a token emulator
or a deployable provider.

Build and exercise it against a real pkcs11-tool:

```text
gcc -std=c99 -Wall -Wextra -Werror -fPIC -shared -I../../src metadata_fixture.c -o metadata-fixture.so
python -m unittest discover -s . -p test_inventory.py -v
python test_live_inventory.py --tool /absolute/path/pkcs11-tool --fixture /absolute/path/metadata-fixture.so --output new-observations
```

All six native Linux synthetic scenarios pass: slot listing, selected-slot
mechanisms, invalid slot, empty-slot listing, absent-token mechanisms and failed
module initialization. Audits contain metadata queries/finalization only, with no
session or login calls. The real executable is Ubuntu's unmodified OpenSC
0.22.0-1ubuntu2.1, extracted with its matching runtime library into a private test
directory. Package hashes match APT metadata. This validates the collector through
a real tool; it does not test/build the complete latest OpenSC master or physical
ePass hardware. It installs no package, driver, provider or token state.

## Required next evidence

Before implementing a card/PKCS#11 path, establish the exact model, firmware and
application/ATR; a public vendor signing/APDU contract; mechanism and attribute
assignments; and the actual key/signature/parameter representation. Determine
whether the existing token performs O‘zMSt operations or merely stores encrypted
host-side containers. Do not add GOST/EC aliases to bypass those missing bindings.
Then implement recognition and operations in the relevant driver/framework layers
and test certificate/key selection, login/logout, on-device signing and error
handling on real supported hardware. Production ASN.1 parameter mappings and
upstream scope review remain separate prerequisites. The roadmap track is active
and partial, not complete.

## Recorded canonical validation

Source commit 388bb631521bcb68f647baf389bc42022cf6a755 passes the four
unit tests and six real-tool synthetic scenarios from a fresh native Linux
export. All 801 regular files and the one symlink still match the canonical
archive after validation. Retained root:
`/var/tmp/ozmst-opensc-canonical.yoENNc`. Exact package/tool/fixture hashes and
callback traces are in the separate roadmap workspace's
`interop/opensc-inventory-validation.json`. The fixture also compiles with strict
warnings as a Windows UCRT DLL, and Windows passes the four unit tests; no real
Windows pkcs11-tool or physical token was available for that route.
