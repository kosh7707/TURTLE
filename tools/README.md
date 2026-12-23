# TURTLE tools

Run these commands from the repository root. Use `./bench.sh` to build or run a benchmark; the helpers below let you prepare inputs, check a build, or supply test credentials separately.

## Prepare an implementation

The distribution includes three tracked files in [`implementations/`](../implementations/README.md): `README.md`, `build.sh`, and `implementation.cpp`. Put your library's native source in a subdirectory alongside them.

[`prepare-implementation.sh`](prepare-implementation.sh) installs the recipe and bridge from a [complete example](../docs/examples/submissions/README.md). It does not download native sources or overwrite edited inputs. If you write your own bridge, skip selection and use `--check` after editing both files. The check is read-only: it rejects missing inputs, untouched templates, and a non-executable recipe. It does not build or test TLS.

```sh
./tools/prepare-implementation.sh openssl
./tools/prepare-implementation.sh --check
```

To switch from another example, move `implementations/build.sh` and `implementations/implementation.cpp` to a backup directory outside the checkout, then select the new example. No Git history is required. Leave any native source tree in place only if you still need it: a fresh build fingerprints the entire `implementations/` directory.

## Build, inspect, and reuse

With the TLS sources and submission inputs ready, build once and keep the job directory in place:

```sh
work=$(mktemp -d)
./bench.sh --build-only --out "$work/build"
```

| File | What it does | How to use it |
|---|---|---|
| [`build-implementation.sh`](build-implementation.sh) | Calls the recipe from `implementations/` with private work and install directories, then links and seals both roles. | Invoke it through `./bench.sh --build-only --out "$work/build"` as above. If the native build fails, read `"$work/build/build/native.log"`. |
| [`link-roles.cmake`](link-roles.cmake) | Checks the staged pkg-config modules and links the submitted bridge into both roles. | The build helper calls it with prepared inputs. After a successful build, inspect the selected module and link diagnostics with `cat "$work/build/build/link-evidence.txt"`. |
| [`reuse-build.sh`](reuse-build.sh) | Records the linked build's receipt and checks it before reuse. | To check an idle build without running it, use `sh tools/reuse-build.sh verify "$work/build/build"`. For a benchmark, use `./bench.sh --run-from "$work/build" --credentials DIR`; it also handles locking and verification. |
| [`decompose-stages.sh`](decompose-stages.sh) | Builds and runs the native C++20 `turtle-decompose` engine ([`src/controller/decompose.hpp`](../src/controller/decompose.hpp)) on a completed run directory. | `./tools/decompose-stages.sh "$work/run"` writes `stages.csv` (`F1 + F2 + F3 + App == wall_ns`) and `stage_summary.csv` (stage medians, 5th percentiles, and delayed-connection incidences). |
| [`reproduce-paper.sh`](reproduce-paper.sh) | End-to-end benchmark reproduction driver for the multi-implementation PQTLS 1.3 study (builds, 36 live controller fault-injection checks, `tcpdump` wire invariance, RTT slope sweeps, lossless baselines, `initcwnd` / message-grouping interventions, and 1% packet-loss matrices; supports `--cpu-list` `taskset` pinning). | `./tools/reproduce-paper.sh --sources "$src_dir" --out "$work/campaign" --cpu-list 0,2,4,6` |

`--run-from` takes the outer job directory and uses its sealed TLS profile, not the current recipe or bridge. Credentials are run inputs, so supplying a different compatible set does not require rebuilding. The standalone receipt check takes the job's `build/` subdirectory. If a receipt is incompatible, link a fresh job instead of editing the receipt. Set or change a [TLS profile](../docs/submission.md#tls-profile) only at build time. Use the [build guide](../docs/submission.md#build-recipe) for native arguments and link recovery.

## Generate test credentials

[`prepare-credentials.sh`](prepare-credentials.sh) can generate a disposable two-day CA and both peer credentials for `ecdsa_secp256r1_sha256` (`--algorithm p256`, default) or `mldsa65` (`--algorithm mldsa65`). The destination must not exist. Generation requires an OpenSSL command line supporting the requested key algorithm and keeps the test CA key and leaf keys in the private credential directory, not in the build job or benchmark results.

```sh
./tools/prepare-credentials.sh --out "$work/credentials" --generate
./bench.sh --run-from "$work/build" --out "$work/s0" --task S0 \
  --auth mtls --credentials "$work/credentials" --warmups 1 --repetitions 1
```

To generate and run in one command, use `./bench.sh --run-from "$work/build" --generate-credentials "$work/fresh-creds" --task S0`. For comparisons, generate once and reuse the **same** set with `--credentials` instead of generating a new set for each run. [`generate-test-certs.sh`](generate-test-certs.sh) also supports full generation as `./tools/generate-test-certs.sh NEW_DIR`.

## Prepare credentials from separate files

Provide `--ca FILE` and choose how to supply each peer's credentials. Every run needs the server pair, even when `--role client` measures only the client.

| Peer | Use an existing pair | Issue a P-256 test certificate |
|---|---|---|
| Server (required) | `--server-cert FILE --server-key FILE` | `--generate-server` |
| Client (required for `--auth mtls` or `both`) | `--client-cert FILE --client-key FILE` | `--generate-client` |

When issuing either peer's certificate, also pass `--ca-key FILE` for the matching, unencrypted test CA key. The helper does not copy or link this signing key into the new directory. It does not issue a missing certificate unless explicitly requested, nor substitute a different CA. Using only existing files does not require the OpenSSL command line. The helper links to their resolved paths; keep those files available and unchanged. The TLS implementation still checks peer certificates during the benchmark.

For example, keep the existing server pair and issue only a new client certificate under the same test CA:

```sh
./tools/prepare-credentials.sh --out "$work/mixed-creds" \
  --ca "$work/credentials/ca.crt" --ca-key "$work/credentials/ca.key" \
  --server-cert "$work/credentials/server.crt" --server-key "$work/credentials/server.key" \
  --generate-client
./bench.sh --run-from "$work/build" --out "$work/mixed-s0" --task S0 \
  --auth mtls --credentials "$work/mixed-creds" --warmups 1 --repetitions 1
```

To keep the client pair and issue only the server certificate, use `--client-cert` and `--client-key` with `--generate-server` instead. For server authentication with an existing server pair only, omit the client options and `--ca-key`; run with `--auth server`. Keep all private keys out of published artifacts. See the [credential file requirements](../docs/submission.md#credentials).
