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
| [`reuse-build.sh`](reuse-build.sh) | Records the linked build's receipt and checks it before reuse. | To check an idle build without running it, use `sh tools/reuse-build.sh verify "$work/build/build"`. For a benchmark, use `./bench.sh --run-from "$work/build"`; it also handles locking and verification. |

`--run-from` takes the outer job directory and uses its sealed TLS profile, not the current recipe or bridge. The standalone receipt check takes the job's `build/` subdirectory. If a receipt is incompatible, link a fresh job instead of editing the receipt. Set or change a [TLS profile](../docs/submission.md#tls-profile) only at build time. Use the [build guide](../docs/submission.md#build-recipe) for native arguments and link recovery.

## Generate test credentials

[`generate-test-certs.sh`](generate-test-certs.sh) creates a two-day test CA and server and client credentials using OpenSSL, for the default ECDSA P-256 signature scheme. The destination must not exist. TURTLE generates credentials automatically unless you supply them with `--credentials`. Do not share the generated private keys.

```sh
./tools/generate-test-certs.sh "$work/credentials"
./bench.sh --run-from "$work/build" --out "$work/s0" --scenario S0 \
  --auth mtls --credentials "$work/credentials" --warmups 1 --repetitions 1
```
