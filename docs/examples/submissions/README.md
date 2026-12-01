# Example submissions

Each example includes a build recipe (`build.sh`) and a TLS bridge (`implementation.cpp`). Supply the native source separately. If a fork or different release changes the native API, adapt the recipe and bridge to match.

| Source | Where to put it and what it needs | What the example supports |
|---|---|---|
| [OpenSSL (pinned commit)](https://github.com/openssl/openssl/commit/2d1c10a592677ff34cdf60bd59c431d835a1fc26) | `implementations/openssl/`; Perl and Make | [Recipe](openssl/build.sh) and [bridge](openssl/implementation.cpp). Start with S0 in the [quickstart](../../../README.md#quickstart). Supports S0–S4 with either role measured, with server authentication or mTLS. The measured S2 server identifies the [client Finished read](../../submission.md#scenarios-and-timing-boundaries). |
| [wolfSSL 5.9.4](https://github.com/wolfSSL/wolfssl/releases/tag/v5.9.4-stable) | `implementations/wolfssl/`; CMake | [Recipe](wolfssl/build.sh) and [bridge](wolfssl/implementation.cpp) for S0, S1 and S3 with server authentication or mTLS. The recipe enables Curve25519 and OpenSSL-extra APIs for the default profile. The bridge does not support S2/S4 or RSA-PSS signature pinning; it only accepts schemes it can pin and identify exactly. |
| [GnuTLS 3.8.14](https://www.gnupg.org/ftp/gcrypt/gnutls/v3.8/gnutls-3.8.14.tar.xz) | `implementations/gnutls/`; release tarball with `configure`, Make, and development files for nettle, GMP, libtasn1, libidn2, p11-kit and any other dependencies reported by `configure` | The [recipe](gnutls/build.sh) and [bridge](gnutls/implementation.cpp) link both roles. Without a GnuTLS build with hybrid group support, the default profile reports unsupported; use `--group X25519` at build time for a classic experiment. Server-first greetings require GnuTLS early start and are not supported with mTLS. The bridge does not report the S2 server timing endpoint. |

Unpack the source directly in the specified directory: for example, GnuTLS's configure script should be at `implementations/gnutls/configure`. This example uses wolfSSL with the default profile. To try GnuTLS with a classic group, select `gnutls` and add `--group X25519` to the build command. To switch from an already selected example, follow the [backup procedure](../../../tools/README.md#prepare-an-implementation) first.

```sh
job=$(mktemp -d)/build
./tools/prepare-implementation.sh wolfssl &&
  ./bench.sh --build-only --out "$job"
```

A successful build produces `client` and `server` under `"$job/build/bin/"`. Measure a handshake with `./bench.sh --run-from "$job" --scenario S0 --credentials DIR`, replacing `DIR` with your [credential directory](../../submission.md#credentials). In the run's `cases.csv`, `task_successes` counts completed exchanges; `wall_samples` counts verified latencies and `missing_samples` reports any shortfall. See [Results](../../submission.md#results).

For a library not listed here, follow the [submission guide](../../submission.md) to write your own recipe and bridge.
