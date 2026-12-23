# Example submissions

Each example includes a build recipe (`build.sh`) and a TLS bridge (`implementation.cpp`). Supply the native source separately. If a fork or different release changes the native API, adapt the recipe and bridge to match.

| Source | Where to put it and what it needs | What the example supports |
|---|---|---|
| [OpenSSL (pinned commit)](https://github.com/openssl/openssl/commit/2d1c10a592677ff34cdf60bd59c431d835a1fc26) | `implementations/openssl/`; Perl and Make | [Recipe](openssl/build.sh) and [bridge](openssl/implementation.cpp). Start with S0 in the [quickstart](../../../README.md#quickstart). Supports S0–S4 with either role measured, with server authentication or mTLS (`SSL_MODE_NO_AUTO_CHAIN` enabled for single-leaf certificate parity). The measured S2 server identifies the [client Finished read](../../submission.md#tasks-and-timing-boundaries). |
| [wolfSSL 5.9.4](https://github.com/wolfSSL/wolfssl/releases/tag/v5.9.4-stable) | `implementations/wolfssl/`; CMake | [Recipe](wolfssl/build.sh) and [bridge](wolfssl/implementation.cpp) for S0, S1 and S3 with server authentication or mTLS. Enables Curve25519, ML-KEM, ML-DSA, and OpenSSL-extra APIs. The bridge does not support S2/S4 or RSA-PSS signature pinning; it only accepts schemes it can pin and identify exactly. |
| [wolfSSL 5.9.4 (grouped)](https://github.com/wolfSSL/wolfssl/releases/tag/v5.9.4-stable) | `implementations/wolfssl/`; CMake | [Recipe](wolfssl-grouped/build.sh) and [bridge](wolfssl-grouped/implementation.cpp) identical to `wolfssl` except that `wolfSSL_CTX_set_group_messages` is enabled to coalesce outbound handshake flights into a single socket write. |
| [GnuTLS 3.8.14](https://www.gnupg.org/ftp/gcrypt/gnutls/v3.8/gnutls-3.8.14.tar.xz) | `implementations/gnutls/` (plus optional `implementations/leancrypto/` 1.9.1 for `X25519MLKEM768` and `ML-DSA-65`); `configure`, Make, Meson/Ninja (when building `leancrypto`), and development files for nettle, GMP, libtasn1, libidn2, p11-kit | The [recipe](gnutls/build.sh) and [bridge](gnutls/implementation.cpp) link both roles and report the measured S2 server timing endpoint. Server-first greetings (`S2`, `S4`) use GnuTLS early start under server authentication and report `UNSUPPORTED` under mTLS. |

Unpack the source directly in the specified directory: for example, GnuTLS's configure script should be at `implementations/gnutls/configure`. This example uses wolfSSL with the default profile. To try GnuTLS with a classic group, select `gnutls` and add `--group X25519` to the build command. To switch from an already selected example, follow the [backup procedure](../../../tools/README.md#prepare-an-implementation) first.

```sh
job=$(mktemp -d)/build
./tools/prepare-implementation.sh wolfssl &&
  ./bench.sh --build-only --out "$job"
```

A successful build produces `client` and `server` under `"$job/build/bin/"`. Measure a handshake with `./bench.sh --run-from "$job" --task S0 --credentials DIR`, replacing `DIR` with your [credential directory](../../submission.md#credentials). In the run's `cases.csv`, `task_successes` counts completed exchanges; `wall_samples` counts verified latencies and `missing_samples` reports any shortfall. See [Results](../../submission.md#results).

For a library not listed here, follow the [submission guide](../../submission.md) to write your own recipe and bridge.
