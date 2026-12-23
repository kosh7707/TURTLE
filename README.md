# TURTLE

Benchmark a TLS 1.3 implementation on Linux. Supply its source and a small bridge; TURTLE builds both the client and the server, connects them over a virtual Ethernet link (`veth`), and measures task latency on **one side per connection**.

## Quickstart

| Needed for | Tools |
|---|---|
| Building TURTLE and linking the submitted library | C++20 compiler, CMake 3.20+, Make or Ninja, pkg-config, GNU binutils and coreutils, GNU tar, util-linux |
| Building OpenSSL in this example | C compiler, Perl, Make; curl and gzip if downloading the source |
| Running the benchmark | Linux network namespaces, veth and netem; `unshare`, `ip`, `tc`, and `ping` (iputils, BusyBox, or GNU Inetutils). An ordinary user needs permission to create user namespaces. Netem must be available on the host even at zero added delay and loss. There is no loopback fallback. |
| Optionally creating disposable test credentials | OpenSSL 3.0+ command line; not needed when you supply existing credentials |

From the repository root, prepare the pinned OpenSSL source. If you already have this source in `implementations/openssl/`, skip the download and extraction.

```sh
download=$(mktemp -d)
curl -fL -o "$download/openssl.tar.gz" https://codeload.github.com/openssl/openssl/tar.gz/2d1c10a592677ff34cdf60bd59c431d835a1fc26 &&
  mkdir implementations/openssl &&
  tar -xzf "$download/openssl.tar.gz" --strip-components=1 -C implementations/openssl
```

Select the example bridge, build both roles, and measure the client's handshake. The default build profile requests the `X25519MLKEM768` group and ECDSA P-256 with SHA-256 for `CertificateVerify`. The build can take several minutes. The default five warm-ups per process pair do not count toward the three requested samples.

Each run needs credentials. The command below explicitly creates a disposable test set once. If you already have [compatible credentials](docs/submission.md#credentials), point `credentials` at their directory and use `--credentials` instead of `--generate-credentials`.

```sh
work=$(mktemp -d)
credentials="$work/credentials"
./tools/prepare-implementation.sh openssl &&
  ./bench.sh --build-only --out "$work/build" &&
  ./bench.sh --run-from "$work/build" --out "$work/s0" \
    --generate-credentials "$credentials" --task S0 --role client --auth server --repetitions 3
cat "$work/s0/cases.csv"
```

To inspect individual sample attempts by column name, use a CSV reader. This example uses Python 3, which is **not** needed to build or run TURTLE:

```sh
python3 - "$work/s0/results.csv" <<'PYTHON'
import csv
import sys

fields = "attempt state task_success profile_status network_state wall_ns reason".split()
with open(sys.argv[1], newline="") as file:
    out = csv.DictWriter(sys.stdout, fieldnames=fields, extrasaction="ignore")
    out.writeheader()
    out.writerows(row for row in csv.DictReader(file) if row["purpose"] == "sample")
PYTHON
```

A blank `wall_ns` means no verified latency, not zero time. Read `cases.csv` for the total and reason, then `results.csv` and the indicated role logs for individual attempts. See [Results](docs/submission.md#results) for the columns to use in latency statistics.

## Choose the experiment

| Option | Choices | Default |
|---|---|---|
| [`--task`](#message-order-by-task) | S0 handshake; S1 client sends; S2 server greets; S3 request/reply; S4 greeting and request/reply; or `all` | S3 |
| `--role` | `client`, `server`, or `both` (separate cases, never simultaneous instrumentation) | client |
| `--auth` | `server`, `mtls`, or `both` | server |
| [Credentials](docs/submission.md#credentials) | `--credentials DIR` uses existing files; `--generate-credentials NEW_DIR` creates a disposable P-256 or ML-DSA-65 set matching `--signature` | Choose one for each run; neither is used with `--build-only` |
| `--rtt-ms`, `--loss-pct` | Added round-trip delay and per-direction packet-loss probability, alone or together | 0 ms, 0% on the same veth |
| `--initcwnd` | Initial TCP congestion window (in segments) configured on both endpoints' `veth` route | 10 |
| `--transport-hooks` | `on` attaches detachable socket callbacks for stage decomposition and plaintext Hello wire checks; `off` runs uninstrumented default-socket trials | `on` |
| `--pcap-snaplen` | Optionally capture `turt0.pcap` (`0` = full packet, `120` = headers) inside the client namespace over the sample window | disabled |
| `--warmups` | Warm-up connections required before sampling with each new process pair | 5 |
| `--repetitions` | Number of verified latency samples to collect per case, not number of attempts | 2 |
| `--timeout-ms` | Maximum time per warm-up or sample attempt, including TCP setup, TLS, app work and evidence handoff | 65,000 ms |
| `--max-consecutive-timeouts` | Stop the case after this many retryable timeouts without a new verified sample | 3 |

Choose a different TLS profile when you **build**, with `--group`, `--signature`, and optionally `--cipher-suite`. By default the cipher suite is not pinned, but TURTLE records the actual suite for each verified profile. `--run-from` uses the sealed build profile; it cannot change it. Use `--build-only --out NEW_JOB` to change the profile or replace an incompatible build job. A bridge that cannot configure the requested profile must report it as unsupported, not substitute a default. See [TLS profile](docs/submission.md#tls-profile).

Reuse the **same linked build and credentials** for a different question: how long does it take the server to handle a request and send the reply with mutual authentication, 20 ms added RTT and 1% loss? The test helper creates both server and client credentials; if you supplied your own, make sure they include the client pair for mTLS.

```sh
./bench.sh --run-from "$work/build" --out "$work/s3" --task S3 --role server \
  --credentials "$credentials" --auth mtls --rtt-ms 20 --loss-pct 1 \
  --repetitions 100 --timeout-ms 120000
cat "$work/s3/cases.csv" "$work/s3/runs/mtls-S3-server/network.csv"
```

Use the same timeout and retry limit for comparable runs. A retryable timeout produces no latency sample. TURTLE keeps previously verified samples and warms a fresh pair before collecting the rest. For example, 20 verified latencies from 21 sample attempts can mean one recorded timeout; it does not mean all attempts passed. If the quota cannot be filled, the case reports how many samples are missing. Each process pair has its own `network.csv`; follow `case_dir` in `results.csv` for a replacement pair's logs.

## Task flows and timing

TURTLE has five tasks, **S0–S4**. Each uses a fresh TCP connection and a full certificate-based TLS 1.3 handshake without a PSK offer, resumption, client 0-RTT, or HRR. `--auth` changes the handshake messages; `--role` selects which side to measure without changing the exchange.

### Reading the handshake

| TLS item | Client → server | Server → client |
|---|---|---|
| Hello | `CH` = ClientHello | `SH` = ServerHello |
| EncryptedExtensions | — | `EE` |
| CertificateRequest | — | `CR` |
| Certificate | `CC` | `SC` |
| CertificateVerify | `CCV` | `SCV` |
| Finished | `CF` | `SF` |
| Compatibility ChangeCipherSpec record (not a handshake message) | `CCCS?` | `SCCS?` |
| Application data | `CAD` = client request (`ping`) | `SAD` = server data: greeting `SAD₁` (`hello`) or reply `SAD₂` (`pong`). The CSV logs use `SAD1` and `SAD2`. |

### Message order by task

The table shows the no-retry path for S0–S4. HelloRetryRequest (HRR) is not a benchmark task. A connection can complete the task after a retry or with a different TLS profile, but its measurements are not accepted.

`→` means “must precede”; parentheses list one sender’s messages in order. In `{ A || B }`, **both** sequences occur. Each keeps its own order, but they may interleave: `||` does not mean simultaneous transmission. In `{ A || B } → C`, both sequences must finish before `C`.

These are message sequences, not TLS record or TCP packet boundaries. For example, plaintext `SH` and encrypted `EE` can share a TCP segment but not a TLS record. [TLS 1.3 handshake](https://www.rfc-editor.org/rfc/rfc9846.html#figure-1) · [Record boundaries](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.1).

| Task | `--auth` | Message order |
|---|---|---|
| **S0 · Handshake** | `server` | `CH → SH → SCCS? → (EE, SC, SCV, SF) → CCCS? → CF` |
| S0 | `mtls` | `CH → SH → SCCS? → (EE, CR, SC, SCV, SF) → CCCS? → (CC, CCV, CF)` |
| **S1 · Client sends** | `server` | `CH → SH → SCCS? → (EE, SC, SCV, SF) → CCCS? → CF → CAD` |
| S1 | `mtls` | `CH → SH → SCCS? → (EE, CR, SC, SCV, SF) → CCCS? → (CC, CCV, CF) → CAD` |
| **S2 · Server greets** | `server` | `CH → SH → SCCS? → (EE, SC, SCV, SF) → { CCCS? → CF \|\| SAD₁ }` |
| S2 | `mtls` | `CH → SH → SCCS? → (EE, CR, SC, SCV, SF) → { CCCS? → (CC, CCV, CF) \|\| SAD₁ }` |
| **S3 · Request/reply** | `server` | `CH → SH → SCCS? → (EE, SC, SCV, SF) → CCCS? → CF → CAD → SAD₂` |
| S3 | `mtls` | `CH → SH → SCCS? → (EE, CR, SC, SCV, SF) → CCCS? → (CC, CCV, CF) → CAD → SAD₂` |
| **S4 · Greeting and request/reply** | `server` | `CH → SH → SCCS? → (EE, SC, SCV, SF) → { CCCS? → CF → CAD \|\| SAD₁ } → SAD₂` |
| S4 | `mtls` | `CH → SH → SCCS? → (EE, CR, SC, SCV, SF) → { CCCS? → (CC, CCV, CF) → CAD \|\| SAD₁ } → SAD₂` |

**`?` means conditional, not unknown.** In captures with the pinned OpenSSL library, both records appeared with server authentication and with mTLS. The table shows their [middlebox compatibility positions](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-E.4): if `CH.legacy_session_id` is nonempty, the server **must** send `SCCS` immediately after `SH`; a compatibility-mode client sends `CCCS` just before its encrypted handshake flight. Neither record is a task endpoint.

**Greeting vs. reply.** In S2/S4, the server offers `SAD₁` after its own `SF` without waiting for `CF`. Neither `CF` nor `SAD₁` is guaranteed to appear first on the wire. [This is permitted even with mTLS](https://www.rfc-editor.org/rfc/rfc9846.html#section-2): sending the greeting does not prove the server has authenticated the client. In S3/S4, the server sends `SAD₂` only after completing its handshake and required authentication and validating **all** of `CAD`. In S4 the client writes all of `CAD` before reading the greeting and reply at the application layer; the greeting may already be buffered.

### What each task measures

The timer starts just before the measured side’s first call that drives TLS, **after** TCP connection and session setup. For an S2 client that call is a TLS read. A write accepted by local TLS does not mean the peer has received it.

| Task | Client timer stops when… | Server timer stops when… |
|---|---|---|
| **S0** | Local TLS connect returns success. | Local TLS accept returns success. |
| **S1** | TLS accepts the last byte of `CAD` for writing. | The server has read and verified all of `CAD`. |
| **S2** | A TLS read returns the **last byte** of `SAD₁`. | The local socket read containing the **end of the protected record** that completes the verified `CF` returns. |
| **S3** | A TLS read first returns any **reply** data. | TLS accepts the last byte of `SAD₂` for writing. |
| **S4** | A TLS read first returns a byte of **`SAD₂`**, not `SAD₁`. | TLS accepts the last byte of `SAD₂` for writing. |

**Timing vs. task success.** A bridge that cannot send a server-first greeting must report S2/S4 as unsupported. A bridge can also complete S2 without identifying the socket read that delivered the end of the `CF` record. In that case TURTLE leaves the server interval blank rather than timing the greeting write or TLS accept return. The matching socket read time is not the time when the server finished verifying `CF`. An accepted `SAD₂` write establishes that handshake and request validation already succeeded; it cannot show exactly when `CF` processing finished. For every task, both roles must still finish the authenticated handshake and verify the required exchange, even if the timer stopped earlier.

[Port a TLS implementation and read the measurements](docs/submission.md) · [Choose a library example](docs/examples/submissions/README.md) · [Use the helper tools](tools/README.md) · `./bench.sh --help`

## Build and navigate the framework

To check the framework build without selecting a TLS implementation, run this from the source root:

```sh
work=$(mktemp -d)
cmake -S . -B "$work/framework" -DCMAKE_BUILD_TYPE=Release
cmake --build "$work/framework"
```

This compiles the controller and the role objects. It does not link TLS roles or run a benchmark; use `./bench.sh` for that.

- [Controller](src/controller/main.cpp): expands run options into cases. The [case runner](src/controller/case_run.hpp) supervises the role pairs and collects samples from [verified evidence](src/controller/assessment.hpp).
- [Stage decomposition](src/controller/decompose.hpp): partitions verified callback-enabled trials into `F1`, `F2`, `F3`, and `App` stage intervals via [`tools/decompose-stages.sh`](tools/decompose-stages.sh).
- [Paper reproduction](tools/reproduce-paper.sh): builds OpenSSL, GnuTLS (`leancrypto`), and wolfSSL (default and grouped) from upstream sources and runs the full validation, lossless, intervention, and packet-loss suites.
- [Task definitions](src/benchmark/task.hpp) and [role execution](src/role/trial.hpp): define the tasks and drive the TLS and application operations.
- [Measurement](src/measure/): captures role-local wall time and TLS transport calls. The [role publisher](src/role/publication.hpp) writes the evidence.
- [Network](src/network/network.cpp): sets up the private veth path and checks applied impairments and sample-window counters.

## AI-Assisted Development Disclosure

Generative AI coding and research assistants (including Google Antigravity / Gemini, OpenAI Codex, and Anthropic Claude) were used under the authors' direction during the development, testing, and documentation of TURTLE, its example C library adapters, and its benchmark reproduction scripts. All source code, build recipes, and verification checks were reviewed, validated, and tested by the authors.
