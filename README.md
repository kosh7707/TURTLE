# TURTLE

Benchmark a TLS 1.3 implementation on Linux. Supply its source and a small bridge; TURTLE builds both the client and the server, connects them over a virtual Ethernet link (`veth`), and measures **one side per connection**.

## Quickstart

| Needed for | Tools |
|---|---|
| Building TURTLE and linking the submitted library | C++20 compiler, CMake 3.20+, Make or Ninja, pkg-config, GNU binutils and coreutils, GNU tar, util-linux |
| Building OpenSSL in this example | C compiler, Perl, Make; curl and gzip if downloading the source |
| Running the benchmark | Linux network namespaces, veth and netem; `unshare`, `ip`, `tc`, `ping`. An ordinary user needs permission to create user namespaces. There is no loopback fallback. |
| Issuing temporary test certificates | OpenSSL 3.0+ command line, or supply certificates with `--credentials DIR` |

From the repository root, prepare the pinned OpenSSL source. If you already have this source in `implementations/openssl/`, skip the download and extraction.

```sh
download=$(mktemp -d)
curl -fL -o "$download/openssl.tar.gz" https://codeload.github.com/openssl/openssl/tar.gz/2d1c10a592677ff34cdf60bd59c431d835a1fc26 &&
  mkdir implementations/openssl &&
  tar -xzf "$download/openssl.tar.gz" --strip-components=1 -C implementations/openssl
```

Select the example bridge, build both roles, and measure the client's handshake. The build can take several minutes. The five warm-up connections do not count toward the three requested samples.

```sh
work=$(mktemp -d)
./tools/prepare-implementation.sh openssl &&
  ./bench.sh --build-only --out "$work/build" &&
  ./bench.sh --run-from "$work/build" --out "$work/s0" \
    --scenario S0 --role client --auth server --repetitions 3
cat "$work/s0/cases.csv"
awk -F, 'NR==1 || $4=="sample" {print $4, $5, $7, $9, $10, $11, $12}' "$work/s0/results.csv"
```

The last command shows the phase, attempt, status, elapsed nanoseconds, wall-time status, CPU cycles and counter status. **Blank is not zero:** unavailable counters do not invalidate a verified wall time. If a case did not pass, read its reason in `cases.csv` and the two role logs in the indicated case directory.

## Choose the experiment

| Option | Choices | Default |
|---|---|---|
| [`--scenario`](#task-flows-and-timing) | S0 handshake; S1 client sends; S2 server greets; S3 request/reply; S4 greeting and request/reply; or `all` | S3 |
| `--role` | `client`, `server`, or `both` (separate cases, never simultaneous instrumentation) | client |
| `--auth` | `server`, `mtls`, or `both` | server |
| `--rtt-ms`, `--loss-pct` | Added round-trip delay and per-direction packet-loss probability, alone or together | 0 ms, 0% on the same veth |
| `--warmups`, `--repetitions` | Full-task warm-ups and subsequent **attempts**, each at least 1 | 5, 2 |
| `--timeout-ms` | Maximum time per warm-up or sample, including TCP setup, TLS and the app exchange | 65,000 ms |

Reuse the **same linked build** for a different question: how long does it take the server to handle a request and send the reply with mutual authentication, 20 ms added RTT and 1% loss?

```sh
./bench.sh --run-from "$work/build" --out "$work/s3" --scenario S3 --role server \
  --auth mtls --rtt-ms 20 --loss-pct 1 --repetitions 100 --timeout-ms 120000
cat "$work/s3/cases.csv" "$work/s3/runs/mtls-S3-server/network.csv"
```

Set the same timeout for comparable runs. A timeout ends that case and produces no latency sample; any remaining attempts are not started. An older linked build retains its original fixed timeouts; link a fresh job to use `--timeout-ms`.

## Task flows and timing

TURTLE has five tasks, **S0–S4**. For each, choose which side to measure (client or server) and how to authenticate (server authentication or mutual TLS). Mutual TLS (mTLS) changes the handshake messages, not the task. Each task calls for a full certificate-based TLS 1.3 handshake on a fresh TCP connection, without resumption or client 0-RTT. The flows below show the case without a HelloRetryRequest.

### Reading the handshake

| TLS item | Client → server | Server → client |
|---|---|---|
| Hello | `CH` = ClientHello | `SH` = ServerHello |
| EncryptedExtensions | — | `EE` |
| CertificateRequest | — | `CR` |
| Certificate | `CC` | `SC` |
| CertificateVerify | `CCV` | `SCV` |
| Finished | `CF` | `SF` |
| Compatibility ChangeCipherSpec record | `CCCS?` | `SCCS?` |
| Application data | `CAD` = client request (`ping`) | `SAD` = server data: greeting `SAD₁` (`hello`) or reply `SAD₂` (`pong`). The CSV logs use `SAD1` and `SAD2`. |

| Authentication (`--auth`) | From ClientHello through server Finished | Client flight after `SF` |
|---|---|---|
| Server authentication (`server`) | `CH → SH → SCCS? → (EE, SC, SCV, SF)` | `CCCS? → CF` |
| Mutual TLS (`mtls`) | `CH → SH → SCCS? → (EE, CR, SC, SCV, SF)` | `CCCS? → (CC, CCV, CF)` |

`→` means “before”; parentheses group consecutive messages from one sender. These are protocol sequences, not per-message timings or boundaries of TLS records or TCP packets. In particular, `SH` is plaintext and `EE` is encrypted: they cannot share a TLS record, even if they arrive in one TCP segment. [TLS 1.3 record boundaries](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.1).

`?` means the compatibility record is conditional, not that an observation is missing. CCS is **not** a TLS 1.3 handshake message. In the flow shown, if `CH.legacy_session_id` is nonempty, the server must send `SCCS` immediately after `SH`. [TLS 1.3 middlebox compatibility mode](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-E.4).

### What each task measures

The exchange column continues from `SF`, using the client flight for the chosen authentication mode. The timer starts earlier: just before the measured side's first call that drives TLS, **after** TCP connection and session setup. For an S2 client that call is a TLS read. A write accepted by local TLS does not mean the peer has received it.

| Task | Exchange after `SF` | Client timer stops when… | Server timer stops when… |
|---|---|---|---|
| **S0 · Handshake** | Client sends its final flight. No application data. | Local TLS connect returns success. | Local TLS accept returns success. |
| **S1 · Client sends** | Client: final flight → `CAD`. | TLS accepts the last byte of `CAD` for writing. | The server has read and verified all of `CAD`. |
| **S2 · Server greets** | Server: `SAD₁`.<br>Client: final flight, without waiting for `SAD₁`. | A TLS read returns the **last byte** of `SAD₁`. | A local socket read returns the last byte of the protected TLS record that completes the verified `CF`. |
| **S3 · Request/reply** | Client: final flight → `CAD`. Server replies with `SAD₂`. | A TLS read first returns any **reply** data. | TLS accepts the last byte of `SAD₂` for writing. |
| **S4 · Greeting and request/reply** | Server: `SAD₁ → SAD₂`.<br>Client: final flight → `CAD`. Only `SAD₂` waits for `CAD`. | A TLS read first returns a byte of **`SAD₂`**, not `SAD₁`. | TLS accepts the last byte of `SAD₂` for writing. |

**Greeting vs. reply.** In S2/S4 the server offers the greeting after sending `SF`, without waiting for `CF`; the client sends its final flight without waiting for the greeting. There is no fixed wire order between `SAD₁` and `CF`. [TLS 1.3 permits this even with mTLS](https://www.rfc-editor.org/rfc/rfc9846.html#section-2): the greeting is not proof that the server has already authenticated the client. In S3/S4 TURTLE sends the **reply** only after the server finishes its handshake, completes the required authentication and verifies the entire request.

**Timing vs. task success.** A bridge that cannot send a server-first greeting must report S2/S4 as unsupported. A bridge can also complete S2 without identifying the socket read that delivered the end of the `CF` record. In that case TURTLE leaves the server interval blank rather than timing the greeting write or TLS accept return. For every task, both roles must still finish the authenticated handshake and verify the required exchange, even if the timer stopped earlier.

[Port a TLS implementation and read the measurements](docs/submission.md) · [Choose a library example](docs/examples/submissions/README.md) · [Use the helper tools](tools/README.md) · `./bench.sh --help`

## Build and navigate the framework

To check the framework build without selecting a TLS implementation, run this from the source root:

```sh
work=$(mktemp -d)
cmake -S . -B "$work/framework" -DCMAKE_BUILD_TYPE=Release
cmake --build "$work/framework"
```

This compiles the controller and the role objects. It does not link TLS roles or run a benchmark; use `./bench.sh` for that.

- [Controller](src/controller/main.cpp): runs cases, supervises the two processes and publishes results from [verified evidence](src/controller/assessment.hpp).
- [Scenario definitions](src/benchmark/scenario.hpp) and [role execution](src/role/trial.hpp): define the tasks and drive the TLS and application operations.
- [Measurement](src/measure/): captures wall time, CPU cycles and encrypted transport calls. The [role publisher](src/role/publication.hpp) writes the evidence.
- [Network](src/network/network.cpp): sets up the private veth path and checks applied impairments and sample-window counters.
