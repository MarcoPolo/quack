# QUIC interoperability

The local fixtures exercise IPv4 UDP loopback. The official runner uses Docker and the ns-3 simulator.

## Official Docker runner

The endpoint image was built on November 18, 2026 at `184dfa9110ce3e58fa66fba15b16b504e50fce43`. The runner checkout was `f4d1e9350e24e394cf0d795908a1ef4a041e4a77` with local implementation image mappings for m-quic and quicly. The wrapper runs one matrix at a time because the simulator and endpoint container names are shared.

| Docker image | Digest | Version or role |
| --- | --- | --- |
| `m-quic:local` | `sha256:5d926b2c8a2d64ac32c7d5a624938e8ea5e88745fa23db0955f99b7fcca00c43` | m-quic `184dfa9110ce3e58fa66fba15b16b504e50fce43` |
| `martenseemann/quic-go-interop:latest` | `sha256:158b31de1175bd79e639b71fc993948a10fcf6eebec872da0ae479bb4258a3bb` | quic-go `12625b6bba51acce92e0809a91f0d7cd94fa2ede` from the image's `commit.txt` |
| `stammw/quinn-interop:latest` | `sha256:5205c84e200ef1a999be602ed6eeec9a216f25ce27d5eac690fa1540ec73f355` | Quinn 0.11.4 and quinn-proto 0.11.7 from the image's client binary |
| `quicly-interop-local:latest` | `sha256:783058aef243df6392c474c9ad0b01d2d164dc23756b942206f6eec6009a726e` | quicly `e3aa7e94d31118765e712c67af638e4299fee557` rebuilt against OpenSSL 3 |
| `qir-env:latest` | `sha256:fec4bda2d2b2b3dbb353679e7bdb9e4d412d2f413997639bc49c28b55e437563` | Docker runner environment |
| `martenseemann/quic-network-simulator:latest` | `sha256:c23d82a55caffe681b1bdae65d4d30d23e1283141a414a7f02ee56cf15f9c6b9` | ns-3 simulator |
| `martenseemann/quic-interop-iperf-endpoint:latest` | `sha256:cb50cc8019d45d9cad5faecbe46a3c21dd5e871949819a5175423755a9045106` | TCP CUBIC background flow endpoint |

```sh
sudo docker build -t m-quic:local /workspace/quic
/workspace/qir-env/run.sh -s m-quic -c m-quic,quic-go,quinn,quicly -l /workspace/quic-logs/qir/final-srv -j /workspace/quic-logs/qir/final-srv.json -m
/workspace/qir-env/run.sh -s quic-go,quinn,quicly -c m-quic -l /workspace/quic-logs/qir/final-cli -j /workspace/quic-logs/qir/final-cli.json -m
```

The runner mounts `/logs` and sets `SSLKEYLOGFILE=/logs/keys.log` in both roles. Local loopback checks and official packet captures verified key logs from both m-quic roles.

`✓` denotes success, `?` denotes unsupported, and `✕` denotes failure. The test abbreviations are H (handshake), DC (data transfer and clean close), LR (long RTT), C20 (ChaCha20), M (multiplexing), S (Retry), R (resumption), Z (0-RTT), 3 (HTTP/3), B (blackhole), U (key update), E (ECN), A (anti-amplification), L1 (handshake loss), L2 (transfer loss), C1 (handshake corruption), C2 (transfer corruption), 6 (IPv6), V2 (compatible v2 negotiation), BP (port rebinding), BA (address rebinding), and CM (active migration). G measures goodput and C measures goodput with competing TCP CUBIC traffic. The runner expresses the two measurements as the mean and sample standard deviation of five runs in kbps.


### Targeted verification

The official self-pair ran `rebind-port,rebind-addr,handshakecorruption` against the image listed above.

|        |           m-quic          |
| :----: | :-----------------------: |
| m-quic | ✓(BP,BA,C1)<br>?()<br>✕() |

Both rebinding tests verified downloaded files and matching path challenge and response tokens. The port test observed five peer ports at one IP. The address test observed five peer IPs. The corruption test verified 50 handshakes after the PTO change.

The earlier Quinn v2 failure is reproducible from the baseline packet capture. Quinn's Client Initial uses v1 and its ClientHello lacks the `version_information` transport parameter. The server stays on v1, the file transfer completes, and the Quinn endpoint exits with code 0. The runner expects the server to switch to v2, so it scores the case as a failure. Unsupported cases require a 127 exit, which this Quinn image does not emit for `v2`.

The in-memory packet simulator compared SHA-256 digests of sparse files of 52,428,800 and 1,073,741,824 bytes. Run `go test -count=1 -run TestSparseFileTransfer -v ./internal/sim` for the 50 MiB case and set `MQUIC_LARGE_TRANSFER=1` for the 1 GiB case. The default CLI configuration also downloaded both sizes over IPv4 loopback and passed byte-for-byte comparison. The local interop script passed all 73 applicable cells at the tested revision.

## Run locally

Use Linux with Go, Bash, Python 3, OpenSSL, iproute2 (`ss`), GNU coreutils and ripgrep. The runner expects the following binaries under `INTEROP_PEERS`, which defaults to `/workspace/interop-peers`.

- `quicly/build/cli`. Apply [the quicly patch](interop/patches/quicly-chacha-local.patch) at the quicly checkout root and rebuild `cli` with `cmake --build quicly/build --target cli`. The patch lets QUIC Initial protection select AES independently of the ChaCha20-only TLS offer.
- `quinn-interop/quinn-interop/target/release/{client,server}`. Apply [the Quinn patch](interop/patches/quinn-interop-local.patch) at the peer checkout root, then run `cargo build --release` in `quinn-interop/quinn-interop`. The patch adds local paths and listen-address overrides, enables rustls diagnostic logging, supports opt-in peer-close checks, and leaves the priming file on the first connection. Quinn 0.11.4 and quinn-proto 0.11.7 come from Cargo's registry and identify the same source commit in their crate metadata.
- The runner builds the project commands and the quic-go fixture. It copies the pinned quic-go module into the scratch directory and adds a direct-v2 Version Information writer for the fixture build. The published quic-go pin supplies v2 packet support. The fixture addition supplies the TLS parameter required for our endpoint to accept v2. The module cache and the repository's module files stay untouched.

```sh
interop/run-local.sh
INTEROP_PAIR=quinn:ours INTEROP_CASE=zerortt interop/run-local.sh
```

Run from a clean checkout to associate the result with its reported commit. The temporary directory printed on the first line holds certificates, random inputs, downloads, and per-case logs. A supported test fails on an unexpected process exit, timeout, differing file bytes, or missing required evidence. `ours unsupported` means the project's endpoint declines the HTTP/3 workload with exit 127 in both roles. `peer unsupported` identifies the pinned Quinn and quicly builds, which lack RFC 9369 v2 support.

## Evidence and workloads

Every supported cell compares all downloaded bytes against the source. An ours client reports each connection attempt, its completed stream count, handshake confirmation, TLS cipher and PSK state, early-data status, QUIC version, accepted Retry, and key-update initiation and peer confirmation. An ours server reports the same handshake state, served stream counts, validated Retry token, and confirmed key update, keyed by its local CID. The runner applies these checks to **both** endpoints in the ours-to-ours row and to the ours endpoint in every other row. Foreign-client checks below are required in addition to the server checks.

| Case | Required evidence | Additional checks for foreign clients |
| --- | --- | --- |
| Handshake | One confirmed connection and one stream for a 1 KiB file. Relay sees one original client Initial CID pair, with no QUIC Retry or Version Negotiation packet. | Relay checks apply to quicly, Quinn and quic-go. |
| Transfer | One confirmed connection and three streams for 2, 3, and 5 MiB files. The ours and quicly clients use smaller starting receive windows. | Our server counts HQ request streams for all three peers. |
| Multiplexing | One confirmed connection and 1,999 streams, each carrying 32 bytes. | Our server counts HQ request streams for all three peers. |
| ChaCha20 | Our endpoint reports TLS cipher `0x1303` after confirmation on a 3 MiB download. | quicly's decoded ServerHello, Quinn's rustls cipher log and quic-go's TLS state independently report ChaCha20. |
| Retry | Relay observes a Retry on the 10 KiB exchange. Our client reports accepting it or our server reports admitting the connection with a validated token. | quicly logs receipt of the Retry datagram, Quinn logs the Retry CID and quic-go qlog records receipt. |
| Resumption | Exactly two original client Initial CID pairs, no QUIC Retry or Version Negotiation packet, and two confirmed connections. The first performs a full handshake and transfers 5 KiB. The second selects PSK resumption and transfers 10 KiB. | quicly's decoded ServerHellos show PSK selection only on the second connection. Quinn logs PSK resumption. quic-go logs the TLS state of both connections. |
| 0-RTT | Two confirmed connections with the same PSK sequence as resumption, one priming stream and 39 resumed streams. Our endpoint reports accepted early data on the second connection and the relay records client 0-RTT packets. | quicly logs PSK selection and early packets. Quinn logs PSK resumption and early-data enablement. quic-go reports resumption and `Used0RTT`. |
| Key update | Our client reports initiating the update and confirms the peer switched and acknowledged the updated phase during a 3 MiB download. Our server requires the confirmed phase change. | quicly logs transmit and receive updates with a positive phase. Quinn logs executing the update. quic-go qlog records a local update. |
| v2 | One confirmed connection and one stream. Ours-to-ours begins in v1 and receives a v2 Initial on the same connection. Each quic-go direction starts directly in v2. Our endpoint reports `0x6b3343cf`, and the relay checks the original client version, the server v2 Initial and the absence of Retry or Version Negotiation packets. | Quinn and quicly are reported as peer unsupported. Compatible negotiation with the quic-go fixture remains unverified. |
| Close | Clean application close code zero decoded by the receiver. The ours client can wait for the server to initiate in its single-transfer mode. | The foreign receiver's close log is required where applicable. |
| Lossy transfer | A byte-for-byte 2 MiB download and an observed dropped short-header packet under seeded 2% loss on both paths. | The simulator's latency, bandwidth, queue and burst-loss model remains unverified. |

The 0-RTT files are 32 bytes. Their names are 250 characters long, or 244 with quicly's `.downloaded` suffix. A 5 ms server-to-client delay gives clients time to transmit early data. The official runner also inspects the volume of client 1-RTT traffic. The Go ChaCha20 switch uses two toolchain-pinned `crypto/tls` symbols for the process-wide TLS 1.3 suite lists. [Upstream QUIC test cases](https://github.com/quic-interop/quic-interop-runner/blob/master/testcases_quic.py)

The v2 checks exercise authenticated Version Information, v2 key derivation, and the v2 packet type mapping. Core tests cover the Appendix A vectors, compatible negotiation with and without Retry, direct v2 with Retry, v1 fallback on a v1 server, and v2 ticket caching and resumption. The client starts in v1 with `-v2` and can start directly in v2 with `-start-v2`. The server opts in with `-v2`. The client has no restart path after an incompatible Version Negotiation packet. [RFC 9368](https://www.rfc-editor.org/rfc/rfc9368.html) · [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html)

## DPLPMTUD verification

The full local run on the final transport returned 73 passes, 4 peer-unsupported cells and 7 project-unsupported cells. The supported matrix matched the previous run.

```text
Logs and fixtures: /tmp/quic-interop.8PQUd3cK
date=2026-11-18T16:15:57Z commit=06bda3a072544821e30e617cf29063ac2cd76546
quicly=e3aa7e94d31118765e712c67af638e4299fee557 quinn-interop=82c845f6e5399ef15fac217ba2799c2a233d875b quinn=0.11.4@c26e8cd2f781e2cf83aa6cac09fd051ddc25a4e8 quic-go=v0.65.0@aa265c3fc6489e3bfa8071b333be95e0e887a51d
client -> server	handshake	transfer	multiplexing	chacha20	retry	resumption	zerortt	keyupdate	v2	http3	close	transfer-lossy
ours -> ours	pass	pass	pass	pass	pass	pass	pass	pass	pass	ours unsupported	pass	pass
ours -> quicly	pass	pass	pass	pass	pass	pass	pass	pass	peer unsupported	ours unsupported	pass	pass
quicly -> ours	pass	pass	pass	pass	pass	pass	pass	pass	peer unsupported	ours unsupported	pass	pass
ours -> quinn	pass	pass	pass	pass	pass	pass	pass	pass	peer unsupported	ours unsupported	pass	pass
quinn -> ours	pass	pass	pass	pass	pass	pass	pass	pass	peer unsupported	ours unsupported	pass	pass
ours -> quic-go	pass	pass	pass	pass	pass	pass	pass	pass	pass	ours unsupported	pass	pass
quic-go -> ours	pass	pass	pass	pass	pass	pass	pass	pass	pass	ours unsupported	pass	pass
```

## Earlier recorded runs

The three consecutive matrix runs returned exit codes 0, 0, 0. No cell changed status across the three runs. The final run recorded 73 passes, 4 peer-unsupported cells and 7 project-unsupported cells.

```text
Logs and fixtures: /tmp/quic-interop.VLEMkiAF
date=2026-11-18T07:55:31Z commit=1fb8bb6d894e01de02a39d34adbbba2947ad1d05
quicly=e3aa7e94d31118765e712c67af638e4299fee557 quinn-interop=82c845f6e5399ef15fac217ba2799c2a233d875b quinn=0.11.4@c26e8cd2f781e2cf83aa6cac09fd051ddc25a4e8 quic-go=v0.65.0@aa265c3fc6489e3bfa8071b333be95e0e887a51d
client -> server	handshake	transfer	multiplexing	chacha20	retry	resumption	zerortt	keyupdate	v2	http3	close	transfer-lossy
ours -> ours	pass	pass	pass	pass	pass	pass	pass	pass	pass	ours unsupported	pass	pass
ours -> quicly	pass	pass	pass	pass	pass	pass	pass	pass	peer unsupported	ours unsupported	pass	pass
quicly -> ours	pass	pass	pass	pass	pass	pass	pass	pass	peer unsupported	ours unsupported	pass	pass
ours -> quinn	pass	pass	pass	pass	pass	pass	pass	pass	peer unsupported	ours unsupported	pass	pass
quinn -> ours	pass	pass	pass	pass	pass	pass	pass	pass	peer unsupported	ours unsupported	pass	pass
ours -> quic-go	pass	pass	pass	pass	pass	pass	pass	pass	pass	ours unsupported	pass	pass
quic-go -> ours	pass	pass	pass	pass	pass	pass	pass	pass	pass	ours unsupported	pass	pass
```

## 2026-11-18 official runner trace triage

Baseline `932b6ba`. Evidence lives under `/workspace/quic-logs/qir/evidence` in the directories named below. Packet numbers and CRYPTO offsets come from the saved pcaps decoded with the exported TLS secrets, supplemented by the quic-go client logs and qlogs.

| Failure or diagnostic | Classification | Evidence | Fix commit |
| --- | --- | --- | --- |
| `srv-mquinn-v2` | PEER | The 286-byte ClientHello in the v1 Initial contains TLS extension `0x0039` (QUIC transport parameters) with no parameter `0x11` (Version Information). The server correctly used v1 and the client downloaded the file. The local Quinn build lacks v2 support in both roles. Existing self-pair tests exercise compatible v1-to-v2 negotiation and the quic-go fixture exercises direct v2 in both directions. | — |
| `srv-mm-zerortt` | OURS | Of 6,949 bytes of client 1-RTT protected payload, 5,236 came from the four padded path MTU probes across the two connections. Server ACK ranges show early packet numbers 25–27 missing between the capture points. The client recovered their three 257-byte requests at 1-RTT. The simulator reproduces three early losses and reduces counted 1-RTT payload from 6,547 to 4,181 bytes, below the 5,000-byte runner limit. | `8ebd408` |
| `srv-mqgo-zerortt` and the self-pair decryption warning | RUNNER-FLAKE (trace diagnostic) | Neither side's key log contains `CLIENT_EARLY_TRAFFIC_SECRET`. The quic-go case passed the file and payload checks with 10,467 early bytes and 662 1-RTT bytes. The server ACKed packet numbers 2–16, which the client trace and log identify as 0-RTT. The warning came from the missing capture secret. | — |
| `srv-mqgo-amp` | RUNNER-FLAKE | Server-side frame 31 is the last captured frame and ends at CRYPTO offset 4,500. The client-side capture decodes the subsequent contiguous Handshake CRYPTO frames through offset 9,942. The client log independently confirms those offsets and the runner verified the downloaded file. | — |
| `srv-mqgo-handshake` | RUNNER-FLAKE | Both pcaps lack QUIC datagrams. The server-side trace contains nine frames of neighbor discovery and ARP traffic. The client log and qlog record the QUIC handshake and the 1,024-byte response, and both endpoints exited successfully. | — |

The official runner was left untouched. Local verification uses the socket matrix and the in-memory regression test.

`go build ./...`, `go vet ./...`, `go test ./...`, `go test -race ./...`, and `go test -count=1 -run Alloc -v ./...` passed. `bash interop/run-local.sh` returned 73 passes, four peer-unsupported cells, and seven project-unsupported cells. The run logs are in `/tmp/quic-interop.Fz8dv0Y5`.

Fresh `go run ./cmd/quicbench -counter=auto -n 15` runs used Callgrind. Median total download instructions per byte were 10.013 → 9.909 for loopback, 8.432 → 8.413 for memory, and 7.276 → 7.231 for jumbo loopback. The baseline was `932b6ba` and the after revision was `8ebd408`.

### Port rebinding with the quicly client

`srv-mquicly-bp` is **OURS**. The runner's file-size check found 6,028,136 of 10,485,760 bytes. Both captures were decoded with the server's TLS traffic secrets. The first rebind to port 57607 completed validation. After the second rebind to port 59022, client ACK 2199 reached the server and triggered 30-byte PATH_CHALLENGE 4609. The last client PING and MAX_STREAM_DATA on the old port was packet 2189, about 21.5 ms before rebinding. The server’s only intervening send, packet 4608, carried STREAM alone, so the pending 25 ms ACK deadline crossed the rebind. The client also sent PING and MAX_STREAM_DATA in packet 2205 on the new port. All three 1,280-byte PATH_RESPONSEs (2206, 2210, 2213) matched the tokens in challenges 4609–4611 and appear on the server-side capture. No STREAM packets went to port 59022 during those retries. On validation expiry the server sent to port 57607 again, and the simulator dropped those datagrams because the binding had been replaced. Quicly continued sending PTO probes before logging `idle_timeout`.

The trace points to a receive stall during path validation. The regression test reproduces it with a small MAX_STREAM_DATA packet on the rebound port and a PATH_RESPONSE arriving after the delayed ACK becomes due. The amplification budget permits the unpadded challenge but blocks the regular send batch. The delayed ACK then keeps `NextTimeout` expired, which can make the UDP adapter time out before reading queued datagrams. Commit `6317370` suppresses that wakeup while amplification blocks the ACK. New receive credit or validation lets the pending ACK go out on the next send. The simulator fails on the expired deadline before the fix and verifies a byte-for-byte response after it.

The Go build, vet, tests, race tests and allocation tests passed. Established transfers reported zero allocations. The local socket matrix returned 73 passes, four peer-unsupported cells and seven project-unsupported cells. Its logs are in `/tmp/quic-interop.N9dR68pS`. The official runner was left untouched.

Fresh `go run ./cmd/quicbench -counter=auto -n 15` Callgrind runs on `b93c93c` and `6317370` measured median download Ir/byte of 9.963 → 9.907 on loopback, 8.399 → 8.433 in memory, and 7.268 → 7.270 on jumbo loopback. Minimum total memory instructions were 8,756,220 → 8,755,408. The memory median moved by 0.40% while both per-role minima were identical.

### m-quic as client

The official image was `932b6ba`. The evidence is under `/workspace/quic-logs/qir/evidence-cli/<server>_m-quic/<test>/`. For the 0-RTT rows, the three test values are protected client 1-RTT bytes from the same deterministic workload with the image code, the branch at `832b264` (including `8ebd408`), and the short-request send ceiling plus the client CID change. The simulated responder verifies all 40 exchanges, delays Initial feedback by 25 ms, and models the observed replay volume. The official limit is 5,000 bytes across both connections.

| Failure | Classification | Evidence | Fix commit |
| --- | --- | --- | --- |
| quic-go `zerortt` | OURS | The runner counted 11,021 early bytes and 5,856 1-RTT bytes. The capture has three padded client PMTU probes (1,200, 1,452 and 1,200 byte datagrams) and three early requests recovered at 1-RTT (streams 100, 104 and 108). Simulated protected payload with three early losses was 6,547 → 4,181 → 1,399 bytes. The CLI caps the send path at 1,200 bytes on both connections when all HQ paths fit comfortably and the caller leaves the ceiling at its default. | `8ebd408`, `a0fd2d5` |
| Quinn `zerortt` | OURS | The runner counted 10,172 early bytes and 6,368 1-RTT bytes. It saw the same probe sizes and replayed streams as quic-go, plus three requests first sent at 1-RTT (streams 144, 148 and 152). The simulator models the same six-request recovery volume with six dropped early packets. Protected payload was 7,384 → 5,018 → 2,236 bytes. | `8ebd408`, `a0fd2d5` |
| quic-go `rebind-port` | OURS | Eight client short-header packets reached the first new port (57607). No PATH_CHALLENGE followed. quic-go's path manager requires an unused client CID for the new path. It sent NEW_CONNECTION_ID to the client, and m-quic supplied no corresponding spare of its own. Both older revisions stall at the first port switch in the local relay. The fixed client completes three port switches and verifies the 10 MiB response byte-for-byte. | `235f267` |
| quic-go `rebind-addr` | OURS | Seven client short-header packets reached 193.167.0.224:59022. The server continued sending to the old binding. The same spare-CID dependency and old/new relay result apply when the relay changes IP and port together. | `235f267` |
| quicly `rebind-port` | OURS | Nine client short-header packets reached port 57607. Quicly logs `new_path`, `elicit_path_migration` and immediate `delete_path`. Its send path drops an alternate path if no remote CID is available. The traces contain no PATH_CHALLENGE. Both older revisions stall in the local relay. The fixed client completes three port switches and verifies the 10 MiB response. | `235f267` |
| quicly `rebind-addr` | OURS | Eleven client short-header packets reached 193.167.0.224:59022. The peer logs the same immediate path deletion. The old/new relay results match the port case. | `235f267` |
| quic-go `handshakecorruption` | PEER | The captures contain 50 authenticated client Initial CID pairs and 51 authenticated server Initial SCIDs on the server side. The two server SCIDs for source port 60618, `972c7daa` and `68a5f64d`, have the same client SCID `ccb7f3ec419617c9`. The first server Initial was corrupted on the way to the client. The next valid attempt elicited a new server SCID 5.995 seconds later, beyond quic-go's five-second handshake idle timeout. The runner counts server SCIDs. The deterministic corruption and peer-expiry simulation verifies a single client CID pair and two server SCIDs on the image, starting branch and final code. | — |
| quicly `ipv6` | PEER | The pinned image's endpoint script binds quicly to `0.0.0.0:443`. Both captures contain ten 1,200-byte IPv6 client datagrams to port 443 and no UDP reply. Direct IPv6 loopback checks with the image, starting branch and final client downloaded byte-for-byte from quic-go on `[::1]` and timed out against the IPv4-only quicly bind. | — |

The deterministic spare-CID test fails at the advertisement check on `932b6ba` and `832b264`. It passes on the fix for both IP and port rebinding, including a PATH_CHALLENGE sent using the spare CID, validation of the response on the new binding, and delivery of the response stream. Commit `6317370` addresses a server-side receive deadline during amplification-limited validation. This client-side failure occurs before the peer sends its challenge. Quinn passed both client rebinding cells in the original run.

The relay verification uses a 10 MiB download and replaces the upstream UDP socket after forwarding 1, 3 and 6 MiB of server traffic. The address variant uses distinct loopback IPs. The client and downstream relay keep the same socket addresses. The relay discards traffic to the previous binding. Local verification leaves the official runner untouched.

`go build ./...`, `go vet ./...`, `go test -count=1 ./...`, `go test -race -count=1 ./...` and `go test -count=1 -run Alloc -v ./...` passed. Established send/receive cycles reported zero allocations. `bash interop/run-local.sh` passed all 73 supported cells, with four peer-unsupported and seven project-unsupported cells. Logs are in `/tmp/quic-interop.fSlrNUaw`.

Fresh `go run ./cmd/quicbench -counter=auto -n 15` runs used Callgrind. The before revision was `832b264` and the after revision was `94b06d8`.

| Download path | Before median Ir/byte | After median Ir/byte |
| --- | ---: | ---: |
| Loopback | 10.105 | 9.981 |
| In memory | 8.422 | 8.361 |
| Jumbo loopback | 7.270 | 7.004 |
