# QUIC interoperability

The local fixtures exercise IPv4 UDP loopback. The official runner uses Docker and the ns-3 simulator.

## Official runner results at baebf37

The full matrix used m-quic image `932b6ba`. Targeted reruns at `baebf37` covered every failing cell. The table uses the rerun result for each retested cell and the full matrix result for the others.

| Client → server | Pass | Unsupported | Fail |
| --- | --- | --- | --- |
| m-quic → m-quic | H, DC, LR, C20, M, S, R, Z, B, U, A, L1, L2, C1, C2, 6, V2, BP, BA | 3, E, CM | — |
| quic-go → m-quic | H, DC, LR, C20, M, S, R, Z, B, U, L1, L2, C1, C2, 6, BP, BA | 3, E, V2, CM | A |
| quinn → m-quic | H, DC, LR, C20, M, S, R, Z, B, U, A, L1, L2, C1, C2, 6, BP, BA | 3, E, CM | V2 |
| quicly → m-quic | H, DC, LR, M, S, R, B, A, L1, L2, C1, C2, BP, BA | C20, Z, 3, U, E, V2, CM | 6 |
| m-quic → quic-go | H, DC, LR, C20, M, S, R, Z, B, U, A, L1, L2, C1, C2, 6, BP, BA | 3, E, V2, CM | — |
| m-quic → quinn | H, DC, LR, C20, M, S, R, Z, B, U, A, L1, L2, C1, C2, 6, BP, BA | 3, E, V2, CM | — |
| m-quic → quicly | H, DC, LR, M, S, R, B, U, A, L1, L2, C1, C2, BP, BA | C20, Z, 3, E, V2, CM | 6 |

The test abbreviations are H (handshake), DC (data transfer and clean close), LR (long RTT), C20 (ChaCha20), M (multiplexing), S (Retry), R (resumption), Z (0-RTT), 3 (HTTP/3), B (blackhole), U (key update), E (ECN), A (anti-amplification), L1 (handshake loss), L2 (transfer loss), C1 (handshake corruption), C2 (transfer corruption), 6 (IPv6), V2 (compatible v2 negotiation), BP (port rebinding), BA (address rebinding), and CM (active migration).

The historical runs in this section used images that marked HTTP/3 (3), ECN (E), and connection migration (CM) unsupported. V2 and Z are unsupported where the peer image declares them unsupported.

- **PEER · Quinn client → m-quic, V2.** The pinned Quinn client omits `version_information`, so the connection stays on v1. The local Quinn row also marks v2 peer-unsupported.
- **PEER · quicly ↔ m-quic, IPv6.** The quicly image binds and resolves IPv4 only. Its client resolved `server6` to `198.18.0.1`.
- **RUNNER · quic-go client → m-quic, amplificationlimit.** The rerun's server-side simulator capture (`trace_node_right.pcap`) was truncated at 5.3 KB, versus 16 KB on the client side. The runner reported 0 / 4500 bytes of Handshake CRYPTO. The client received all ~9.9 KB. The earlier handshake error `Expected exactly one version. Got []` came from the same capture issue. Handshake passed in the rerun.

The reruns verified the 0-RTT 1-RTT payload fixes (`8ebd408` and `a0fd2d5`), the receive deadline fix for quicly client port rebinding (`6317370`), and spare client CIDs for BP and BA with quic-go and quicly servers (`235f267`). The C1 verification in `94b06d8` confirmed that quic-go issued the extra server CID after peer expiry.

Logs are under `/workspace/quic-logs/qir` in `head-932b6ba-srv.txt`, `head-932b6ba-cli.txt`, `rerun-baebf37-srv.txt`, and `rerun-baebf37-cli.txt`. See [BENCHMARKS.md](BENCHMARKS.md#official-runner-goodput) for the runner measurements.

## Expanded runner interop (2026-11-19)

Measured with image 60e5e2b = 08ae927 + 65731bd (v2 before HRR) + 0c673e1 (queue all PATH_RESPONSEs) + 908a61d (complete flights across PTO probes) + 58affca (0-RTT STREAM packing) + 60e5e2b (quicclient exits after sending close). 0c673e1, 58affca and 60e5e2b landed first. 65731bd and 908a61d were held back (see "Held-back commits") and are now relanded on top of the BUG#4 fix as 6696bf6 and 1143e01. See "Fix status" for what has changed since this table was measured.
Runs: quic-interop-runner on m-quic-bench (VM1) / m-quic-bench-2 (VM2), 2026-11-19 04:45-07:00 PST. Previously failing cells were run twice (results agree unless noted). Logs: VM ~/work/logs/fx-60e5e2b-vm{1,2}.txt, ~/work/logs/mfix-vm{1,2}.txt, ~/work/qir/fx-*/ and mf-*/.

Legend: **PASS**. **peer** = peer behaviour / runner false positive. **env** = our test host. **BUG#n** = open m-quic bug (list below). **unimpl** = feature not implemented in m-quic. **unsupp** = the peer doesn't support it (runner "?").
Test abbreviations: M multiplexing, Z zerortt, R resumption, S retry, A amplificationlimit, L1/L2 handshake/transfer loss, C1/C2 handshake/transfer corruption, BP/BA rebind-port/addr, CM connectionmigration, U keyupdate, C20 chacha20.

### Per implementation

| Peer | m-quic **client** -> peer server | peer client -> m-quic **server** |
|---|---|---|
| aioquic | PASS all (3f2d754, not rerun) | PASS all (3f2d754, not rerun) |
| picoquic | PASS except A **peer** (runner false positive: server validated our address via its own CID, RFC 9000 §8.1), CM **unimpl**. BP now PASS (0c673e1) | PASS all (3f2d754) |
| ngtcp2 | BP/BA now PASS (0c673e1); M PASS with nofile raised (was env); CM **unimpl** | V2 PASS with 65731bd (held back, so expected to FAIL on main); rest PASS |
| msquic | Z now PASS (58affca). A/L1/C1 **peer**: msquic's first ACK-only Initial has SCID ≠ ServerHello SCID; we must discard the later ones (RFC 9000 §7.2), then msquic closes with FRAME_ENCODING_ERROR | Z **peer/runner**: all 40 requests are in 0-RTT; client 1-RTT bytes are msquic PMTU probes (PING+PADDING 1228/1260 B) + ACK/MAX_DATA, over threshold 0.5×FILENAMELEN×NUM_FILES (2/2 runs) |
| lsquic | A **BUG#3**; L1/C1 **peer (likely)**: 1 conn/run loses or corrupts lsquic's Retry, our tokenless Initial retransmits (same DCID, PTO-backed-off) never get a 2nd Retry or any reply → idle timeout (4/4 failing conns); CM **unimpl** | C1 now PASS; rest PASS |
| kwik | A, C1 now PASS (60e5e2b); L1 **BUG#1** (failed 1/2 runs) | PASS all |
| xquic | C1 now PASS (2/2); A **peer** (same runner false positive as picoquic) | L1 PASS with 908a61d (held back, so expected to FAIL on main); M **peer** (STREAMS_BLOCKED in Initial), R **peer** (xquic client offers no PSK) |
| mvfst | A **peer** (runner: server exceeded 3× amplification limit); BA **peer** (mvfst's first packet on new path lacks PATH_CHALLENGE) | Pass H,DC,LR,B,A,L2,C2,BP,BA. M PASS with nofile raised (was env: EMFILE at ~1016 streams); Z **peer** (mvfst writes no keylog, so the runner counts 0 handshakes); L1/C1 **peer** (mvfst uses one connection for all 50 requests, "Got: 1") |
| quiche | BP/BA fail **peer-side** (quic-go, quinn and quicly clients also fail BP+BA vs quiche, control 2026-11-19); the client credit stall (BUG#2B) is fixed in 82267b6 | PASS (M passes with nofile raised; with nofile=1024 the quiche client panics with EMFILE) |
| haproxy (server only) | PASS except BP/BA **peer**; CM unsupp | n/a |
| nginx (server only) | Transfer on BP+BA completes (client exit 0). The runner sometimes flags the first server packet on a new path if it has STREAM but no PATH_CHALLENGE (stage2 2/2 pass, stage4 0/1 pass on that check). Reference clients fail BP+BA here. V2/CM unsupp | n/a |
| go-x-net | PASS except BP/BA **peer** (C20,S,R,Z,L1,C1,V2,CM unsupp) | PASS (same unsupp set) |
| neqo | PASS except CM **unimpl** | PASS all (CM unsupp) |
| s2n-quic | PASS except CM **unimpl** (Z,V2 unsupp) | PASS all (C20,Z,U,V2,CM unsupp) |
| rama | PASS except CM **unimpl** | PASS all (CM unsupp) |
| chrome (client only) | n/a | not evaluable: the runner reports every test unsupported for the chrome image here |

M / nofile: on our VMs every container got `ulimit -n` = 1024 (docker default). Clients and servers that keep one fd per file fail at about 1016 streams: the ngtcp2 server returns 404 from stream 4060, the mvfst client can't create output files, and the quiche client panics with EMFILE. This is an environment issue. Reruns with daemon `default-ulimits nofile=1048576`: see "M reruns".

### Fix status (2026-11-19, 14:38 PST, origin/main fa7851d; origin/main ef14e94)

| Bug | Commit | Status |
|---|---|---|
| BUG#4 server probes lead with ACKed CRYPTO | da63d58 | fixed, on main |
| reland 65731bd (v2 before HRR) | 6696bf6 | A/B with 1143e01: quic-go client vs m-quic server L1+C1 fails 2/40, vs 1/40 on main 37e227f: no regression |
| reland 908a61d (complete flights across PTO) | 1143e01 | same A/B as above |
| BUG#1 client PTO without Handshake keys | 0988f23 | unit tests fail before / pass after; interop: see kwik note below |
| BUG#2 periodic PING from an ACK-only sender | 8444572 | a correct RFC 9000 §13.2.4 change, but **not** the cause of the BP/BA failures (below) |
| BUG#3 burst after Retry | be08c01 (tests only) | not reproducible on the current base |
| BUG#5 1-RTT PTO probes are PING-only | 310fc6b | fixed (probes carry the oldest unacked STREAM data; recovery probes before PMTU) |
| BUG#2A client CID supply (nginx BP/BA) | f10a340 (+f8a5c36) | CID supply fixed; nginx transfer completes; runner PATH_CHALLENGE check is flaky (peer first packet) |
| BUG#2B receive credit stall on a gap | 82267b6 | fixed in client; quiche BP/BA still fail = peer (reference clients fail too) |
| A. max_ack_delay advertised 0 vs 25 ms | 080e60b | fixed, in stage4 |
| C. server PTO while amplification-blocked | 3f6db61 | fixed, in stage4 |
| B. STOP_SENDING / RESET_STREAM per stream | e21cc03 | fixed, in stage4 |
| D. peer NEW_CONNECTION_ID / RETIRE + TP 0x0e | 66bcbcd | fixed, in stage4 (unified with client CID issuance) |
| E. specific transport + TLS close codes | 7e795f7 | fixed, in stage4 |
| kwik Pattern B (Finished PTO ~46 s) | e6d6fe8 | fixed: reseed RTT on Initial discard, early Finished retry; L1+C1+A pass 5/5 on st4; quicly L1 A/B 7e795f7 5/5 vs 8444572 5/5 (no regression) |
| F. Stateless Reset detection | b905638 | fixed, on origin/main 597e3be: TP 0x02 + NEW_CONNECTION_ID tokens, constant-time compare, draining |
| G. client Version Negotiation | 3bf37be | fixed, on origin/main 597e3be: abandon on no common version; v1↔v2 switch once |
| AEAD usage limits / auto key update | f108e55 | fixed, on origin/main 597e3be: update with 2^16 headroom; else AEAD_LIMIT_REACHED 0x0f |
| #107 revalidate previous path | 4269d00 | fixed, on origin/main 597e3be: PATH_CHALLENGE on old path; fallback only after a response |
| #106 failed path validation, no fallback | a33c692 | fixed, on origin/main 597e3be: silent discard, ErrPathValidation |
| 0-RTT ticket replay cache | 50c77ff | fixed, on origin/main ef14e94: rejects 0-RTT replays of a used ticket, 1-RTT resume still allowed; residual: cache eviction/restart |
| low MUST validation (0-RTT PATH_CHALLENGE, fixed bit, empty packet, VN long CIDs, server Initial token, empty NEW_TOKEN, MAX_STREAM_DATA, KEY_UPDATE_ERROR) | e91a39a (tip) | fixed, on origin/main ef14e94 |


Short regression with image 8444572 (relands + BUG#1 + BUG#2): the m-quic client against quic-go, quinn and quicly servers passes everything (V2/Z unsupported). The m-quic server against m-quic, quic-go, quinn and quicly clients shows no new failures. The quinn client L1 failure is a known flake that also failed 2/3 at 3f2d754, and quinn V2 is a known artifact.

kwik server vs m-quic client: a bisect (da63d58, 1143e01, 0988f23, 8444572) found the L1/C1 failures pre-existing on main (about 3/4 runs). Two patterns: (A) the same half of a 2-datagram PQ ClientHello is lost every round and kwik never ACKs a partial ClientHello; (B) delayed Initial ACKs inflated the Handshake PTO to ~46 s, so a lost client Finished was retried too late. e6d6fe8 reseeds the RTT when Initial keys are discarded and retries Finished early on duplicate server Handshake CRYPTO. st4 image 7e795f7: kwik L1+C1+A passed 5/5 (VM1×2, VM2×3). Pattern A can still appear when the same half is lost every round.

Short regression of stage6 (e91a39a: 0-RTT replay cache + low MUST validation): m-quic client vs quic-go, quinn, quicly — all pass except quic-go L1 "Expected 50 handshakes. Got: 51" (known runner artifact, client exit 0) and V2 unsupported. m-quic server vs m-quic, quic-go, quinn, quicly — all pass except quinn L1+V2 (known flakes) and quicly Z/U/V2 unsupported. zerortt passed wherever the peer offers it.

Short regression of stage5 (a283556: stateless reset, client VN, AEAD limits, path validation): m-quic client vs quic-go, quinn, quicly — all pass (V2 unsupported). m-quic server vs m-quic, quic-go, quinn, quicly — all pass except quinn V2 (known), one quicly L1 flake, and one m-quic amplificationlimit fail that reran 2/2 (runner had 4500 B Handshake CRYPTO in a truncated server-side pcap; downloads had succeeded). nginx BP/BA transfers complete; the runner PATH_CHALLENGE check remains flaky. kwik L1+C1+A: 1/3 full pass, 2/3 L1 fail / 1/3 C1 fail (pre-existing Pattern A rate).

Short regression of stage4 (7e795f7): m-quic client vs quic-go, quinn, quicly servers — all pass (V2 unsupported by those servers). m-quic server vs m-quic, quic-go, quinn, quicly clients — all pass except quinn V2 (known) and one quicly L1 fail (1 KB file downloaded as 0 bytes; same class as stage2; A/B vs 8444572 running).

### Open m-quic bugs (need Codex), in priority order

1. **BUG#1: client stops probing during the handshake when the server's first flight is lost (RFC 9002 §6.2.2.1, Appendix A.8 `SetLossDetectionTimer`).**
   - Repro: kwik server vs m-quic client, `handshakeloss`. It failed in 1 of 2 runs (VM2 `~/work/qir/fx-cli-kwik-2/kwik_m-quic/handshakeloss`, client port 60444).
   - The ClientHello (1522 B) spans 2 Initials. The server ACKs them (its Initial pn0 ACKs 1 and pn2 ACKs 5), but every ServerHello-bearing Initial is lost, so the client has no Handshake keys.
   - The client then re-sends CRYPTO that was already ACKed: offset 0+1125 twice (pn6 and pn7), then 1125+397 (pn8 at 49.41 s). After that it sends nothing until the idle timeout.
   - Expected behaviour: until the handshake is confirmed or a Handshake packet is ACKed, the client must keep the PTO armed even with no ack-eliciting packets in flight. It should send an Initial probe (PING/CRYPTO) on each PTO.
   - It should also not retransmit CRYPTO ranges that were already ACKed (RFC 9002 §6.2.4 allows only unacknowledged data in probes).
   - Regression test: simnet, client role. Drop every server Initial after the server has ACKed the full ClientHello. Assert that the client keeps sending Initial probes with exponential backoff and completes once a ServerHello gets through.
2. **BUG#2: m-quic client rebind-port and rebind-addr follow-up.**
   - 8444572 adds periodic PINGs during ACK-only stretches (RFC 9000 §13.2.4). f8a5c36 removes the client's `disable_active_migration` transport parameter (RFC 9000 §9, §18.2). All four peers below still failed on f8a5c36 with a NAT rebind every five seconds.
   - **Ground truth (control run, 2026-11-19 ~12:50 PST, no other runner active):** quic-go, quinn and quicly clients fail BP and BA against haproxy, nginx, quiche and go-x-net (24/24 cells; the runner then labels the columns "unsupported"). With stage2 (9e7639f) the m-quic client passed the runner BP+BA cells vs nginx 2/2. On stage4 the download still completed (client exit 0) but the runner flagged nginx's first packet on a new path for lacking PATH_CHALLENGE (a server-scheduling flake). haproxy, quiche and go-x-net remain peer-side failures.
   - **HAProxy (peer limitation).** The server sets its own `disable_active_migration` parameter. Its migration handler drops packets from the rebound address based on that local setting. [Transport parameter initialization](https://github.com/haproxy/haproxy/blob/master/src/quic_tp.c), [migration handler](https://github.com/haproxy/haproxy/blob/master/src/quic_conn.c).
   - **go-x-net (peer limitation).** The server advertises `disable_active_migration` and documents that it does not support address migration. [Package documentation](https://github.com/golang/net/blob/master/quic/doc.go), [transport parameters](https://github.com/golang/net/blob/master/quic/conn.go).
   - **nginx (BUG#2A, client CID supply).** With a limit of two, nginx consumes the lone spare CID on the first rebind and keeps the old path as backup. It has no unused client CID for the second rebind. The client now supplies up to four CIDs within the peer's limit and replenishes the pool when the last spare is used. It requests retirement of older CIDs and keeps routing them until the peer sends RETIRE_CONNECTION_ID. [nginx path selection](https://github.com/nginx/nginx/blob/master/src/event/quic/ngx_event_quic_migration.c), [RFC 9000 §§5.1.1–5.1.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-5.1.1), [§9.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-9.5).
   - With the updated client, nginx completes the BP and BA downloads (client exit 0). The runner may still report failure when nginx's first packet on a rebound path is STREAM without PATH_CHALLENGE.
   - **quiche (BUG#2B, receive window and loss recovery).** On f8a5c36, the first gap starts at stream offset 281,366. Neither server packet carrying those bytes (286 or 361) reaches the client-side capture. The contiguous bytes consumed stay below half the 1 MiB stream window, and the client sends no MAX_STREAM_DATA or MAX_DATA. The client now returns credit for bytes already consumed when the peer reports blocking at the current limit, alongside the normal half-window updates. A 10 MiB regression exercises both updates and completes after the gap is filled. [RFC 9000 §4.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.2).
   - In a fresh quiche BP runner test, the server received both credit updates and advanced to the new stream limit of 1,190,575 bytes. The download still timed out with a gap at offset 141,999. After rebinding, quiche repeatedly probed with two later offsets instead of recovering the earliest gap. This is consistent with quiche tracking loss on the old path separately from ACKs for packets sent on the new path. [quiche loss recovery](https://github.com/cloudflare/quiche/blob/master/quiche/src/recovery/congestion/recovery.rs).
3. **BUG#3: after a Retry, the client sends a burst that re-sends ClientHello CRYPTO ranges already ACKed, and lsquic closes the connection (RFC 9000 §17.2.5.2; RFC 9002 §6.3).**
   - Repro: m-quic client vs lsquic server, `amplificationlimit`. Failed in 2 of 2 runs.
   - After lsquic's Retry, the client sends a burst of about 1 ms (pn8–15) that repeats ClientHello CRYPTO ranges. lsquic replies with CONNECTION_CLOSE INTERNAL_ERROR(1) in Initial.
   - Expected behaviour: after a Retry, the client sends the ClientHello once, in new Initial packets carrying the token. It resets recovery state and does not duplicate the ranges.
   - Probably shares a root cause with BUG#1's spurious CRYPTO retransmission.
   - **Not reproducible on the current base (be08c01, tests only):** in an lsquic loopback test with a delayed Retry, the ClientHello bytes are sent exactly once after the Retry. The regression tests are in quic/retry_test.go. The lsquic `amplificationlimit` interop cell has not been rerun yet.
   - VM1 `~/work/quic` has an uncommitted diff (quic/packet.go, quic/recovery_test.go) from the aborted Codex run34 on this issue. It was left untouched.
   - Related, lower confidence: lsquic L1/C1 (lsquic silent after a lost Retry). Compare it with a passing client. m-quic's 2-Initial ClientHello (PQ key share) is the main difference from other clients.
4. **BUG#4: the server's PTO probes re-send CRYPTO data the peer already ACKed, ahead of the missing data (RFC 9002 §6.2.4).**
   - Repro: quic-go client vs m-quic server, `handshakeloss`/`handshakecorruption`. Fails in about 3% of cells on main and about 12% with 65731bd.
   - The client ACKs the Initial carrying ServerHello CRYPTO offset 0..1125. Each server probe still repeats offset 0 in the first datagram. The missing tail (offset 1125+ plus the Handshake flight) goes in the 2nd datagram, and when that keeps being lost the quic-go client's 10 s handshake timer fires.
   - Fix: build probes from unacknowledged CRYPTO ranges only, missing data first. This is the server-side twin of BUG#1/#3's spurious CRYPTO retransmission and probably the same retransmission-bookkeeping code.
   - Then reland 908a61d and 65731bd (see below).
5. **BUG#5 (candidate): 1-RTT PTO probes carry only PING+PADDING and don't retransmit unacknowledged STREAM data (RFC 9002 §6.2.4: probes should carry new or previously sent data when available).**
   - Repro: quic-go client vs m-quic server, `handshakeloss`, A/B with 1143e01 (VM1 r3, conn 4). The handshake completed at 8.95 s, then the server's 1-RTT response (a 1069 B STREAM frame) was lost.
   - The server's 1-RTT PTO probe at 12.93 s was PING+PADDING only. The data was not retransmitted until 23.30 s, after the quic-go client had already given up ("no recent network activity").
   - **Fixed in 310fc6b** (on stage4): PTO probes carry the oldest eligible unacked STREAM data; recovery probes have priority over PMTU. Fail-before/pass-after tests in quic/pto_stream_test.go and internal/simtest/impairment_test.go.
6. **Feature, not a bug: client migration to the server's preferred_address (RFC 9000 §9.6) is unimplemented.** CM fails vs ngtcp2, picoquic, lsquic, neqo, s2n-quic and rama. Estimated at 2–4 days.

### M reruns (daemon default-ulimits nofile=1048576, both VMs)
- PASS: ngtcp2 server (2/2), mvfst client (2/2), quiche client (2/2).
- Regression M also passes against:
  - quic-go, quinn, quicly, mvfst, msquic and lsquic servers;
  - quic-go, quinn, quicly, ngtcp2 and picoquic clients.
- xquic client M still fails (peer STREAMS_BLOCKED, known). The ngtcp2, mvfst and quiche M rows above are now **PASS** (they were env).

### Held-back commits and bisect

Regression check: quic-go client vs m-quic server, `handshakeloss` + `handshakecorruption` (L1+C1 cells), interleaved runs on both VMs.

| Build | Commits on 08ae927 | Failed cells |
|---|---|---|
| 3f2d754 (code = main 08ae927) | none | 2/40 (this batch); 3/92 overall |
| fe1d255 | 0c673e1 | 2/40 (2 C1) |
| 356c98e | 65731bd | 4/40 (4 L1) |
| 89c11fe | 65731bd 0c673e1 58affca 60e5e2b | 3/28 |
| 60e5e2b | all five, incl. 908a61d | 6/40 |

Every build that contains 65731bd fails 13/108 (12%). Builds without it fail 5/132 (4%), which matches main.

- **65731bd** (negotiate v2 before the HelloRetryRequest) raises the quic-go L1 failure rate. It is held on the side branch `side/65731bd-v2-hrr`.
- **908a61d** (complete flights across PTO probes) was not tested in isolation and is held on `side/908a61d-pto-flights` (that branch stacks it on all five fixes).
- Both failures share BUG#4's mechanism: the server's handshake retransmissions lead with CRYPTO data the client already ACKed. Fix BUG#4 first, then reland both commits and rerun this check.
- Update: after BUG#4 (da63d58) both commits were relanded as 6696bf6 and 1143e01. The rerun of this check (20 runs per VM, 40 cells per build) failed 2/40 on 1143e01 and 1/40 on main 37e227f. That is no regression. One of the 1143e01 failures is BUG#5.
- Other regression cells with the fixes image are unchanged vs verify6 (client vs quic-go/quinn/quicly servers; server vs m-quic/quicly/quinn clients), apart from known artifacts (quic-go server 51 handshakes; quinn C1/V2).

## HTTP/3 official runner results at 8716409 (2026-11-21)

Image `m-quic:rel-8716409` (also tagged `m-quic:local`). VM1 (client) finished at 11:36:55 PST and VM2 (server) at 11:38:46 PST (America/Los_Angeles, UTC-8).

m-quic offers `h3` alongside `hq-interop`. The official runner's `http3` testcase selects `h3`. HTTP/3 (RFC 9114) uses stateless QPACK (RFC 9204), with `SETTINGS_QPACK_MAX_TABLE_CAPACITY` and `SETTINGS_QPACK_BLOCKED_STREAMS` both set to 0. Field sections use Required Insert Count 0, static-table references, and raw literals. Huffman is decode-only. The QPACK encoder and decoder streams carry only their type bytes, and the peer may omit them. Dynamic-table references are rejected with `QPACK_DECOMPRESSION_FAILED` (`0x200`). Push, CONNECT, priority, datagrams, and HTTP/3 0-RTT are out of scope.

| Client → server | Result |
| --- | --- |
| m-quic → m-quic | pass |
| m-quic → quic-go | pass |
| m-quic → quinn | pass |
| m-quic → quicly | peer unsupported |
| m-quic → neqo | pass |
| m-quic → ngtcp2 | pass |
| m-quic → aioquic | pass |
| quic-go → m-quic | pass |
| quinn → m-quic | pass |
| quicly → m-quic | peer unsupported |
| neqo → m-quic | pass |
| ngtcp2 → m-quic | pass |
| aioquic → m-quic | pass |

The quicly interop image does not run `http3`. The runner marked both directions unsupported and created no log directory for either cell.

Short core regression (same as stage6): `handshake`, `transfer`, `multiplexing`, `retry`, `resumption`, `zerortt`, `blackhole`, `keyupdate`, `amplificationlimit`, `handshakeloss`, `transferloss`, `handshakecorruption`, `transfercorruption`, `v2`, `rebind-port`, `rebind-addr`.

- m-quic client vs quic-go, quinn, and quicly: all supported cells passed. V2 was unsupported on all three peers, and Z was unsupported vs quicly.
- m-quic server vs m-quic: all cells passed, including V2.
- m-quic server vs quic-go: all supported cells passed. V2 was unsupported.
- m-quic server vs quicly: all supported cells passed. Z, U, and V2 were unsupported.
- m-quic server vs quinn: all supported cells passed except C1 and V2. In V2, the Quinn client omitted `version_information`, the server stayed on v1, and the runner reported `Wrong version in server Initial. Expected 0x6b3343cf, got {'0x1'}`. In C1, the Quinn client timed out (`connection lost`) on one of 50 files under 30% handshake corruption (`upbeat-extreme-bag`, 0 bytes downloaded). A one-cell `handshakecorruption` rerun on the same image passed. Both results match the previously recorded Quinn C1/V2 artifacts.

Logs are on the VMs and under `/workspace/quic-logs/h3-8716409/`: `h3-8716409-h3-cli.json` and `h3-8716409-reg-cli.json` (VM1), `h3-8716409-h3-srv.json` and `h3-8716409-reg-srv.json` (VM2), and `h3-8716409-c1rerun.json` (C1 rerun).

Box verification at `8716409` passed: gofmt, `go vet ./...`, `go test ./...`, `go test -race ./quic ./udp ./hq ./h3`, allocation tests, and uncached `go test -count=1 ./quic ./udp ./h3 ./hq ./internal/simtest`.

## Pass-2 MUST fixes at e6bb680 (2026-11-21)

Image `m-quic:rel-e6bb680`. VM1 (client) finished at 22:54:56 PST and VM2 (server) at 22:57:04 PST (America/Los_Angeles, UTC-8).

Three commits on `a1c2b35`:

- `cac28ea` parses and honors peer `disable_active_migration`. A non-zero length triggers `TRANSPORT_PARAMETER_ERROR`. The UDP client refuses a local-socket change when the peer sets the transport parameter, and passive NAT rebinding still works. A received `preferred_address` triggers `TRANSPORT_PARAMETER_ERROR` if it contains a zero-length CID, has truncated or leftover encoding, or is sent by a server that used a zero-length handshake CID. m-quic servers still do not send `preferred_address`.
- `1731df2` uses a distinct unused DCID for previous-path probes and skips the extra probe if no spare is available.
- `e6bb680` closes QUIC v1 Version Information parse failures with `TRANSPORT_PARAMETER_ERROR` and retains `VERSION_NEGOTIATION_ERROR` for non-parse negotiation failures.

Preferred-address connection migration is still unimplemented.

Official runner `http3` results matched `8716409` for the cells run. m-quic → quic-go, m-quic → quinn, quic-go → m-quic, quinn → m-quic, and m-quic → m-quic passed. Both quicly directions were marked peer unsupported because the image does not run `http3`.

Short core regression (same cells as stage6 and `8716409`, including `v2`, `rebind-port`, and `rebind-addr`):

- m-quic client vs quic-go, quinn, and quicly: all supported cells passed, including BP and BA. V2 was unsupported on all three peers, and Z was unsupported vs quicly. No failures.
- m-quic server vs m-quic: all cells passed, including V2, BP, and BA.
- m-quic server vs quic-go: all supported cells passed, including BP and BA. V2 was unsupported.
- m-quic server vs quicly: all supported cells passed, including BP and BA. Z, U, and V2 were unsupported.
- m-quic server vs quinn: all supported cells passed, including C1, BP, and BA, except V2 (known Quinn-image artifact: `Wrong version in server Initial. Expected 0x6b3343cf, got {'0x1'}`).

No new regressions versus `8716409`. Logs are on the VMs and under `/workspace/quic-logs/p2-e6bb680/`.

Box verification at `e6bb680` passed: gofmt, `go vet ./...`, `go test ./...`, `go test -race ./quic ./udp ./hq ./h3 ./internal/simtest`, allocation tests (0 established send/receive allocs), and uncached `go test -count=1 ./quic ./udp ./h3 ./internal/simtest`.

## HTTP/3 datagrams at 5442b43 (2026-11-21)

Image `m-quic:rel-5442b43`. VM1 (client) finished at 23:40:51 PST and VM2 (server) at 23:42:37 PST (America/Los_Angeles, UTC-8).

Two commits on `3e7e700`.

- `5ec46ca` adds QUIC DATAGRAM frames (RFC 9221), with transport parameter `max_datagram_frame_size` (`0x20`) and frame types `0x30` and `0x31`. The frames are ack-eliciting and count toward congestion control without retransmission. Receiving a frame without negotiation or above the negotiated limit triggers `PROTOCOL_VIOLATION`.
- `5442b43` adds HTTP Datagrams (RFC 9297), with `SETTINGS_H3_DATAGRAM` (`0x33`) set to 1, quarter-stream-ID framing, `H3_DATAGRAM_ERROR` (`0x33`), and send/receive APIs on request streams. The private `DATAGRAM` method opts a request into opaque unreliable messages in both directions. The responder sends 200 and keeps its send side open until the client finishes. Plain GET has no datagram semantics. A datagram associated with an open GET causes that stream to be aborted with `H3_DATAGRAM_ERROR`, and the connection can continue. Capsule Protocol, CONNECT, and 0-RTT HTTP datagrams are out of scope. `udp` sets `MaxDatagramFrameSize=65535` when the `h3` ALPN is offered and the config leaves the limit unset.

Official runner `http3` results matched `8716409` and `e6bb680`. m-quic → quic-go, m-quic → quinn, quic-go → m-quic, quinn → m-quic, and m-quic → m-quic passed. Both quicly directions were marked peer unsupported because the image does not run `http3`.

The short core regression covered the same cells as the `e6bb680` pass-2 run, including `v2`, `rebind-port`, and `rebind-addr`.

- For m-quic client vs quic-go, quinn, and quicly, all supported cells passed, including BP and BA. V2 was unsupported on all three peers, and Z was unsupported vs quicly. No failures.
- For m-quic server vs m-quic, all cells passed, including V2, BP, and BA.
- For m-quic server vs quic-go, all supported cells passed, including BP and BA. V2 was unsupported.
- For m-quic server vs quicly, all supported cells passed, including BP and BA. Z, U, and V2 were unsupported.
- For m-quic server vs quinn, all supported cells passed, including C1, BP, and BA, except V2 (known Quinn-image artifact, `Wrong version in server Initial. Expected 0x6b3343cf, got {'0x1'}`).

No new regressions versus `e6bb680`. Logs are on the VMs and under `/workspace/quic-logs/dgram-5442b43/`.

Box verification at `5442b43` passed gofmt, `go vet ./...`, uncached `go test -count=1 ./quic ./udp ./h3 ./internal/simtest`, `go test -race ./quic ./udp ./h3 ./internal/simtest`, allocation tests (0 established STREAM send/receive allocs), and `go test -count=10 -run 'TestHTTP3ServeOneClose|TestQuicGoStreamResets' ./udp`.

A manual loopback cross-test against quic-go v0.65.0 HTTP Datagrams (`EnableDatagrams`, method `DATAGRAM`, `SETTINGS_H3_DATAGRAM`, 200, payload echo) passed in both directions. m-quic server vs quic-go client took 0.03s, and quic-go server vs m-quic client took 0.20s. The throwaway test was not committed. The log is at `/workspace/quic-logs/dgram-xcheck-quicgo.txt`.

## Safari / Apple clients

- h3web persists the stateless reset key alongside persistent TLS ticket keys.
  An endpoint with the same key can reset a stale connection immediately on
  its next eligible 1-RTT packet. The close log records ALPN, handshake status,
  resumption, 0-RTT acceptance, request count, and termination cause.
- HTTP/3 tests cover unknown and GREASE frames, unidirectional streams and
  SETTINGS, both PRIORITY_UPDATE types, and the `priority` header. Extended
  CONNECT and legacy DATAGRAM setting IDs are tolerated. HTTP Datagram
  negotiation uses `SETTINGS_H3_DATAGRAM` (0x33), with the transport capability
  check applied to the peer that advertises it. Zero-capacity QPACK accepts
  Set Dynamic Table Capacity 0 and ignores Section Acknowledgment and Stream
  Cancellation. Insert Count Increment remains an error.
- The server queues SETTINGS and QPACK streams with its 1-RTT write keys
  after its Finished. The first-flight tests cover both full and resumed TLS.
  Early request handling retains its existing 0-RTT policy. A ticket encrypted
  with an unknown key triggers a full handshake and 1-RTT request replay.
  Resumption with no 0-RTT offer also serves requests.
- QUIC tests cover fragmented X25519MLKEM768 ClientHello, coalesced Initial
  and 0-RTT, client CID lengths 0–20, unknown and GREASE transport parameters
  (including `grease_quic_bit`, `min_ack_delay`, and `version_information`
  with v2 disabled), client key update, passive rebinding with
  `disable_active_migration`, PATH_CHALLENGE, padded PING, and the peer UDP
  payload and validated PLPMTU limits. Only discovery probes can exceed the
  current PLPMTU. The zero-length CID works for alternate-path probes.
- A local packetization measurement on 2026-12-02 used the four certificates
  in the quic.marcopolo.io ECDSA chain (3,383 DER bytes total) and a
  same-curve test signer. A single 1,200-byte X25519 Initial allowed 3,557
  server bytes before the 3,600-byte amplification limit. A client ACK
  flight was needed before the server sent the remaining 1,626 bytes,
  including the HTTP/3 streams. Two padded Initials carrying the
  X25519MLKEM768 ClientHello raised the budget to 7,200 bytes, which fit
  the measured 6,372-byte server flight including SETTINGS.
- Verification used in-memory and loopback peers. Live Safari via iCloud
  Private Relay remains unverified.

## Known failures

### verify6 at `3f2d754`

The Go build, vet, tests, race tests, allocation tests, and 20 runs of `simtest` passed. `interop/run-local.sh` passed all supported cells with quic-go v0.65.0, Quinn 0.11.4, and quicly `e3aa7e94`.

The quic-interop-runner matrix paired the m-quic server with m-quic, quic-go, Quinn, and quicly on VM2, and the m-quic client with quic-go, Quinn, and quicly on VM1. CM was unsupported (`?`) in every pairing. The runner reported four failed cells and passed every other supported cell.

- **PEER · Quinn client → m-quic, V2.** The runner reports a failure because the Quinn interop image lacks v2 support.
- **PEER · Quinn client → m-quic, L1.** The coalesced client Finished and 1-RTT STREAM request were lost (`srv-3f2d754` / `slc-3f2d754-1`, port 35137). Quinn retransmitted Finished and confirmed the handshake. Its 1-RTT PTO probes (packets 5–10 at 8.1, 15.0, and 28.9 s) carried only `NEW_CONNECTION_ID`, leaving the request unrecovered as the PTO backed off exponentially. Quinn's packets 1–4 were ACK-only, so m-quic sent no standalone ACK to trigger packet-threshold loss detection for packet 0. A possible m-quic mitigation is to carry ACK ranges for received ACK-only 1-RTT packets on PING or PMTU probes, as `4dd452b` and `5052eda` do in Handshake and Initial. [RFC 9000 §13.2.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2.1)
- **PEER · m-quic → Quinn server, C1.** Every Initial carrying ServerHello was corrupted (coalesced packet 1 and packets 4 and 6 in `cli-3f2d754/quinn_m-quic`, port 40893). After about 41.3 s, Quinn sent only Handshake PTO probes, which the client could not decrypt. Quinn stopped sending Initial ACKs and retransmitting ServerHello even though m-quic's Initial retransmissions carried ACK ranges (`5052eda`).
- **PEER / RUNNER · m-quic → quic-go server, C1.** The runner reported `Expected 50 handshakes. Got: 51` (`cli-3f2d754/quic-go_m-quic`, port 49842). quic-go sent only ACK-only Initials under SCID `ad66d2ea`. About 7 s later, a retransmitted ClientHello with the same client DCID `2e9ef230ddbc5f63` created a second server connection under SCID `fea067b6`. The client completed on the second connection. The runner counts distinct server Initial SCIDs, so it counted both.

The three L1/C1 reruns per peer pairing are recorded in `~/work/logs/verify6-3f2d754-vm2.txt` (server) and `~/work/logs/verify6-3f2d754-vm1.txt` (client).

| Client → server | L1 pass / fail | C1 pass / fail |
| --- | --- | --- |
| quic-go → m-quic | 2 / 1 | 3 / 0 |
| Quinn → m-quic | 1 / 2 | 3 / 0 |
| quicly → m-quic | 3 / 0 | 3 / 0 |
| m-quic → quic-go | 3 / 0 | 3 / 0 |
| m-quic → Quinn | 3 / 0 | 1 / 2 |
| m-quic → quicly | 3 / 0 | 3 / 0 |

The quic-go client L1 miss in VM2 run 3 was a loss timeout (`slc-3f2d754-3`, port 46127). The simulator dropped all three retransmissions of the last two missing ServerHello bytes. quic-go timed out on connection 44 and exited, and the runner reported `Expected 50 handshakes. Got: 44`.

### Handshake loss and corruption verification history

- Earlier Quinn client C1 runs exposed two m-quic recovery gaps. `7b35c46` repeats unconfirmed ACK ranges on outgoing packets so loss feedback can survive dropped standalone ACKs. `152d7ea` buffers up to four Handshake or 1-RTT packets until their read keys are available, covering 1-RTT requests that arrive before a delayed Finished. Earlier C1 runs also hit peer-side Quinn Initial/Finished PTO backoff beyond the idle timeout. [RFC 9000 §13.2.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2.4) · [RFC 9001 §5.7](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.7)
- The Quinn and quicly clients each completed 49 of 50 L1 connections at `c7a89fd` and passed L1 and C1 at `8a9accf`. `733b451` fixed the quicly stall by probing both Initial and Handshake when both have outstanding or queued data. `4dd452b` fixed the Quinn stall by carrying ACK-only ranges on Handshake probes, exposing a lost client Finished before Quinn's backed-off PTO. Captures and analysis are in `~/work/qir/srv-c7a89fd/` and `~/work/logs/l1-analysis.md`. [RFC 9002 §6.2.4](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2.4)
- With quic-go as client at `8a9accf`, the runner completed 7 of 50 L1 and 18 of 50 C1 handshakes. `e696391` fixed the fragmented X25519MLKEM768 ServerHello regression by prioritizing missing Initial CRYPTO across both PTO datagrams and coalescing Handshake CRYPTO where it fits. The three-run comparison is in `~/work/logs/qgl1.txt`.
- With quic-go as server at `8a9accf`, lost ServerHello retransmissions left quic-go probing in Handshake and sending standalone Initial ACKs. `5052eda` added ACK-only ranges to m-quic's Initial probes, giving quic-go the feedback needed to detect the losses.

## Run locally

Use Linux with Go, Bash, Python 3, OpenSSL, iproute2 (`ss`), GNU coreutils and ripgrep. The runner expects the following binaries under `INTEROP_PEERS`, which defaults to `/workspace/interop-peers`.

- `quicly/build/cli`. Apply [the quicly patch](interop/patches/quicly-chacha-local.patch) at the quicly checkout root and rebuild `cli` with `cmake --build quicly/build --target cli`. The patch lets QUIC Initial protection select AES independently of the ChaCha20-only TLS offer.
- `quinn-interop/quinn-interop/target/release/{client,server}`. Apply [the Quinn patch](interop/patches/quinn-interop-local.patch) at the peer checkout root, then run `cargo build --release` in `quinn-interop/quinn-interop`. The patch adds local paths and listen-address overrides, enables rustls diagnostic logging, supports opt-in peer-close checks, and leaves the priming file on the first connection. Quinn 0.11.4 and quinn-proto 0.11.7 come from Cargo's registry and identify the same source commit in their crate metadata.
- The runner builds the project commands and the quic-go fixture. It copies the pinned quic-go module into the scratch directory and adds a direct-v2 Version Information writer for the fixture build. The published quic-go pin supplies v2 packet support. The fixture addition supplies the TLS parameter required for our endpoint to accept v2. The module cache and the repository's module files stay untouched.

```sh
interop/run-local.sh
INTEROP_PAIR=quinn:ours INTEROP_CASE=zerortt interop/run-local.sh
```

Run from a clean checkout to associate the result with its reported commit. The temporary directory printed on the first line holds certificates, random inputs, downloads, and per-case logs. A supported test fails on an unexpected process exit, timeout, differing file bytes, or missing required evidence. The local HTTP/3 case runs between m-quic endpoints. The pinned local peer fixtures use HQ, so their HTTP/3 cells are marked `peer unsupported`. The pinned Quinn and quicly builds also lack RFC 9369 v2 support.

## Evidence and workloads

The in-memory packet simulator compared SHA-256 digests of sparse files of 52,428,800 and 1,073,741,824 bytes. Run `go test -count=1 -run TestSparseFileTransfer -v ./internal/sim` for the 50 MiB case and set `MQUIC_LARGE_TRANSFER=1` for the 1 GiB case. The default CLI configuration also downloaded both sizes over IPv4 loopback and passed byte-for-byte comparison. The local interop script passed all 73 applicable cells at the tested revision.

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

## Historical DPLPMTUD verification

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

## Historical official runner trace triage (2026-11-18)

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
