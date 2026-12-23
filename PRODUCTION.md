# Production readiness

Findings from the review of 2026-12-23, on `130f4ca` plus the uncommitted
working tree. Line numbers are from that state and will drift. Tick an item
once its fix and a regression test are in.

Baseline that day: all tests pass, clippy is clean, h2spec strict 147/147. No
memory-safety problem found by reading the `unsafe` code; Miri and the fuzzers
were not run.

Items 1 to 8 were reproduced over real sockets with the default `Limits`.

**Left** of the eight: none.

## Breaks normal traffic

- [x] **1. Small gRPC messages in bulk fail the call**
  - Where: `src/grpc/input.rs:113`, `QUEUE_LIMIT` (256)
  - Problem: more than 256 messages decoded from one socket read fail the call
    with `RESOURCE_EXHAUSTED`. The handler cannot run during the decode, so its
    speed does not matter. Client and server both.
  - Seen: 5,000 messages of about 40 bytes; the call failed after 256.
  - Done when: both directions deliver all 5,000, and memory stays bounded
    against a handler that does not read.
  - Fixed: past 256 the bytes wait unparsed and uncredited, so one stream
    window bounds them. `GrpcError::TooManyMessages` is kept but no longer
    returned.

- [x] **2. Quiet bidirectional and client-streaming calls are reset**
  - Where: `src/server/stream/mod.rs:146`, `body_is_starving`
  - Problem: `body_min_rate` (256 B/s) applies to gRPC streams, which may be
    quiet for as long as they like.
  - Seen: an echo call with one 40-byte message every 2 s was reset at 6 s.
  - Done when: that call stays open, and a slow plain HTTP upload is still reset.
  - Fixed: a gRPC peer is judged only while a message it began is unfinished
    (`src/server/stream/pace.rs`).

- [x] **3. A long server stream can kill its connection**
  - Where: `src/server/connection/protocol/mod.rs:521`, `count_frame`
  - Problem: only inbound HEADERS or DATA clear `CONTROL_FRAME_BURST`
    (10,000). A client that pings as it receives never clears it.
  - Seen: a peer sending one WINDOW_UPDATE and one PING per small message got
    `ENHANCE_YOUR_CALM` after 5,057 messages. This imitates grpc-go's bandwidth
    estimator from memory; not checked against grpc-go itself.
  - Done when: such a stream outlives the budget, and `ping_flood` in
    `tests/cve.rs` still passes.
  - Fixed: each DATA frame sent allows the peer a WINDOW_UPDATE and a PING,
    unless its credit cut the frame short. 1,000 control frames are also
    forgiven every 5 s, for keepalives on streams that last for days. The same
    peer got 249,842 messages in 50 s.

- [x] **4. Cancelling 101 streams closes the connection**
  - Where: `src/server/connection/protocol/mod.rs:577`, `FAULT_LIMIT` (100)
  - Problem: the budget grows only with completed streams, and watch-style
    calls always end in a cancel.
  - Seen: 101 watches opened, read once and cancelled; an unrelated call on
    the same connection died with them.
  - Done when: cancelling streams that were really served does not add up to a
    closed connection, and the Rapid Reset tests still pass.
  - Fixed: cancelling a stream whose response has begun is no longer a fault,
    and 10 faults are forgiven every 5 s.

- [x] **5. The client can stop reading while it uploads**
  - Where: `src/client/connection/mod.rs:287`, `next_event`
  - Problem: it flushes before it reads, so writers that keep refilling the
    output starve the reads. The server's `next_event` already reads first.
  - Seen: four uploads to a peer with large windows reading 4 MB/s. The peer
    answered the PING; the client still gave up at 40 s with "the peer did not
    answer a keepalive PING".
  - Done when: a GET beside those uploads is answered promptly and the
    connection survives.
  - Fixed: the loop reads first and flushes after each read, as the server's
    does. The same GET is answered in 0.9 s, with the connection still up at
    55 s.

- [x] **6. `unary` hides the server's real status**
  - Where: `src/grpc/client.rs:116`
  - Problem: the `?` on the write returns before the status is read. A request
    rejected early reads as `UNAVAILABLE`, which callers often retry.
  - Seen: `PERMISSION_DENIED` came back for an empty request, `UNAVAILABLE`
    for a 3 MiB one.
  - Done when: both return `PERMISSION_DENIED`.
  - Fixed: a failed write no longer ends the call; the response is read either
    way. A reset with ENHANCE_YOUR_CALM now reads as `RESOURCE_EXHAUSTED`
    rather than `UNAVAILABLE`, for streaming calls too.

## Resource exhaustion

- [x] **7. One connection can hold about 256 MB**
  - Where: `src/server/stream/mod.rs:140`; `MESSAGE_LIMIT` in
    `src/grpc/input.rs:44`
  - Problem: the rate is averaged from the stream's opening, so a fast burst
    buys time to stall, contrary to the comment. `output_is_starving` averages
    the same way. There is no cap on connections or on total memory.
  - Seen: 64 messages of 4 MB, each one byte short, took RSS from 9 to 267 MB
    and held it for the 25 s measured, on PINGs alone. By the formula, about
    4.5 hours.
  - Done when: a stalled stream is reset soon after it stalls, however fast it
    began, and what a connection holds has a cap.
  - Fixed: `Limits::max_buffered_bytes` (64 MiB) caps what a connection has
    received and no handler has taken; the stream going past it is reset. A
    burst buys 30 s of stall at most. The same attack now peaks at 79 MB and
    is reset after 35 s.
  - Decided: no cap on the number of connections. Total memory is still
    connections x `max_buffered_bytes`, for a proxy or the OS to bound.
  - Left as it was: `output_is_starving` still averages. Capping it would cut
    honest downloads that pause, and output is bounded apart.

- [x] **8. Slow downloads are cut**
  - Where: `src/server/connection/mod.rs:58`, `FLUSH_TIMEOUT` (5 s); the
    client had its own in `src/client/mod.rs:85`
  - Problem: a known trade-off, about 52 KB/s at least, but a constant.
  - Seen: a peer steadily reading 40 KB/s was cut after 5 s.
  - Done when: it is in `Limits`, or judged on progress rather than on the
    whole write.
  - Fixed, client and server: `src/shared/connection/flush.rs` looks every 5 s
    at how many bytes the peer has acknowledged (`TCP_INFO`), and gives up
    once it falls 20 s behind 4 KB/s. A closing or draining connection does
    not wait for that.
  - Limits of it: a slow link needs 4 KB/s, but an application that reads
    slowly needs about 8 KB/s, since its kernel acknowledges in lumps of
    136 KB. A peer that stops is now held 20 to 30 s rather than 5. During
    one long flush the peer's PINGs wait for it to end.

## Gaps

Found by reading the code, not reproduced.

- [ ] **Compression:** the README claims gzip and deflate, but compressed
  messages are refused, and the public `TryFrom<CompressedGrpcFrame>` panics
  (`src/grpc/frame.rs:149`).
- [ ] **Host:** a server handler cannot read `:authority`, so no virtual
  hosting.
- [ ] **Client errors:** reset codes and "not processed" GOAWAYs are only text
  (`src/client/stream.rs:29`, `src/client/shared.rs:225`), so a caller cannot
  tell what is safe to retry.
- [ ] **gRPC deadlines:** the client's `Call` has no deadline option.
- [ ] **gRPC trailers:** the client exposes nothing of them but the status.
- [x] **Message size:** the 4 MB limit cannot be changed. Now
  `Limits::max_message_size` on the server; the client's is still fixed.
- [ ] **Observability:** connection failures and TLS handshake errors are
  dropped with no log or hook.

## Performance of the fixes

One server core, h2load, median of four interleaved 2 s runs, CPU per request
against the code before any fix, all eight in: small GET +2.6%, 16 KiB response
-0.3%, 64 KiB upload +0.2%. The runs themselves spread by 2 to 15%. gRPC and the client were
not measured.
