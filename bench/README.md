# Benchmarks

`bench/bench.py` compares Caph with nginx, HAProxy, Pingora, rpxy and
Caddy as reverse proxies in front of the same origin, and reports what each
costs in CPU and memory next to how fast it is.

```sh
bench/bench.py                                   # every proxy, every scenario (~25 min)
bench/bench.py caph nginx caph nginx     # a subset, interleaved (A/B/A/B)
bench/bench.py --scenarios h1,idle caph      # some scenarios
DURATION=20 SWEEP=64,256 IDLE=50000 bench/bench.py   # longer runs, other sizes
bench/pingora/build.sh                           # once, before Pingora can run
CAPH_BASE=/path/to/old/caph bench/bench.py --scenarios h1 caph-base caph caph-base caph
                                                 # A/B two builds (e.g. two commits), interleaved
```

## Warmed instruction controls

```sh
python3 bench/h1_instructions.py --batch 1 /path/to/caph  # one request, wait for its full response
python3 bench/h1_instructions.py /path/to/caph            # unchanged default: batches of 32
```

Both modes warm 512 requests, zero Callgrind counters, then measure 4096 requests
on the same open socket. Each response must have status 200 and the expected
length and body. Raw profiles and binary hashes are saved under
`bench/results/round3-evidence/instructions/`; JSON records include the batch size.
Compare alternating pairs, not two single runs. Executed instructions are not
native throughput or tail latency.

## Method

- **Same environment for everyone.** Every proxy runs in Docker with host
  networking (no NAT), `--cpuset-cpus 4-7` (four physical cores, siblings
  idle) and `nofile` 1048576. nginx and HAProxy use their Debian (glibc)
  images, Caddy its official image, rpxy its image's binary started directly
  (the image's script would force `RUST_LOG=info`), and Caph and Pingora
  are mounted binaries in `debian:bookworm-slim`. The origin (nginx, cores
  0-3 and siblings) and the load generator (oha, cores 8-15 and siblings)
  never share the proxy's cores.
- **Tuned the way a careful operator would**, with each proxy's documented
  options (`bench/conf/`): access logs off, upstream keep-alive on, worker
  and connection limits sized to the tests, HAProxy's `option splice-auto`,
  nginx buffering large responses in memory only, Pingora on rustls with
  aws-lc-rs (the same TLS stack as Caph) and a keep-alive pool like
  nginx's.
- **Costs come from the kernel, the same way for all.** CPU is the proxy
  container's cgroup `cpu.stat` (every thread and worker process, user and
  system time), divided by successful requests. Memory is `memory.current`
  sampled every 50 ms during each run (peak) and `memory.stat` anon (heap)
  at its end.
- **Only 2xx counts.** Any other status, and any connection error, is an
  error (rpxy #551: a benchmark tool reported success on 502s).
- **Logs are checked, not assumed.** The lines each proxy printed while under
  load are counted in the summary, so one logging per request shows up.

### Scenarios

| scenario | what | load |
| --- | --- | --- |
| `h1` | plaintext HTTP/1.1, 12-byte response | closed loop at 64, 256 and 1024 connections, then open loop at a fixed 40k req/s with latency correction (the only honest tail latency) |
| `tls` | HTTPS, HTTP/1.1 keep-alive | 256 connections |
| `h2` | HTTPS, HTTP/2 | 16 connections x 16 streams |
| `handshake` | a new TLS connection per request | 64 at a time (session resumption allowed, as browsers do) |
| `big` | a 100 MiB file through the proxy | 8 at a time; the load tool alone reads 19.6 GiB/s from the origin |
| `idle` | memory per idle keep-alive connection | 10,000 connections that made one request each, plain and TLS |

### Where to trust the numbers

This is a desktop (Threadripper 2950X) with a browser and editors running, so
throughput varies by a few percent between identical runs and tail latency
(p99, p99.9) by far more. Interleave repeats and compare within one run.
Credible p99 figures need a dedicated remote host with a second machine as the load
generator.

## Results

See local `bench/results/<date>/summary.md` after running `bench/bench.py` for full raw tables.

### 2026-09-30, ARM staging: admission, allocator reclaim and allocations

The ARM follow-up run (`results/20260930-arm-improvements`) separates
connection-cap protection from capacity tests. A repeated 2,048-connection TLS
burst retained 42 MiB with the old binary and fell to 11 MiB after idle with the
new reclaim task. Common forwarding fields now allocate nothing; repeated
proxy CPU measurements did not establish a clear speed improvement.

### 2026-09-29 20:50, desktop, 4 cores per proxy (after gRPC, WebSockets over h2/h3, cache, live upgrade)

Caph and nginx ran twice, interleaved; ranges show both runs. Every proxy answered only 2xx.

| | Caph | nginx | HAProxy | rpxy | Pingora | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1, 64 conns: req/s | 156k | **157-161k** | 145k | 98k | 71k | 39k |
| &nbsp;&nbsp;CPU per request | 17.3-17.4 µs | **17.0-17.3 µs** | 19.3 µs | 28.9 µs | 43.2 µs | 87.4 µs |
| HTTP/1.1, 256 conns: req/s | **150-152k** | 145-149k | 144k | 91k | 59k | 29k |
| HTTP/1.1, 1024 conns: req/s | 122-124k | **122-126k** | 117k | 72k | 52k | 20k |
| HTTPS keep-alive: req/s | **126-128k** | 90-92k | 103k | 41k | 53k | 28k |
| &nbsp;&nbsp;CPU per request | **22.1-22.4 µs** | 32.4-32.7 µs | 29.1 µs | 72.9 µs | 60.2 µs | 123 µs |
| HTTP/2: req/s | **211-219k** | 155-159k | 142k | 104k | 85k | 23k |
| &nbsp;&nbsp;CPU per request | **14.3-14.8 µs** | 18.9-19.4 µs | 21.5 µs | 31.2 µs | 38.9 µs | 150 µs |
| New TLS connections/s | **15.1-15.2k** | 7.5-7.8k | 7.4k | 14.5k | 12.5k | 7.1k |
| 100 MiB file: MiB/s | **15.8-16.8k** | 2.1-2.3k | 14.3k | 4.6k | 4.0k | 3.9k |
| &nbsp;&nbsp;CPU per GiB | **108-110 ms** | 1,295-1,416 ms | 167 ms | 777 ms | 871 ms | 820 ms |
| Idle process memory | **4.2-5.7 MiB** | 33 MiB | 49 MiB | 31 MiB | 11 MiB | 52 MiB |
| Memory per idle TLS connection | **15.2 KiB** | 32.2 KiB | 32.0 KiB | 16.1 KiB | 51.5 KiB | 18.7 KiB |
| Memory per idle plain connection | 6.5-6.9 KiB | **3.9 KiB** | 4.0 KiB | 26.1 KiB | 44.9 KiB | 24.9 KiB |
| Peak memory, HTTPS keep-alive | **32-39 MiB** | 55 MiB | 73 MiB | 144 MiB | 132 MiB | 104 MiB |

Plain HTTP/1.1 is a tie with nginx within this desktop's run-to-run noise (an A/B of the build from
17:41 against this one, interleaved in one run, gave the same numbers for both: `CAPH_BASE`).
The one clear loss is memory per idle plain connection.

### 2026-09-29 17:41, desktop, 4 cores per proxy

Caph and nginx ran twice (interleaved); both runs are shown where they
differ. nginx's first plain HTTP/1.1 run was disturbed (129k and 91k where
its second run and every earlier run gave 139-158k), so its second run is the
fair one there. Every proxy answered only 2xx.

| | Caph | nginx | HAProxy | rpxy | Pingora | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1, 64 conns: req/s | **164k** | 154k | 151k | 94k | 70k | 38k |
| &nbsp;&nbsp;CPU per request | **16.4 µs** | 17.5 µs | 18.6 µs | 30.4 µs | 43.6 µs | 88.1 µs |
| HTTP/1.1, 256 conns: req/s | **151-159k** | 139k | 142k | 85k | 57k | 30k |
| HTTP/1.1, 1024 conns: req/s | **121-127k** | 118-123k | 111k | 77k | 48k | 20k |
| p99 / p99.9 at 40k req/s (ms) | 2.3-3.0 / 5.6-16.7 | 3.1 / 15.7 | 3.0 / 11.0 | 12.6 / 29.6 | 34.2 / 49.8 | overloaded |
| HTTPS keep-alive: req/s | **113-124k** | 93k | 101k | 73k | 52k | 27k |
| &nbsp;&nbsp;CPU per request | **22.4 µs** | 31.7 µs | 29.7 µs | 41.8 µs | 62.0 µs | 125 µs |
| HTTP/2: req/s | **202-218k** | 131-159k | 135k | 104k | 86k | 22k |
| &nbsp;&nbsp;CPU per request | **14.2 µs** | 18.9 µs | 22.4 µs | 31.1 µs | 38.4 µs | 151 µs |
| New TLS connections/s | **14.5-15.5k** | 7.2-7.8k | 7.1k | 13.8k | 11.9k | 6.8k |
| 100 MiB file: MiB/s | **14.8-15.4k** | 1.5-1.8k | 13.6k | 4.6k | 3.9k | 3.8k |
| &nbsp;&nbsp;CPU per GiB | **105 ms** | 1,533 ms | 167 ms | 776 ms | 892 ms | 841 ms |
| Idle process memory | 4.5 MiB | 33 MiB | 34 MiB | 19 MiB | **3.9 MiB** | 51 MiB |
| Memory per idle TLS connection | 15.2 KiB | 32.2 KiB | 31.8 KiB | **13.5 KiB** | 55.4 KiB | 18.6 KiB |
| Memory per idle plain connection | 7.0 KiB | **3.9 KiB** | 4.0 KiB | 25.4 KiB | 42.4 KiB | 23.1 KiB |
| Peak memory, HTTPS keep-alive | **32 MiB** | 55 MiB | 59 MiB | 138 MiB | 125 MiB | 104 MiB |

Notes:

- Where Caph is not first: an idle *plain* HTTP/1.1 connection costs
  7 KiB against nginx's and HAProxy's 4 (the per-connection task is sized
  for the largest request state it may hold); rpxy holds an idle TLS
  connection in 13.5 KiB against Caph's 15.2; Pingora's idle process
  is 0.6 MiB smaller.
- The 100 MiB file moves with splice(2) in Caph and in HAProxy (`option
  splice-auto`); peak memory there (106-158 MiB for Caph) is mostly the
  kernel's socket buffers, which grow at 15 GiB/s and count against the
  container.
- Log lines under load: none from Caph, nginx or HAProxy. rpxy (31),
  Caddy (8) and Pingora (1,823, at error level) logged clients cut off when a
  run ends and the idle test's disconnects, not requests that succeeded.

### Withdrawn: 2026-09-28, Phase 1 build

That run (Caph 137k req/s, rpxy 62k) was unfair: rpxy's image forces
`RUST_LOG=info`, so rpxy logged every request while the others logged
nothing, and nginx and HAProxy ran their musl (Alpine) images while
Caph ran natively. Non-2xx responses were not counted.
