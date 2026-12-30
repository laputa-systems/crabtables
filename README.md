# 🦀 crabtables

[![crates.io](https://img.shields.io/crates/v/crabtables.svg)](https://crates.io/crates/crabtables)
[![docs.rs](https://docs.rs/crabtables/badge.svg)](https://docs.rs/crabtables)
[![CI](https://github.com/laputa-systems/crabtables/actions/workflows/ci.yml/badge.svg)](https://github.com/laputa-systems/crabtables/actions/workflows/ci.yml)

A pure-Rust interface to **nf_tables** (the Linux nftables kernel API),
**NFLOG** and **NFQUEUE**, replacing libnftnl/libmnl. No C dependencies.
The Linux kernel performs packet filtering, NAT, and connection tracking.

**Sync and async**: blocking sockets, tokio sockets (feature `tokio`), and
a sans-IO core for any other runtime.

## Modules

* **crate root**: sockets, atomic `Batch`es with precise per-operation
  errors (and an explicit `Error::OutcomeUnknown` when the responses cannot
  show whether a batch was applied), typed
  tables/chains/rules/sets/objects/flowtables, `RuleBuilder`, ruleset
  snapshots, counters with reset.
* **`expr`**: typed kernel expressions, with unknown expressions preserved as raw data.
* **`proto`**: the sans-IO request/response core.
* **`monitor`**: ruleset change notifications and packet traces.
* **`nflog`**: NFLOG on dedicated sockets with overflow (loss) accounting.
* **`nfqueue`**: NFQUEUE packet verdicts.
* **`nl`**, **`sys`**, **`udata`**: netlink encoding, kernel constants, rule
  and set user data.
* **`json`** (feature `json`): lossless serde JSON of all objects.
* **`lang`** (features `lang`, `lang_json`): the nft language — parser,
  compiler to batches, printer of `nft list`
  output, and nft's JSON format.

## nfcrt

A command line tool built on `lang` that targets `nft` compatibility. See
the [CLI usage](https://github.com/laputa-systems/crabtables/blob/main/cli/README.md).
Install the published [`nfcrt`](https://crates.io/crates/nfcrt) package system-wide,
where `sudo` finds it:

```sh
sudo cargo install --root /usr/local nfcrt
```

To install this checkout instead, run `sudo cargo install --path cli --root /usr/local`
from the repository root. Published crates and this fork can differ.

Like `nft`, it needs `CAP_NET_ADMIN`. Granting that capability to the binary
allows a user installation that runs without `sudo` (for everyone who can
execute the binary; its file system must not be mounted `nosuid`):

```sh
cargo install nfcrt
sudo setcap cap_net_admin+ep ~/.cargo/bin/nfcrt
```

## Compatibility and qualification

The suites compare compiler bytecode, CLI output, and JSON against `nft`.
Separate tests exercise real traffic, NAT, conntrack, and rejected-batch rollback.
The paired qualification suite (`cargo test -p nfcrt --all-features --test qualify`, as root)
runs the same policies and traffic through `nft`, `nfcrt`, and the typed API in separate
network-namespace topologies for IPv4 and IPv6, and writes an evidence summary to
`.work/qualify-evidence.json`. It covers filtering, NAT, conntrack, updates and CLI boundaries; it
reports intentional divergences from `nft` separately. Qualification applies only to the
tested kernel and nftables profile; see the
[differential testing design](https://github.com/laputa-systems/crabtables/blob/main/docs/rfc/CRAB-7-nft-differential-qualification.md)
for its scope, results, and what remains.
If Git cannot access the checkout, set `QUALIFY_REVISION` to identify the tested source.
See [open correctness findings](https://github.com/laputa-systems/crabtables/tree/main/work/tickets)
before relying on compound expressions or complete-file rollback.

## Performance

Historical measurements from the original project compare the same nft-syntax
rulesets loaded and listed by crabtables (typed API, and
the in-process `lang` text API), libnftables (the nftables project's
in-process API), and the `nfcrt` and `nft` commands. Medians of three runs,
release build, nftables 1.1.3 (`nft` and libnftables), kernel 6.12,
measured with the
[benchmark harness](https://github.com/laputa-systems/crabtables/blob/main/examples/bench.rs).
These figures are not a fresh measurement of this fork or evidence of packet-level
compatibility:

See the [benchmark workload guide](docs/benchmark.md) for bounded local runs.

| operation                 | crabtables (typed) | crabtables (`lang`) | libnftables | `nfcrt` | `nft`  |
|---------------------------|-------------------:|--------------------:|------------:|--------:|-------:|
| load 200 000 set elements |             283 ms |              471 ms |      754 ms |  608 ms | 917 ms |
| list 200 000 set elements |             1.52 s |              1.85 s |      1.92 s |  1.94 s | 3.33 s |
| load 20 000 rules         |             308 ms |              361 ms |      560 ms |  443 ms | 533 ms |
| list 20 000 rules         |              97 ms |              143 ms |      181 ms |  188 ms | 407 ms |
| single-rule transaction   |              91 µs |               97 µs |      172 µs |  1.7 ms | 3.2 ms |

## How it was made

Written by Claude Opus 5.5 from roughly 30 prompts with moderate guidance.
A black-box reimplementation: no libnftnl, libmnl or nftables source was
used. Interoperability comes from the kernel's UAPI header information
(constants are checked against the headers) and from comparing behavior with
the `nft` tool and the kernel. `make test` runs the unprivileged Linux suite;
`make test-ci` is the full kernel suite and requires root, nftables, conntrack, and iproute2.

## License

Licensed under either of

 * Apache License, Version 2.0
   ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license
   ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
