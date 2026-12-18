# querious-cluster

Pure-Crystal SWIM/Scuttlebutt gossip cluster membership, failure detection, consistent hashing, and distributed leases for Querious—playing the role of Rust's `chitchat` (Quickwit) / HashiCorp Memberlist in distributed DataFusion-style clusters.

## Features

- **SWIM/Scuttlebutt gossip over UDP (`GossipNode`):** Implements direct `Ping` and indirect `PingReq` health probes, `Syn`/`SynAck`/`Ack` delta state exchange, incarnation numbers, suspicion/dead-node detection, and optional HMAC-SHA256 packet authentication.
- **Versioned peer KV state & roles (`ClusterMembership`):** Replicates monotonically versioned per-node metadata (`NodeRole`, query endpoints, shard/table assignments) and supports graceful node draining (`start_draining`).
- **Pluggable seed discovery (`SeedSource`):** Built-in static seed lists, environment-variable seeds, and Kubernetes headless-service DNS discovery with periodic refresh.
- **Consistent hashing & leaderless coordination:** `ConsistentHashRing` with virtual nodes for deterministic shard/compaction ownership plus compare-and-swap `DistributedLease` / `CasLeaseManager` backed by any `LeaseBackend`.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  querious-cluster:
    github: querious-cr/cluster
    branch: main
```

**Native prerequisites:** `libssl-dev` (for HMAC-SHA256 gossip authentication via OpenSSL).

## Quick Example

```crystal
require "querious-cluster"

config = Querious::Cluster::ClusterConfig.new(
  node_id: "node-1",
  cluster_id: "analytics",
  gossip_listen_addr: "127.0.0.1:0",
  query_addr: "127.0.0.1:4319",
  seeds: Querious::Cluster::SeedSource.static([] of String),
)

membership = Querious::Cluster::ClusterMembership.join(config)
puts "Joined cluster at #{membership.gossip_addr} (peers: #{membership.live_peers.size})"
membership.leave
```

## Testing & Benchmarking

```bash
crystal spec
crystal spec -Dexecution_context
crystal run --release -Dexecution_context bench/benchmark.cr
```
