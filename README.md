# colonnade-cluster

Pure-Crystal SWIM/Scuttlebutt gossip cluster membership, failure detection, consistent hashing, and distributed leases for Colonnade—playing the role of Rust's `chitchat` (Quickwit) / HashiCorp Memberlist in distributed DataFusion-style clusters.

Built on [`Qard/swim.cr`](https://github.com/Qard/swim.cr) (SWIM/Scuttlebutt gossip transport, failure detection, and HMAC-SHA256 packet authentication) and [`algo-cr/consistent-hash`](https://github.com/algo-cr/consistent-hash) (virtual-node MurmurHash64A consistent hash ring), adding Colonnade-specific `SeedSource` discovery, `ClusterMembership` role routing, and split-brain-safe `DistributedLease` coordination.

## Features

- **SWIM/Scuttlebutt gossip over UDP (`GossipNode`, backed by `Qard/swim.cr`):** Direct `Ping` and indirect `PingReq` health probes, `Syn`/`SynAck`/`Ack` delta state exchange, incarnation numbers, suspicion/dead-node detection, and optional HMAC-SHA256 packet authentication.
- **Versioned peer KV state & roles (`ClusterMembership`, `NodeRole`):** Replicates monotonically versioned per-node metadata (`All`, `Ingester`, `QueryWorker`, `Compactor`), query endpoints, and shard/table assignments with epoch-cached topology lookups and graceful draining (`start_draining`, `leave`).
- **Pluggable seed discovery (`SeedSource`):** Built-in static seed lists (`SeedSource.static`), environment-variable seeds (`SeedSource.env`), Kubernetes headless-service DNS discovery (`SeedSource.dns`), and auto-detection (`SeedSource.from_env`) with periodic background refresh.
- **Consistent hashing (`ConsistentHashRing`, backed by `algo-cr/consistent-hash`):** Virtual-node ring for deterministic, low-churn routing of `(tenant_id, signal, partition_key)` tuples (`route`, `route_replicas`, `route_ingesters`, `query_worker_for_split`).
- **Split-brain-safe distributed leases (`DistributedLease`, `CasLeaseManager`, `LeaseBackend`):** Optimistic compare-and-swap leases with strictly monotonic `UInt64` fencing tokens, background heartbeat renewal, and pluggable storage (`InMemoryLeaseStore`, `CallbackLeaseBackend`).

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  colonnade-cluster:
    github: colonnade-cr/cluster
    branch: main
```

**Native prerequisites:** `libssl-dev` (for HMAC-SHA256 gossip authentication via OpenSSL).

## Quick Example

```crystal
require "colonnade-cluster"

config = Colonnade::Cluster::ClusterConfig.new(
  node_id: "node-1",
  cluster_id: "analytics",
  gossip_listen_addr: "127.0.0.1:0",
  query_addr: "127.0.0.1:4319",
  role: Colonnade::Cluster::NodeRole::All,
  seeds: Colonnade::Cluster::SeedSource.static([] of String),
)

membership = Colonnade::Cluster::ClusterMembership.join(config)
begin
  puts "Joined cluster at #{membership.gossip_addr} (peers: #{membership.live_peers.size})"
  owner = membership.route("tenant-a", "metrics", "shard-0")
  puts "Routed shard-0 to #{owner}"
ensure
  membership.leave
  membership.shutdown
end
```

## Testing & Benchmarking

```bash
crystal spec
crystal spec -Dexecution_context
crystal run --release -Dexecution_context bench/benchmark.cr
```

## License

MIT
