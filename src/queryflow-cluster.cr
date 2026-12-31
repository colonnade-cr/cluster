require "queryflow-common"
require "./queryflow/cluster/seed_source"
require "./queryflow/cluster/consistent_hash"
require "./queryflow/cluster/gossip"
require "./queryflow/cluster/lease"
require "./queryflow/cluster/membership"

module QueryFlow
  # Pure-Crystal SWIM/Scuttlebutt gossip cluster membership, failure detection,
  # consistent-hash routing, pluggable seed discovery, and split-brain-safe
  # distributed leases for QueryFlow.
  #
  # Built on top of `Qard/swim.cr` (`Swim::Node`) and `algo-cr/consistent-hash`
  # (`ConsistentHash::Ring`).
  #
  # ```
  # require "queryflow-cluster"
  #
  # config = QueryFlow::Cluster::ClusterConfig.new(
  #   node_id: "node-1",
  #   cluster_id: "analytics",
  #   gossip_listen_addr: "127.0.0.1:0",
  #   query_addr: "127.0.0.1:4319",
  #   seeds: QueryFlow::Cluster::SeedSource.static([] of String),
  # )
  #
  # membership = QueryFlow::Cluster::ClusterMembership.join(config)
  # begin
  #   owner = membership.route("tenant-a", "logs", "partition-0")
  #   puts "Owner: #{owner}"
  # ensure
  #   membership.leave
  #   membership.shutdown
  # end
  # ```
  module Cluster
  end
end
