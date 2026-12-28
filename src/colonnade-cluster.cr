require "colonnade-common"
require "./colonnade/cluster/seed_source"
require "./colonnade/cluster/consistent_hash"
require "./colonnade/cluster/gossip"
require "./colonnade/cluster/lease"
require "./colonnade/cluster/membership"

module Colonnade
  # Pure-Crystal SWIM/Scuttlebutt gossip cluster membership, failure detection,
  # consistent-hash routing, pluggable seed discovery, and split-brain-safe
  # distributed leases for Colonnade.
  #
  # Built on top of `Qard/swim.cr` (`Swim::Node`) and `algo-cr/consistent-hash`
  # (`ConsistentHash::Ring`).
  #
  # ```
  # require "colonnade-cluster"
  #
  # config = Colonnade::Cluster::ClusterConfig.new(
  #   node_id: "node-1",
  #   cluster_id: "analytics",
  #   gossip_listen_addr: "127.0.0.1:0",
  #   query_addr: "127.0.0.1:4319",
  #   seeds: Colonnade::Cluster::SeedSource.static([] of String),
  # )
  #
  # membership = Colonnade::Cluster::ClusterMembership.join(config)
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
