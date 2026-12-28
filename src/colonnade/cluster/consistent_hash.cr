require "consistent-hash"

class ::ConsistentHash::Ring
  # Builds a collision-free routing key from `(tenant_id, signal, partition_key)`.
  def self.routing_key(tenant_id : String, signal : String, partition_key : String) : String
    "#{tenant_id.bytesize}:#{tenant_id}\0#{signal.bytesize}:#{signal}\0#{partition_key.bytesize}:#{partition_key}"
  end

  # Deterministically routes `(tenant_id, signal, partition_key)` to a responsible node.
  def route(tenant_id : String, signal : String, partition_key : String) : String?
    node_for(self.class.routing_key(tenant_id, signal, partition_key))
  end

  # Deterministically routes `(tenant_id, signal, partition_key)` to `replicas` distinct nodes.
  def route_replicas(
    tenant_id : String,
    signal : String,
    partition_key : String,
    replicas : Int32,
  ) : Array(String)
    nodes_for(self.class.routing_key(tenant_id, signal, partition_key), replicas)
  end
end

module Colonnade
  module Cluster
    # Consistent hash ring with virtual nodes (vnodes) for deterministic,
    # low-churn routing of `(tenant_id, signal, partition_key)` tuples to live
    # cluster nodes (ingesters, query workers, etc.).
    #
    # Backed by `::ConsistentHash::Ring` from `algo-cr/consistent-hash`
    # (zero-allocation MurmurHash64A, lock-free immutable ring snapshots, and a
    # 10-bit radix index).
    #
    # ```
    # ring = Colonnade::Cluster::ConsistentHashRing.new(["node-1", "node-2", "node-3"])
    # primary = ring.route("acme", "traces", "bucket-7")
    # replicas = ring.route_replicas("acme", "traces", "bucket-7", replicas: 2)
    # ```
    alias ConsistentHashRing = ::ConsistentHash::Ring

    # Computes a deterministic 64-bit MurmurHash64A digest.
    def self.murmurhash64a(bytes : Bytes, seed : UInt64 = ::ConsistentHash::DEFAULT_SEED) : UInt64
      ::ConsistentHash.murmurhash64a(bytes, seed)
    end

    # Computes a deterministic 64-bit MurmurHash64A digest for a `String`.
    def self.murmurhash64a(key : String, seed : UInt64 = ::ConsistentHash::DEFAULT_SEED) : UInt64
      ::ConsistentHash.murmurhash64a(key, seed)
    end
  end
end
