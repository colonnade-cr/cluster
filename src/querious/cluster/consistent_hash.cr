require "digest/sha256"

module Querious
  module Cluster
    # Consistent hash ring with virtual nodes (vnodes) for deterministic,
    # low-churn routing of `(tenant_id, signal, partition_key)` tuples to live
    # cluster nodes (ingesters, query workers, etc.).
    #
    # Uses SHA-256 (first 64 bits big-endian) for uniform distribution across
    # sequential pod names (e.g. `ingester-0`, `ingester-1`, ...).
    # Thread-safe for concurrent reads and topology updates.
    class ConsistentHashRing
      DEFAULT_VNODES = 64

      struct RingEntry
        include Comparable(RingEntry)

        getter hash : UInt64
        getter node_id : String

        def initialize(@hash : UInt64, @node_id : String)
        end

        def <=>(other : RingEntry) : Int32
          cmp = @hash <=> other.hash
          return cmp unless cmp == 0
          @node_id <=> other.node_id
        end
      end

      getter vnodes : Int32

      @mutex : Mutex
      @nodes : Set(String)
      @ring : Array(RingEntry)

      def initialize(nodes : Enumerable(String) = [] of String, @vnodes : Int32 = DEFAULT_VNODES)
        raise ArgumentError.new("vnodes must be positive, got #{@vnodes}") if @vnodes <= 0
        @mutex = Mutex.new
        @nodes = Set(String).new
        @ring = [] of RingEntry
        add_nodes(nodes)
      end

      # Computes a deterministic 64-bit ring position using SHA-256.
      def self.hash_key(key : String) : UInt64
        digest = Digest::SHA256.digest(key)
        IO::ByteFormat::BigEndian.decode(UInt64, digest[0, 8])
      end

      # Builds a collision-free routing key from `(tenant_id, signal, partition_key)`.
      def self.routing_key(tenant_id : String, signal : String, partition_key : String) : String
        "#{tenant_id.bytesize}:#{tenant_id}\0#{signal.bytesize}:#{signal}\0#{partition_key.bytesize}:#{partition_key}"
      end

      # Adds a single physical node and its virtual nodes to the ring.
      # Returns `true` if the node was newly added, `false` if already present.
      def add_node(node_id : String) : Bool
        @mutex.synchronize do
          return false if @nodes.includes?(node_id)
          @nodes << node_id
          append_vnodes_locked(node_id)
          @ring.sort!
          true
        end
      end

      # Adds multiple physical nodes in a single batch and sorts once.
      def add_nodes(node_ids : Enumerable(String)) : Nil
        @mutex.synchronize do
          changed = false
          node_ids.each do |node_id|
            next if @nodes.includes?(node_id)
            @nodes << node_id
            append_vnodes_locked(node_id)
            changed = true
          end
          @ring.sort! if changed
        end
      end

      # Removes a physical node and all of its virtual nodes from the ring.
      # Returns `true` if the node was present and removed.
      def remove_node(node_id : String) : Bool
        @mutex.synchronize do
          return false unless @nodes.delete(node_id)
          @ring.reject! { |entry| entry.node_id == node_id }
          true
        end
      end

      # Atomically replaces the entire ring membership with `node_ids`.
      def rebuild(node_ids : Enumerable(String)) : Nil
        new_nodes = Set(String).new
        new_ring = Array(RingEntry).new
        node_ids.each do |node_id|
          next if new_nodes.includes?(node_id)
          new_nodes << node_id
          @vnodes.times do |i|
            new_ring << RingEntry.new(vnode_hash(node_id, i), node_id)
          end
        end
        new_ring.sort!

        @mutex.synchronize do
          @nodes = new_nodes
          @ring = new_ring
        end
      end

      def includes?(node_id : String) : Bool
        @mutex.synchronize { @nodes.includes?(node_id) }
      end

      def nodes : Array(String)
        @mutex.synchronize { @nodes.to_a.sort! }
      end

      def size : Int32
        @mutex.synchronize { @nodes.size }
      end

      def ring_size : Int32
        @mutex.synchronize { @ring.size }
      end

      def empty? : Bool
        @mutex.synchronize { @nodes.empty? }
      end

      # Returns the primary responsible node for an arbitrary routing key,
      # or `nil` if the ring is empty.
      def node_for(key : String) : String?
        key_hash = ConsistentHashRing.hash_key(key)
        @mutex.synchronize do
          return nil if @ring.empty?
          idx = @ring.bsearch_index { |entry| entry.hash >= key_hash } || 0
          @ring[idx].node_id
        end
      end

      # Returns up to `count` distinct physical nodes walking clockwise from `key`'s
      # position on the ring (useful for replication factor N / failover routing).
      def nodes_for(key : String, count : Int32) : Array(String)
        return [] of String if count <= 0
        key_hash = ConsistentHashRing.hash_key(key)

        @mutex.synchronize do
          return [] of String if @ring.empty?
          target = count < @nodes.size ? count : @nodes.size
          result = Array(String).new(target)
          seen = Set(String).new

          start_idx = @ring.bsearch_index { |entry| entry.hash >= key_hash } || 0
          ring_len = @ring.size
          ring_len.times do |offset|
            node_id = @ring[(start_idx + offset) % ring_len].node_id
            next if seen.includes?(node_id)
            seen << node_id
            result << node_id
            break if result.size == target
          end

          result
        end
      end

      # Deterministically routes `(tenant_id, signal, partition_key)` to a responsible node.
      def route(tenant_id : String, signal : String, partition_key : String) : String?
        node_for(ConsistentHashRing.routing_key(tenant_id, signal, partition_key))
      end

      # Deterministically routes `(tenant_id, signal, partition_key)` to `replicas` distinct nodes.
      def route_replicas(
        tenant_id : String,
        signal : String,
        partition_key : String,
        replicas : Int32,
      ) : Array(String)
        nodes_for(ConsistentHashRing.routing_key(tenant_id, signal, partition_key), replicas)
      end

      private def append_vnodes_locked(node_id : String) : Nil
        @vnodes.times do |i|
          @ring << RingEntry.new(vnode_hash(node_id, i), node_id)
        end
      end

      private def vnode_hash(node_id : String, index : Int32) : UInt64
        ConsistentHashRing.hash_key("#{node_id}\0vnode:#{index}")
      end
    end
  end
end
