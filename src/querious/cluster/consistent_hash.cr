require "atomic"
require "sync"

module Querious
  module Cluster
    # Consistent hash ring with virtual nodes (vnodes) for deterministic,
    # low-churn routing of `(tenant_id, signal, partition_key)` tuples to live
    # cluster nodes (ingesters, query workers, etc.).
    #
    # Uses zero-allocation MurmurHash64A (64-bit full-avalanche mixing) for uniform
    # distribution across sequential pod names (e.g. `ingester-0`, `ingester-1`, ...),
    # with lock-free immutable ring snapshots and a 10-bit radix index for O(1)-like
    # cache-friendly lookups. Thread-safe for concurrent reads and topology updates.
    class ConsistentHashRing
      DEFAULT_VNODES = 64

      private RADIX_BITS  = 10
      private RADIX_SIZE  = 1 << RADIX_BITS # 1024 buckets (4 KB in L1 cache)
      private RADIX_SHIFT = 64 - RADIX_BITS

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

      # Immutable read-only ring snapshot published atomically for lock-free lookups.
      # Parallel arrays (`hashes` and `nodes`) maximize cache density during search,
      # and `buckets` narrows binary search to ~ring_size/1024 entries.
      private class RingSnapshot
        getter hashes : Array(UInt64)
        getter nodes : Array(String)
        getter node_count : Int32
        @buckets : StaticArray(Int32, 1025)

        EMPTY = RingSnapshot.new([] of RingEntry, 0)

        def initialize(ring : Array(RingEntry), @node_count : Int32)
          len = ring.size
          @hashes = Array(UInt64).new(len)
          @nodes = Array(String).new(len)
          ring.each do |entry|
            @hashes << entry.hash
            @nodes << entry.node_id
          end

          @buckets = StaticArray(Int32, 1025).new(len)
          if len > 0
            hashes_ptr = @hashes.to_unsafe
            buckets_ptr = @buckets.to_unsafe
            idx = 0
            b = 0
            while b < RADIX_SIZE
              while idx < len && (hashes_ptr[idx] >> RADIX_SHIFT).to_i32 < b
                idx += 1
              end
              buckets_ptr[b] = idx
              b += 1
            end
            buckets_ptr[RADIX_SIZE] = len
          else
            @buckets.to_slice.fill(0)
          end
        end

        @[AlwaysInline]
        def empty? : Bool
          @hashes.empty?
        end

        @[AlwaysInline]
        def find_index(key_hash : UInt64) : Int32
          len = @hashes.size
          return -1 if len == 0
          b = (key_hash >> RADIX_SHIFT).to_i32
          buckets_ptr = @buckets.to_unsafe
          lo = buckets_ptr[b]
          hi = buckets_ptr[b + 1]
          ptr = @hashes.to_unsafe
          while lo < hi
            mid = (lo + hi) >> 1
            if ptr[mid] < key_hash
              lo = mid + 1
            else
              hi = mid
            end
          end
          lo == len ? 0 : lo
        end
      end

      getter vnodes : Int32

      @mutex : Sync::Mutex
      @nodes : Set(String)
      @ring : Array(RingEntry)
      @snapshot : Atomic(RingSnapshot)

      def initialize(nodes : Enumerable(String) = [] of String, @vnodes : Int32 = DEFAULT_VNODES)
        raise ArgumentError.new("vnodes must be positive, got #{@vnodes}") if @vnodes <= 0
        @mutex = Sync::Mutex.new
        @nodes = Set(String).new
        @ring = [] of RingEntry
        @snapshot = Atomic(RingSnapshot).new(RingSnapshot::EMPTY)
        add_nodes(nodes)
      end

      # Computes a deterministic 64-bit ring position using zero-allocation MurmurHash64A.
      def self.hash_key(key : String) : UInt64
        len = key.bytesize
        ptr = key.to_unsafe
        m = 0xc6a4a7935bd1e995_u64
        h = 0x84222325cbf29ce4_u64 ^ (len.to_u64 &* m)

        nblocks = len >> 3
        i = 0
        while i < nblocks
          off = i << 3
          k = ptr[off].to_u64 |
              (ptr[off + 1].to_u64 << 8) |
              (ptr[off + 2].to_u64 << 16) |
              (ptr[off + 3].to_u64 << 24) |
              (ptr[off + 4].to_u64 << 32) |
              (ptr[off + 5].to_u64 << 40) |
              (ptr[off + 6].to_u64 << 48) |
              (ptr[off + 7].to_u64 << 56)
          k &*= m
          k ^= k >> 47
          k &*= m
          h ^= k
          h &*= m
          i += 1
        end

        tail = nblocks << 3
        rem = len & 7
        if rem > 0
          t = 0_u64
          j = rem - 1
          while j >= 0
            t = (t << 8) | ptr[tail + j].to_u64
            j -= 1
          end
          h ^= t
          h &*= m
        end

        h ^= h >> 47
        h &*= m
        h ^= h >> 47
        h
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
          publish_snapshot_locked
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
          if changed
            @ring.sort!
            publish_snapshot_locked
          end
        end
      end

      # Removes a physical node and all of its virtual nodes from the ring.
      # Returns `true` if the node was present and removed.
      def remove_node(node_id : String) : Bool
        @mutex.synchronize do
          return false unless @nodes.delete(node_id)
          @ring.reject! { |entry| entry.node_id == node_id }
          publish_snapshot_locked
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
        new_snap = new_ring.empty? ? RingSnapshot::EMPTY : RingSnapshot.new(new_ring, new_nodes.size)

        @mutex.synchronize do
          @nodes = new_nodes
          @ring = new_ring
          @snapshot.set(new_snap, :release)
        end
      end

      def includes?(node_id : String) : Bool
        @mutex.synchronize { @nodes.includes?(node_id) }
      end

      def nodes : Array(String)
        @mutex.synchronize { @nodes.to_a.sort! }
      end

      def size : Int32
        @snapshot.get(:acquire).node_count
      end

      def ring_size : Int32
        @snapshot.get(:acquire).hashes.size
      end

      def empty? : Bool
        @snapshot.get(:acquire).empty?
      end

      # Returns the primary responsible node for an arbitrary routing key,
      # or `nil` if the ring is empty.
      def node_for(key : String) : String?
        snap = @snapshot.get(:acquire)
        return nil if snap.empty?
        key_hash = ConsistentHashRing.hash_key(key)
        idx = snap.find_index(key_hash)
        snap.nodes.to_unsafe[idx]
      end

      # Returns up to `count` distinct physical nodes walking clockwise from `key`'s
      # position on the ring (useful for replication factor N / failover routing).
      def nodes_for(key : String, count : Int32) : Array(String)
        return [] of String if count <= 0
        snap = @snapshot.get(:acquire)
        return [] of String if snap.empty?

        key_hash = ConsistentHashRing.hash_key(key)
        target = count < snap.node_count ? count : snap.node_count
        result = Array(String).new(target)

        start_idx = snap.find_index(key_hash)
        nodes_ptr = snap.nodes.to_unsafe
        ring_len = snap.nodes.size

        if target <= 8
          idx = start_idx
          ring_len.times do
            node_id = nodes_ptr[idx]
            idx += 1
            idx = 0 if idx == ring_len

            dup = false
            j = 0
            while j < result.size
              if result.to_unsafe[j] == node_id
                dup = true
                break
              end
              j += 1
            end
            next if dup

            result << node_id
            break if result.size == target
          end
        else
          seen = Set(String).new(initial_capacity: target)
          idx = start_idx
          ring_len.times do
            node_id = nodes_ptr[idx]
            idx += 1
            idx = 0 if idx == ring_len
            next if seen.includes?(node_id)
            seen << node_id
            result << node_id
            break if result.size == target
          end
        end

        result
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

      private def publish_snapshot_locked : Nil
        snap = @ring.empty? ? RingSnapshot::EMPTY : RingSnapshot.new(@ring, @nodes.size)
        @snapshot.set(snap, :release)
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
