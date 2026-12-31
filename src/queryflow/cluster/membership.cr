require "sync"
require "./seed_source"
require "./gossip"
require "./consistent_hash"
require "./lease"

module QueryFlow
  module Cluster
    # Replicated gossip KV key storing a node's advertised query/Flight address (`host:port`).
    KEY_QUERY_ADDR = "queryflow:query_addr"

    # Replicated gossip KV key indicating whether a node is gracefully draining (`"true"` / `"false"`).
    KEY_DRAINING = "queryflow:draining"

    # Replicated gossip KV key advertising a node's `NodeRole` wire string.
    KEY_ROLE = "queryflow:role"

    # Workload role advertised by a node in cluster gossip KV state (`KEY_ROLE`).
    #
    # ```
    # role = QueryFlow::Cluster::NodeRole.from_wire_string("ingester")
    # role.serves?(QueryFlow::Cluster::NodeRole::Ingester) # => true
    # role.to_wire_string                                  # => "ingester"
    # ```
    enum NodeRole
      # Serves all cluster roles (ingestion, querying, and compaction).
      All
      # Accepts incoming telemetry and data writes.
      Ingester
      # Executes distributed query splits and aggregations.
      QueryWorker
      # Runs background table compaction and maintenance.
      Compactor

      # Serializes this role to its canonical gossip KV wire string.
      def to_wire_string : String
        case self
        when All         then "all"
        when Ingester    then "ingester"
        when QueryWorker then "query_worker"
        when Compactor   then "compactor"
        else                  "all"
        end
      end

      # Parses a gossip KV wire string into a `NodeRole`, defaulting to `NodeRole::All`
      # when `raw` is `nil` or unrecognized.
      def self.from_wire_string(raw : String?) : NodeRole
        return All if raw.nil?
        case raw.strip.downcase
        when "all"                                         then All
        when "ingester"                                    then Ingester
        when "query_worker", "query-worker", "queryworker" then QueryWorker
        when "compactor"                                   then Compactor
        else                                                    All
        end
      end

      # Returns true if a node with this role can serve requests for `target`.
      # `NodeRole::All` nodes serve every role.
      def serves?(target : NodeRole) : Bool
        self == All || self == target
      end
    end

    # Snapshot of a live peer discovered via cluster gossip.
    struct PeerInfo
      # Unique cluster identifier of the peer.
      getter node_id : String

      # Advertised query/Flight service address (`host:port`) of the peer.
      getter query_addr : String

      # Advertised SWIM gossip UDP address (`host:port`) of the peer.
      getter gossip_addr : String

      # Replicated key-value metadata published by the peer.
      getter metadata : Hash(String, String)

      # Effective workload role served by the peer.
      getter role : NodeRole

      # Creates a `PeerInfo` snapshot; if `role` is omitted it is parsed from `metadata[KEY_ROLE]?`.
      def initialize(
        @node_id : String,
        @query_addr : String,
        @gossip_addr : String,
        @metadata : Hash(String, String) = {} of String => String,
        role : NodeRole? = nil,
      )
        @role = role || NodeRole.from_wire_string(@metadata[KEY_ROLE]?)
      end
    end

    # Configuration for joining a QueryFlow gossip cluster.
    #
    # ```
    # config = QueryFlow::Cluster::ClusterConfig.new(
    #   node_id: "worker-1",
    #   cluster_id: "prod",
    #   gossip_listen_addr: "0.0.0.0:7946",
    #   query_addr: "10.0.1.5:8815",
    #   role: QueryFlow::Cluster::NodeRole::QueryWorker,
    #   seeds: QueryFlow::Cluster::SeedSource.static(["10.0.1.2:7946"]),
    # )
    # ```
    struct ClusterConfig
      # Unique identifier of this node within the cluster.
      getter node_id : String

      # Logical cluster name; peers with different cluster IDs ignore each other.
      getter cluster_id : String

      # Local UDP `host:port` to bind for SWIM/Scuttlebutt gossip.
      getter gossip_listen_addr : String

      # Optional externally reachable gossip `host:port` advertised to peers.
      getter gossip_advertise_addr : String?

      # Query/Flight `host:port` published in gossip metadata under `KEY_QUERY_ADDR`.
      getter query_addr : String

      # Pluggable seed discovery source used on join and periodic seed refresh.
      getter seeds : Swim::SeedSource

      # Interval between periodic anti-entropy gossip rounds.
      getter gossip_interval : Time::Span

      # Duration after which an unresponsive peer is declared dead.
      getter dead_node_timeout : Time::Span

      # Initial replicated key-value entries published on join.
      getter initial_kv : Hash(String, String)

      # Workload role advertised by this node.
      getter role : NodeRole

      # Optional shared secret enabling HMAC signing and verification of gossip datagrams.
      getter cluster_secret : String?

      # Optional timeout before a suspected peer transitions to dead.
      getter suspect_timeout : Time::Span?

      # Duration after which dead peers are evicted from membership state.
      getter dead_evict_timeout : Time::Span

      # Maximum allowed age/skew for signed gossip envelopes to prevent replay attacks.
      getter replay_window : Time::Span

      # Maximum UDP datagram payload size in bytes for gossip messages.
      getter max_datagram_bytes : Int32

      # Maximum number of node digest entries included per anti-entropy `Syn` packet.
      getter max_digest_entries : Int32

      # TTL for caching resolved DNS hostnames for peer addresses.
      getter dns_cache_ttl : Time::Span

      # Interval between background re-resolutions of dynamic `SeedSource` instances.
      getter seed_refresh_interval : Time::Span

      # Optional split-brain-safe `LeaseManager` used for compaction ownership and leadership.
      getter lease_manager : LeaseManager?

      # Lease name acquired by compaction leaders when `lease_manager` is configured.
      getter compaction_lease_name : String

      # Lease TTL used when acquiring and renewing the compaction lease.
      getter compaction_lease_ttl : Time::Span

      # Creates a new `ClusterConfig` with sensible defaults for local and production clusters.
      def initialize(
        @node_id : String,
        @cluster_id : String = "queryflow",
        @gossip_listen_addr : String = "127.0.0.1:0",
        @gossip_advertise_addr : String? = nil,
        @query_addr : String = "127.0.0.1:4319",
        @seeds : Swim::SeedSource = SeedSource.static([] of String),
        @gossip_interval : Time::Span = 500.milliseconds,
        @dead_node_timeout : Time::Span = 10.seconds,
        @initial_kv : Hash(String, String) = {} of String => String,
        @role : NodeRole = NodeRole::All,
        @cluster_secret : String? = nil,
        @suspect_timeout : Time::Span? = nil,
        @dead_evict_timeout : Time::Span = GossipNode::DEFAULT_DEAD_EVICT_TIMEOUT,
        @replay_window : Time::Span = GossipNode::DEFAULT_REPLAY_WINDOW,
        @max_datagram_bytes : Int32 = GossipNode::SAFE_DATAGRAM_BYTES,
        @seed_refresh_interval : Time::Span = 30.seconds,
        @lease_manager : LeaseManager? = nil,
        @compaction_lease_name : String = "compaction",
        @compaction_lease_ttl : Time::Span = 15.seconds,
        @max_digest_entries : Int32 = GossipNode::DEFAULT_MAX_DIGEST_ENTRIES,
        @dns_cache_ttl : Time::Span = GossipNode::DEFAULT_DNS_CACHE_TTL,
      )
      end
    end

    # High-level cluster membership facade providing live peer discovery, role-aware
    # topology queries, consistent-hash sharding, replicated node KV metadata, periodic
    # dynamic seed re-resolution, graceful draining/leave, and split-brain-safe
    # lease-backed (or deterministic gossip-fallback) compaction ownership.
    #
    # ```
    # cfg = QueryFlow::Cluster::ClusterConfig.new(
    #   node_id: "ingester-1",
    #   gossip_listen_addr: "127.0.0.1:0",
    #   query_addr: "127.0.0.1:8815",
    #   role: QueryFlow::Cluster::NodeRole::Ingester,
    # )
    # membership = QueryFlow::Cluster::ClusterMembership.join(cfg)
    # membership.set_key("zone", "us-east-1a")
    # targets = membership.route_ingesters("tenant-1", "metrics", "cpu", replicas: 2)
    # membership.leave
    # membership.shutdown
    # ```
    class ClusterMembership
      # Unique cluster identifier of the local node.
      getter node_id : String

      # Resolved SWIM gossip UDP address (`host:port`) advertised by the local node.
      getter gossip_addr : String

      # Advertised query/Flight address (`host:port`) of the local node.
      getter query_addr : String

      # Underlying SWIM/Scuttlebutt `GossipNode` driving cluster state replication.
      getter gossip_node : GossipNode

      # Current workload role served by the local node.
      getter role : NodeRole

      # Optional split-brain-safe `LeaseManager` attached to this membership handle.
      getter lease_manager : LeaseManager?

      # Lease name used for compaction ownership coordination.
      getter compaction_lease_name : String

      # TTL applied to the compaction lease.
      getter compaction_lease_ttl : Time::Span

      @draining : Atomic(Int32)
      @topology_epoch : Atomic(UInt64)
      @cache_mutex : Sync::RWLock
      @cached_epoch : UInt64
      @cached_live_peers : Array(PeerInfo)
      @cached_peers_by_id : Hash(String, PeerInfo)
      @cached_ingester_peers : Array(PeerInfo)
      @cached_query_worker_peers : Array(PeerInfo)
      @cached_compactor_peers : Array(PeerInfo)
      @cached_ingester_ring : ConsistentHashRing?
      @cached_query_worker_ring : ConsistentHashRing?
      @cached_all_ring : ConsistentHashRing?
      @cached_compactor_ring : ConsistentHashRing?
      @cached_custom_rings : Hash({NodeRole?, Int32, Bool}, ConsistentHashRing)
      @seed_source : Swim::SeedSource?
      @seed_refresh_interval : Time::Span
      @seed_refresh_running : Atomic(Int32)
      @stop_channel : Channel(Nil)
      @seed_done_channel : Channel(Nil)
      @lease_mutex : Sync::Mutex
      @compaction_lease : DistributedLease?

      # :nodoc:
      protected def initialize(
        @node_id : String,
        @gossip_addr : String,
        @query_addr : String,
        @gossip_node : GossipNode,
        initial_draining : Bool = false,
        @role : NodeRole = NodeRole::All,
        @seed_source : Swim::SeedSource? = nil,
        @seed_refresh_interval : Time::Span = 30.seconds,
        @lease_manager : LeaseManager? = nil,
        @compaction_lease_name : String = "compaction",
        @compaction_lease_ttl : Time::Span = 15.seconds,
      )
        @draining = Atomic(Int32).new(initial_draining ? 1 : 0)
        @topology_epoch = Atomic(UInt64).new(0_u64)
        @cache_mutex = Sync::RWLock.new
        @cached_epoch = 0_u64
        @cached_live_peers = [] of PeerInfo
        @cached_peers_by_id = {} of String => PeerInfo
        @cached_ingester_peers = [] of PeerInfo
        @cached_query_worker_peers = [] of PeerInfo
        @cached_compactor_peers = [] of PeerInfo
        @cached_ingester_ring = nil
        @cached_query_worker_ring = nil
        @cached_all_ring = nil
        @cached_compactor_ring = nil
        @cached_custom_rings = {} of {NodeRole?, Int32, Bool} => ConsistentHashRing
        @seed_refresh_running = Atomic(Int32).new(0)
        @stop_channel = Channel(Nil).new(1)
        @seed_done_channel = Channel(Nil).new(1)
        @lease_mutex = Sync::Mutex.new
        @compaction_lease = nil

        start_seed_refresh_loop if @seed_source.try(&.dynamic?) && @seed_refresh_interval > Time::Span::ZERO
      end

      # Binds the gossip UDP socket, resolves seeds, and joins the cluster.
      def self.join(config : ClusterConfig) : ClusterMembership
        kv = config.initial_kv.dup
        kv[KEY_QUERY_ADDR] = config.query_addr
        kv[KEY_DRAINING] = "false" unless kv.has_key?(KEY_DRAINING)
        if kv.has_key?(KEY_ROLE)
          effective_role = NodeRole.from_wire_string(kv[KEY_ROLE])
        else
          effective_role = config.role
          kv[KEY_ROLE] = effective_role.to_wire_string
        end
        initial_draining = kv[KEY_DRAINING] == "true"

        gossip = GossipNode.new(
          node_id: config.node_id,
          cluster_id: config.cluster_id,
          listen_addr: config.gossip_listen_addr,
          advertise_addr: config.gossip_advertise_addr,
          seeds: [] of String,
          gossip_interval: config.gossip_interval,
          dead_node_timeout: config.dead_node_timeout,
          initial_kv: kv,
          cluster_secret: config.cluster_secret,
          suspect_timeout: config.suspect_timeout,
          dead_evict_timeout: config.dead_evict_timeout,
          replay_window: config.replay_window,
          max_datagram_bytes: config.max_datagram_bytes,
          max_digest_entries: config.max_digest_entries,
          dns_cache_ttl: config.dns_cache_ttl
        )

        begin
          resolved_seeds = config.seeds.resolve(self_advertise_addr: gossip.node_id.gossip_addr)
          gossip.update_seeds(resolved_seeds)
          gossip.start
        rescue ex
          gossip.shutdown
          raise ex
        end

        new(
          node_id: config.node_id,
          gossip_addr: gossip.node_id.gossip_addr,
          query_addr: config.query_addr,
          gossip_node: gossip,
          initial_draining: initial_draining,
          role: effective_role,
          seed_source: config.seeds,
          seed_refresh_interval: config.seed_refresh_interval,
          lease_manager: config.lease_manager,
          compaction_lease_name: config.compaction_lease_name,
          compaction_lease_ttl: config.compaction_lease_ttl
        )
      end

      # Monotonic topology epoch combining `GossipNode#state_version` with local membership
      # transitions (draining/role changes). Remains constant across steady-state heartbeat ticks
      # so topology lookups and consistent-hash rings are cached in O(1).
      def topology_epoch : UInt64
        @gossip_node.state_version + @topology_epoch.get
      end

      # Sets a replicated key-value entry on this node.
      def set_key(key : String, value : String) : Nil
        if key == KEY_DRAINING
          @draining.set(value == "true" ? 1 : 0)
          @topology_epoch.add(1_u64)
        elsif key == KEY_ROLE
          @role = NodeRole.from_wire_string(value)
          @topology_epoch.add(1_u64)
        end
        @gossip_node.set_key(key, value)
      end

      # Reads a replicated key from a live peer (or self).
      def peer_key?(node_id : String, key : String) : String?
        @gossip_node.peer_key?(node_id, key)
      end

      # Returns all live non-self peers whose `KEY_DRAINING != "true"`, sorted by `node_id`.
      # A peer is included once its `KEY_QUERY_ADDR` has been received.
      # Cached per topology epoch for O(1) read-path access without cloning `GossipNode` state.
      def live_peers : Array(PeerInfo)
        epoch = topology_epoch
        if peers = @cache_mutex.read { @cached_epoch != 0_u64 && @cached_epoch == epoch ? @cached_live_peers : nil }
          return peers
        end
        @cache_mutex.write do
          ensure_cache_fresh_locked
          @cached_live_peers
        end
      end

      # Returns all live non-draining peers capable of serving `role`
      # (including `NodeRole::All` nodes), sorted by `node_id`.
      def live_peers_with_role(role : NodeRole) : Array(PeerInfo)
        epoch = topology_epoch
        if peers = @cache_mutex.read { @cached_epoch != 0_u64 && @cached_epoch == epoch ? cached_peers_for_role_locked(role) : nil }
          return peers
        end
        @cache_mutex.write do
          ensure_cache_fresh_locked
          cached_peers_for_role_locked(role)
        end
      end

      # Returns all live non-draining peers capable of serving `NodeRole::Ingester`.
      def ingester_peers : Array(PeerInfo)
        live_peers_with_role(NodeRole::Ingester)
      end

      # Returns all live non-draining peers capable of serving `NodeRole::QueryWorker`.
      def query_worker_peers : Array(PeerInfo)
        live_peers_with_role(NodeRole::QueryWorker)
      end

      # Returns all live non-draining peers capable of serving `NodeRole::Compactor`.
      def compactor_peers : Array(PeerInfo)
        live_peers_with_role(NodeRole::Compactor)
      end

      # Returns all live non-draining node IDs (including self unless draining), sorted lexicographically.
      def all_live_node_ids : Array(String)
        ids = live_peers.map(&.node_id)
        ids << @node_id unless draining?
        ids.sort!
      end

      # Returns all live non-draining node IDs capable of serving `role` (including self if eligible).
      def all_live_node_ids_with_role(role : NodeRole) : Array(String)
        ids = live_peers_with_role(role).map(&.node_id)
        ids << @node_id if !draining? && @role.serves?(role)
        ids.sort!
      end

      # Returns an epoch-cached `ConsistentHashRing` over currently live nodes
      # (optionally filtered by `role`). Reuses the exact cached ring in O(1) while
      # topology is unchanged and invalidates immediately on peer join/drain/leave/death.
      def hash_ring(
        role : NodeRole? = nil,
        vnodes : Int32 = ConsistentHashRing::DEFAULT_VNODES,
        include_self : Bool = true,
      ) : ConsistentHashRing
        epoch = topology_epoch
        if ring = @cache_mutex.read { @cached_epoch != 0_u64 && @cached_epoch == epoch ? cached_hash_ring_locked?(role, vnodes, include_self) : nil }
          return ring
        end
        @cache_mutex.write do
          ensure_cache_fresh_locked
          hash_ring_locked(role, vnodes, include_self)
        end
      end

      # Deterministically routes `(tenant_id, signal, partition_key)` to a live node serving `role`.
      def route(
        tenant_id : String,
        signal : String,
        partition_key : String,
        role : NodeRole = NodeRole::Ingester,
        vnodes : Int32 = ConsistentHashRing::DEFAULT_VNODES,
      ) : String?
        hash_ring(role: role, vnodes: vnodes).route(tenant_id, signal, partition_key)
      end

      # Deterministically routes `(tenant_id, signal, partition_key)` to `replicas` distinct live nodes serving `role`.
      def route_replicas(
        tenant_id : String,
        signal : String,
        partition_key : String,
        replicas : Int32,
        role : NodeRole = NodeRole::Ingester,
        vnodes : Int32 = ConsistentHashRing::DEFAULT_VNODES,
      ) : Array(String)
        hash_ring(role: role, vnodes: vnodes).route_replicas(tenant_id, signal, partition_key, replicas)
      end

      # Deterministically routes `(tenant_id, signal, partition_key)` to up to `replicas` distinct
      # live non-draining ingester `PeerInfo` targets (including self if eligible) using the
      # epoch-cached ingester `ConsistentHashRing`.
      def route_ingesters(
        tenant_id : String,
        signal : String,
        partition_key : String,
        replicas : Int32 = 2,
      ) : Array(PeerInfo)
        return [] of PeerInfo if replicas <= 0
        epoch = topology_epoch
        cached = @cache_mutex.read do
          if @cached_epoch != 0_u64 && @cached_epoch == epoch
            if r = @cached_ingester_ring
              {r, @cached_peers_by_id}
            end
          end
        end
        ring, peers_by_id = cached || @cache_mutex.write do
          ensure_cache_fresh_locked
          {hash_ring_locked(NodeRole::Ingester, ConsistentHashRing::DEFAULT_VNODES, true), @cached_peers_by_id}
        end

        node_ids = ring.route_replicas(tenant_id, signal, partition_key, replicas)
        result = Array(PeerInfo).new(node_ids.size)
        node_ids.each do |id|
          if info = peers_by_id[id]?
            result << info
          end
        end
        result
      end

      # Deterministically routes `split_key` to a live non-draining query worker `PeerInfo`
      # (including self if eligible) using the epoch-cached query-worker `ConsistentHashRing`
      # for cache-affine split placement.
      def query_worker_for_split(split_key : String) : PeerInfo?
        epoch = topology_epoch
        cached = @cache_mutex.read do
          if @cached_epoch != 0_u64 && @cached_epoch == epoch
            if r = @cached_query_worker_ring
              {r, @cached_peers_by_id}
            end
          end
        end
        ring, peers_by_id = cached || @cache_mutex.write do
          ensure_cache_fresh_locked
          {hash_ring_locked(NodeRole::QueryWorker, ConsistentHashRing::DEFAULT_VNODES, true), @cached_peers_by_id}
        end

        node_id = ring.node_for(split_key)
        return nil unless node_id
        peers_by_id[node_id]?
      end

      # Re-resolves the configured `SeedSource` once (non-blocking) and updates gossip seeds
      # if any peers were discovered.
      def refresh_seeds_now : Array(String)
        src = @seed_source
        return [] of String unless src

        resolved = begin
          src.resolve_once(self_advertise_addr: @gossip_addr)
        rescue ClusterError | Swim::Error | Socket::Error | IO::Error
          [] of String
        end

        @gossip_node.update_seeds(resolved) unless resolved.empty?
        resolved
      end

      # Returns the active compaction `DistributedLease` if currently held and valid.
      def compaction_lease : DistributedLease?
        @lease_mutex.synchronize do
          lease = @compaction_lease
          if lease && lease.valid?
            lease
          else
            @compaction_lease = nil
            nil
          end
        end
      end

      # Returns the active compaction lease's fencing token if currently held and valid.
      def compaction_fencing_token : UInt64?
        compaction_lease.try(&.fencing_token)
      end

      # Verifies `token` against the configured `LeaseManager` for the compaction lease.
      def verify_compaction_fencing_token(token : UInt64) : Bool
        lm = @lease_manager
        return false unless lm
        lm.verify_fencing_token(@compaction_lease_name, token, holder_id: @node_id)
      end

      # Releases the currently held compaction lease, if any.
      def release_compaction_lease : Bool
        lease = @lease_mutex.synchronize do
          l = @compaction_lease
          @compaction_lease = nil
          l
        end
        return false unless lease
        lease.release
      end

      # Compaction ownership check:
      # - Always `false` if draining or if this node's role cannot serve `NodeRole::Compactor`.
      # - When a `LeaseManager` is attached: uses split-brain-safe CAS lease acquisition +
      #   background heartbeat renewal (with monotonically increasing fencing tokens).
      # - When no `LeaseManager` is attached: falls back to deterministic leaderless gossip
      #   election (lexicographically smallest live non-draining compactor-eligible `node_id`).
      def is_compaction_owner? : Bool
        return false if draining?
        return false unless @role.serves?(NodeRole::Compactor)

        if lm = @lease_manager
          return ensure_compaction_lease(lm)
        end

        all_live_node_ids_with_role(NodeRole::Compactor).first? == @node_id
      end

      # Cluster leadership check (uses compaction lease when attached; otherwise
      # deterministic leaderless gossip election over all live non-draining nodes).
      def is_leader? : Bool
        return false if draining?
        if @lease_manager
          is_compaction_owner?
        else
          all_live_node_ids.first? == @node_id
        end
      end

      # Marks this node as draining, releases any held compaction lease, pushes draining
      # KV state, and broadcasts a graceful `Leave` announcement so peers remove this node cleanly.
      def start_draining : Nil
        @draining.set(1)
        @topology_epoch.add(1_u64)
        release_compaction_lease
        @gossip_node.set_key(KEY_DRAINING, "true")
        @gossip_node.gossip_now
        @gossip_node.leave
      end

      # Gracefully departs the cluster by marking draining, releasing any held lease,
      # and broadcasting an explicit SWIM `Leave` message to peers.
      def leave : Nil
        @draining.set(1)
        @topology_epoch.add(1_u64)
        release_compaction_lease
        @gossip_node.set_key(KEY_DRAINING, "true")
        @gossip_node.leave
      end

      # Returns `true` if this node has entered graceful draining or left the cluster.
      def draining? : Bool
        @draining.get == 1
      end

      # Cleanly stops seed re-resolution, releases held leases, stops the gossip engine,
      # and closes sockets. Idempotent.
      def shutdown : Nil
        stop_seed_refresh_loop
        release_compaction_lease
        @gossip_node.shutdown
      end

      private def ensure_cache_fresh_locked : Nil
        return if @cached_epoch != 0_u64 && @cached_epoch == topology_epoch

        local_before = @topology_epoch.get
        snap = @gossip_node.topology_snapshot
        peer_states = snap.peers
        self_kv = snap.self_kv
        gossip_ver = snap.version

        peers = Array(PeerInfo).new(peer_states.size)
        peers_by_id = Hash(String, PeerInfo).new(initial_capacity: peer_states.size + 1)
        ingesters = [] of PeerInfo
        query_workers = [] of PeerInfo
        compactors = [] of PeerInfo

        peer_states.each do |state|
          next if state.kv[KEY_DRAINING]?.try(&.value) == "true"
          # Gossip can announce a node before its metadata arrives. Until then it
          # can't be reached, and its role is unknown.
          next unless query_addr = state.kv[KEY_QUERY_ADDR]?.try(&.value)

          metadata = Hash(String, String).new(initial_capacity: state.kv.size)
          state.kv.each do |k, v|
            metadata[k] = v.value
          end

          peer_role = NodeRole.from_wire_string(metadata[KEY_ROLE]?)
          peers << PeerInfo.new(
            node_id: state.node_id.id,
            query_addr: query_addr,
            gossip_addr: state.node_id.gossip_addr,
            metadata: metadata,
            role: peer_role
          )
        end
        peers.sort_by!(&.node_id)

        peers.each do |info|
          peers_by_id[info.node_id] = info
          ingesters << info if info.role.serves?(NodeRole::Ingester)
          query_workers << info if info.role.serves?(NodeRole::QueryWorker)
          compactors << info if info.role.serves?(NodeRole::Compactor)
        end

        unless draining?
          peers_by_id[@node_id] = PeerInfo.new(
            node_id: @node_id,
            query_addr: @query_addr,
            gossip_addr: @gossip_addr,
            metadata: self_kv,
            role: @role
          )
        end

        @cached_live_peers = peers
        @cached_peers_by_id = peers_by_id
        @cached_ingester_peers = ingesters
        @cached_query_worker_peers = query_workers
        @cached_compactor_peers = compactors
        @cached_ingester_ring = nil
        @cached_query_worker_ring = nil
        @cached_all_ring = nil
        @cached_compactor_ring = nil
        @cached_custom_rings.clear
        @cached_epoch = gossip_ver + local_before
      end

      private def cached_peers_for_role_locked(role : NodeRole) : Array(PeerInfo)
        case role
        when NodeRole::Ingester    then @cached_ingester_peers
        when NodeRole::QueryWorker then @cached_query_worker_peers
        when NodeRole::Compactor   then @cached_compactor_peers
        else                            @cached_live_peers.select { |peer| peer.role.serves?(role) }
        end
      end

      private def cached_hash_ring_locked?(role : NodeRole?, vnodes : Int32, include_self : Bool) : ConsistentHashRing?
        if vnodes == ConsistentHashRing::DEFAULT_VNODES && include_self
          case role
          when NodeRole::Ingester    then return @cached_ingester_ring
          when NodeRole::QueryWorker then return @cached_query_worker_ring
          when NodeRole::Compactor   then return @cached_compactor_ring
          when nil                   then return @cached_all_ring
          end
        end

        @cached_custom_rings[{role, vnodes, include_self}]?
      end

      private def hash_ring_locked(role : NodeRole?, vnodes : Int32, include_self : Bool) : ConsistentHashRing
        if vnodes == ConsistentHashRing::DEFAULT_VNODES && include_self
          case role
          when NodeRole::Ingester
            return @cached_ingester_ring ||= build_ring_locked(NodeRole::Ingester, vnodes, true)
          when NodeRole::QueryWorker
            return @cached_query_worker_ring ||= build_ring_locked(NodeRole::QueryWorker, vnodes, true)
          when NodeRole::Compactor
            return @cached_compactor_ring ||= build_ring_locked(NodeRole::Compactor, vnodes, true)
          when nil
            return @cached_all_ring ||= build_ring_locked(nil, vnodes, true)
          end
        end

        key = {role, vnodes, include_self}
        @cached_custom_rings[key] ||= build_ring_locked(role, vnodes, include_self)
      end

      private def build_ring_locked(role : NodeRole?, vnodes : Int32, include_self : Bool) : ConsistentHashRing
        node_ids = if role
                     peers = case role
                             when NodeRole::Ingester    then @cached_ingester_peers
                             when NodeRole::QueryWorker then @cached_query_worker_peers
                             when NodeRole::Compactor   then @cached_compactor_peers
                             else                            @cached_live_peers.select { |p| p.role.serves?(role) }
                             end
                     ids = peers.map(&.node_id)
                     ids << @node_id if include_self && !draining? && @role.serves?(role)
                     ids
                   else
                     ids = @cached_live_peers.map(&.node_id)
                     ids << @node_id if include_self && !draining?
                     ids
                   end
        ConsistentHashRing.new(node_ids, vnodes: vnodes)
      end

      private def ensure_compaction_lease(lm : LeaseManager) : Bool
        @lease_mutex.synchronize do
          if existing = @compaction_lease
            return true if existing.valid?
            existing.stop_renewal
            @compaction_lease = nil
          end

          acquired = lm.acquire(
            @compaction_lease_name,
            @node_id,
            ttl: @compaction_lease_ttl,
            auto_renew: true
          )
          if acquired
            @compaction_lease = acquired
            true
          else
            false
          end
        end
      end

      private def start_seed_refresh_loop : Nil
        return unless @seed_refresh_running.compare_and_set(0, 1)[1]

        spawn(name: "seed-refresh-#{@node_id}") do
          begin
            while @seed_refresh_running.get == 1
              select
              when @stop_channel.receive?
                break
              when timeout(@seed_refresh_interval)
                break unless @seed_refresh_running.get == 1
                refresh_seeds_now
              end
            end
          ensure
            @seed_refresh_running.set(0)
            @seed_done_channel.send(nil) rescue nil
          end
        end
      end

      private def stop_seed_refresh_loop : Nil
        was_running = @seed_refresh_running.swap(0) == 1
        @stop_channel.close unless @stop_channel.closed?
        if was_running
          select
          when @seed_done_channel.receive?
          when timeout(500.milliseconds)
          end
        end
      end
    end
  end
end
