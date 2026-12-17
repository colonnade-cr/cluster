require "./seed_source"
require "./gossip"
require "./consistent_hash"
require "./lease"

module Querious
  module Cluster
    KEY_QUERY_ADDR = "querious:query_addr"
    KEY_DRAINING   = "querious:draining"
    KEY_ROLE       = "querious:role"

    # Workload role advertised by a node in cluster gossip KV state (`KEY_ROLE`).
    enum NodeRole
      All
      Ingester
      QueryWorker
      Compactor

      def to_wire_string : String
        case self
        when All         then "all"
        when Ingester    then "ingester"
        when QueryWorker then "query_worker"
        when Compactor   then "compactor"
        else                  "all"
        end
      end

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
      getter node_id : String
      getter query_addr : String
      getter gossip_addr : String
      getter metadata : Hash(String, String)
      getter role : NodeRole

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

    # Configuration for joining a Querious gossip cluster.
    struct ClusterConfig
      getter node_id : String
      getter cluster_id : String
      getter gossip_listen_addr : String
      getter gossip_advertise_addr : String?
      getter query_addr : String
      getter seeds : SeedSource
      getter gossip_interval : Time::Span
      getter dead_node_timeout : Time::Span
      getter initial_kv : Hash(String, String)
      getter role : NodeRole
      getter cluster_secret : String?
      getter suspect_timeout : Time::Span?
      getter dead_evict_timeout : Time::Span
      getter replay_window : Time::Span
      getter max_datagram_bytes : Int32
      getter seed_refresh_interval : Time::Span
      getter lease_manager : LeaseManager?
      getter compaction_lease_name : String
      getter compaction_lease_ttl : Time::Span

      def initialize(
        @node_id : String,
        @cluster_id : String = "querious",
        @gossip_listen_addr : String = "127.0.0.1:0",
        @gossip_advertise_addr : String? = nil,
        @query_addr : String = "127.0.0.1:4319",
        @seeds : SeedSource = SeedSource.static([] of String),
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
      )
      end
    end

    # High-level cluster membership facade providing live peer discovery, role-aware
    # topology queries, consistent-hash sharding, replicated node KV metadata, periodic
    # dynamic seed re-resolution, graceful draining/leave, and split-brain-safe
    # lease-backed (or deterministic gossip-fallback) compaction ownership.
    class ClusterMembership
      getter node_id : String
      getter gossip_addr : String
      getter query_addr : String
      getter gossip_node : GossipNode
      getter role : NodeRole
      getter lease_manager : LeaseManager?
      getter compaction_lease_name : String
      getter compaction_lease_ttl : Time::Span

      @draining : Atomic(Int32)
      @seed_source : SeedSource?
      @seed_refresh_interval : Time::Span
      @seed_refresh_running : Atomic(Int32)
      @stop_channel : Channel(Nil)
      @seed_done_channel : Channel(Nil)
      @lease_mutex : Mutex
      @compaction_lease : DistributedLease?

      protected def initialize(
        @node_id : String,
        @gossip_addr : String,
        @query_addr : String,
        @gossip_node : GossipNode,
        initial_draining : Bool = false,
        @role : NodeRole = NodeRole::All,
        @seed_source : SeedSource? = nil,
        @seed_refresh_interval : Time::Span = 30.seconds,
        @lease_manager : LeaseManager? = nil,
        @compaction_lease_name : String = "compaction",
        @compaction_lease_ttl : Time::Span = 15.seconds,
      )
        @draining = Atomic(Int32).new(initial_draining ? 1 : 0)
        @seed_refresh_running = Atomic(Int32).new(0)
        @stop_channel = Channel(Nil).new(1)
        @seed_done_channel = Channel(Nil).new(1)
        @lease_mutex = Mutex.new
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
          max_datagram_bytes: config.max_datagram_bytes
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

      # Sets a replicated key-value entry on this node.
      def set_key(key : String, value : String) : Nil
        if key == KEY_DRAINING
          @draining.set(value == "true" ? 1 : 0)
        elsif key == KEY_ROLE
          @role = NodeRole.from_wire_string(value)
        end
        @gossip_node.set_key(key, value)
      end

      # Reads a replicated key from a live peer (or self).
      def peer_key?(node_id : String, key : String) : String?
        @gossip_node.peer_key?(node_id, key)
      end

      # Returns all live non-self peers whose `KEY_DRAINING != "true"`, sorted by `node_id`.
      def live_peers : Array(PeerInfo)
        peers = [] of PeerInfo
        @gossip_node.live_peer_states.each do |state|
          next if state.kv[KEY_DRAINING]?.try(&.value) == "true"

          metadata = {} of String => String
          state.kv.each do |k, v|
            metadata[k] = v.value
          end

          peers << PeerInfo.new(
            node_id: state.node_id.id,
            query_addr: metadata[KEY_QUERY_ADDR]? || "",
            gossip_addr: state.node_id.gossip_addr,
            metadata: metadata,
            role: NodeRole.from_wire_string(metadata[KEY_ROLE]?)
          )
        end
        peers.sort_by!(&.node_id)
      end

      # Returns all live non-draining peers capable of serving `role`
      # (including `NodeRole::All` nodes), sorted by `node_id`.
      def live_peers_with_role(role : NodeRole) : Array(PeerInfo)
        live_peers.select { |peer| peer.role.serves?(role) }
      end

      def ingester_peers : Array(PeerInfo)
        live_peers_with_role(NodeRole::Ingester)
      end

      def query_worker_peers : Array(PeerInfo)
        live_peers_with_role(NodeRole::QueryWorker)
      end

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

      # Builds a `ConsistentHashRing` over currently live nodes (optionally filtered by `role`).
      def hash_ring(
        role : NodeRole? = nil,
        vnodes : Int32 = ConsistentHashRing::DEFAULT_VNODES,
        include_self : Bool = true,
      ) : ConsistentHashRing
        node_ids = if role
                     ids = live_peers_with_role(role).map(&.node_id)
                     ids << @node_id if include_self && !draining? && @role.serves?(role)
                     ids
                   else
                     ids = live_peers.map(&.node_id)
                     ids << @node_id if include_self && !draining?
                     ids
                   end
        ConsistentHashRing.new(node_ids, vnodes: vnodes)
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

      # Re-resolves the configured `SeedSource` once (non-blocking) and updates gossip seeds
      # if any peers were discovered.
      def refresh_seeds_now : Array(String)
        src = @seed_source
        return [] of String unless src

        resolved = begin
          src.resolve_once(self_advertise_addr: @gossip_addr)
        rescue ClusterError | Socket::Error | IO::Error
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
        release_compaction_lease
        @gossip_node.set_key(KEY_DRAINING, "true")
        @gossip_node.gossip_now
        @gossip_node.leave
      end

      # Gracefully departs the cluster by marking draining, releasing any held lease,
      # and broadcasting an explicit SWIM `Leave` message to peers.
      def leave : Nil
        @draining.set(1)
        release_compaction_lease
        @gossip_node.set_key(KEY_DRAINING, "true")
        @gossip_node.leave
      end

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
