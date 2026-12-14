require "./seed_source"
require "./gossip"

module Querious
  module Cluster
    KEY_QUERY_ADDR = "querious:query_addr"
    KEY_DRAINING   = "querious:draining"

    # Snapshot of a live peer discovered via cluster gossip.
    struct PeerInfo
      getter node_id : String
      getter query_addr : String
      getter gossip_addr : String
      getter metadata : Hash(String, String)

      def initialize(
        @node_id : String,
        @query_addr : String,
        @gossip_addr : String,
        @metadata : Hash(String, String) = {} of String => String,
      )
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
      )
      end
    end

    # High-level cluster membership facade providing live peer discovery,
    # replicated node KV metadata, graceful draining, and deterministic leaderless ownership election.
    class ClusterMembership
      getter node_id : String
      getter gossip_addr : String
      getter query_addr : String
      getter gossip_node : GossipNode

      @draining : Atomic(Int32)

      protected def initialize(
        @node_id : String,
        @gossip_addr : String,
        @query_addr : String,
        @gossip_node : GossipNode,
        initial_draining : Bool = false,
      )
        @draining = Atomic(Int32).new(initial_draining ? 1 : 0)
      end

      # Binds the gossip UDP socket, resolves seeds, and joins the cluster.
      def self.join(config : ClusterConfig) : ClusterMembership
        kv = config.initial_kv.dup
        kv[KEY_QUERY_ADDR] = config.query_addr
        kv[KEY_DRAINING] = "false" unless kv.has_key?(KEY_DRAINING)
        initial_draining = kv[KEY_DRAINING] == "true"

        gossip = GossipNode.new(
          node_id: config.node_id,
          cluster_id: config.cluster_id,
          listen_addr: config.gossip_listen_addr,
          advertise_addr: config.gossip_advertise_addr,
          seeds: [] of String,
          gossip_interval: config.gossip_interval,
          dead_node_timeout: config.dead_node_timeout,
          initial_kv: kv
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
          initial_draining: initial_draining
        )
      end

      # Sets a replicated key-value entry on this node.
      def set_key(key : String, value : String) : Nil
        if key == KEY_DRAINING
          @draining.set(value == "true" ? 1 : 0)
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
            metadata: metadata
          )
        end
        peers.sort_by!(&.node_id)
      end

      # Returns all live non-draining node IDs (including self unless draining), sorted lexicographically.
      def all_live_node_ids : Array(String)
        ids = live_peers.map(&.node_id)
        ids << @node_id unless draining?
        ids.sort!
      end

      # Leaderless deterministic compaction ownership: true iff this node is not draining
      # and has the lexicographically smallest `node_id` among self + live non-draining peers.
      def is_compaction_owner? : Bool
        return false if draining?
        all_live_node_ids.first? == @node_id
      end

      # Alias for deterministic leaderless cluster leadership.
      def is_leader? : Bool
        is_compaction_owner?
      end

      # Marks this node as draining and immediately pushes a gossip round to peers.
      def start_draining : Nil
        @draining.set(1)
        @gossip_node.set_key(KEY_DRAINING, "true")
        @gossip_node.gossip_now
      end

      def draining? : Bool
        @draining.get == 1
      end

      # Cleanly stops the gossip engine and closes sockets.
      def shutdown : Nil
        @gossip_node.shutdown
      end
    end
  end
end
