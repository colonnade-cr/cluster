require "swim"
require "./seed_source"

module Colonnade
  module Cluster
    # Returns monotonic elapsed time since process/module start.
    def self.monotonic_now : Time::Span
      Swim.monotonic_now
    end

    # Lifecycle state of a cluster member (`Alive`, `Suspect`, `Dead`, `Left`).
    alias MemberState = Swim::MemberState

    # Unique identity of a cluster member (`id`, `gossip_addr`, and `generation_id`).
    alias NodeId = Swim::NodeId

    # Replicated key-value entry tagged with a Lamport version counter.
    alias VersionedValue = Swim::VersionedValue

    # Full replicated state of a cluster member, including its `NodeId`, `MemberState`,
    # and versioned key-value map.
    alias NodeState = Swim::NodeState

    # Incremental state update exchanged during Scuttlebutt anti-entropy rounds.
    alias NodeDelta = Swim::NodeDelta

    # Point-in-time immutable snapshot of peer states, local KV entries, and topology version.
    alias TopologySnapshot = Swim::TopologySnapshot

    # Callback interface for observing SWIM membership join, update, suspect, and leave events.
    alias EventDelegate = Swim::EventDelegate

    # HMAC-authenticated wire envelope wrapping serialized gossip datagrams.
    alias SignedEnvelope = Swim::SignedEnvelope

    # Union of all SWIM/Scuttlebutt wire message variants.
    alias GossipMessage = Swim::GossipMessage

    # Anti-entropy synchronization request carrying the sender's digest.
    alias Syn = Swim::Syn

    # Anti-entropy synchronization response carrying missing deltas and receiver digest.
    alias SynAck = Swim::SynAck

    # Anti-entropy acknowledgment carrying the final set of missing deltas.
    alias Ack = Swim::Ack

    # Direct SWIM failure-detection probe message.
    alias Ping = Swim::Ping

    # Indirect SWIM failure-detection probe forwarded through an intermediary peer.
    alias PingReq = Swim::PingReq

    # Positive acknowledgment responding to a SWIM `Ping` or `PingReq`.
    alias PingAck = Swim::PingAck

    # Graceful departure announcement broadcast when a node leaves the cluster.
    alias Leave = Swim::Leave

    # Thin `Colonnade::Cluster` wrapper around `Swim::Node` preserving the default
    # `"colonnade"` cluster ID and raising `ClusterError` on configuration/bind errors.
    #
    # ```
    # node = Colonnade::Cluster::GossipNode.new(
    #   node_id: "node-1",
    #   cluster_id: "analytics",
    #   listen_addr: "127.0.0.1:0",
    # )
    # node.start
    # node.set_key("role", "ingester")
    # node.shutdown
    # ```
    class GossipNode < Swim::Node
      # Creates a new SWIM/Scuttlebutt gossip node bound to `listen_addr`.
      #
      # Raises `ClusterError` if configuration validation or UDP socket binding fails.
      def initialize(
        node_id : String,
        cluster_id : String = "colonnade",
        listen_addr : String = "127.0.0.1:0",
        advertise_addr : String? = nil,
        seeds : Array(String) = [] of String,
        seed_source : Swim::SeedSource? = nil,
        seed_refresh_interval : Time::Span = DEFAULT_SEED_REFRESH_INTERVAL,
        gossip_interval : Time::Span = 500.milliseconds,
        dead_node_timeout : Time::Span = 10.seconds,
        generation_id : Int64 = Time.utc.to_unix_ns.to_i64,
        initial_kv : Hash(String, String) = {} of String => String,
        cluster_secret : String? = nil,
        suspect_timeout : Time::Span? = nil,
        dead_evict_timeout : Time::Span = DEFAULT_DEAD_EVICT_TIMEOUT,
        replay_window : Time::Span = DEFAULT_REPLAY_WINDOW,
        max_datagram_bytes : Int32 = SAFE_DATAGRAM_BYTES,
        max_digest_entries : Int32 = DEFAULT_MAX_DIGEST_ENTRIES,
        dns_cache_ttl : Time::Span = DEFAULT_DNS_CACHE_TTL,
        active_probe : Bool = false,
        probe_interval : Time::Span? = nil,
        probe_timeout : Time::Span? = nil,
        delegate : Swim::EventDelegate? = nil,
      )
        super(
          node_id: node_id,
          cluster_id: cluster_id,
          listen_addr: listen_addr,
          advertise_addr: advertise_addr,
          seeds: seeds,
          seed_source: seed_source,
          seed_refresh_interval: seed_refresh_interval,
          gossip_interval: gossip_interval,
          dead_node_timeout: dead_node_timeout,
          generation_id: generation_id,
          initial_kv: initial_kv,
          cluster_secret: cluster_secret,
          suspect_timeout: suspect_timeout,
          dead_evict_timeout: dead_evict_timeout,
          replay_window: replay_window,
          max_datagram_bytes: max_datagram_bytes,
          max_digest_entries: max_digest_entries,
          dns_cache_ttl: dns_cache_ttl,
          active_probe: active_probe,
          probe_interval: probe_interval,
          probe_timeout: probe_timeout,
          delegate: delegate,
        )
      rescue ex : Swim::Error
        raise ClusterError.new(ex.message, cause: ex)
      end
    end
  end
end
