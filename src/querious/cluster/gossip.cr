require "swim"
require "./seed_source"

module Querious
  module Cluster
    # Returns monotonic elapsed time since process/module start.
    def self.monotonic_now : Time::Span
      Swim.monotonic_now
    end

    alias MemberState = Swim::MemberState
    alias NodeId = Swim::NodeId
    alias VersionedValue = Swim::VersionedValue
    alias NodeState = Swim::NodeState
    alias NodeDelta = Swim::NodeDelta
    alias TopologySnapshot = Swim::TopologySnapshot
    alias EventDelegate = Swim::EventDelegate
    alias SignedEnvelope = Swim::SignedEnvelope
    alias GossipMessage = Swim::GossipMessage
    alias Syn = Swim::Syn
    alias SynAck = Swim::SynAck
    alias Ack = Swim::Ack
    alias Ping = Swim::Ping
    alias PingReq = Swim::PingReq
    alias PingAck = Swim::PingAck
    alias Leave = Swim::Leave

    # Thin `Querious::Cluster` wrapper around `Swim::Node` preserving the default
    # `"querious"` cluster ID and raising `ClusterError` on configuration/bind errors.
    class GossipNode < Swim::Node
      def initialize(
        node_id : String,
        cluster_id : String = "querious",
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
