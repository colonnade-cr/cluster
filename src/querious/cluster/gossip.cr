require "json"
require "socket"
require "atomic"
require "openssl/hmac"
require "crypto/subtle"
require "random/secure"
require "./seed_source"

module Querious
  module Cluster
    private MONO_EPOCH = Time.instant

    # Returns monotonic elapsed time since process/module start without deprecated `Time.monotonic`.
    def self.monotonic_now : Time::Span
      Time.instant - MONO_EPOCH
    end

    # SWIM membership lifecycle state for a cluster node.
    enum MemberState
      Alive
      Suspect
      Dead
      Left

      # Precedence order at equal incarnation: Left > Dead > Suspect > Alive.
      def precedence : Int32
        case self
        when Alive   then 0
        when Suspect then 1
        when Dead    then 2
        when Left    then 3
        else              0
        end
      end
    end

    # Unique identity of a cluster member across restarts.
    struct NodeId
      include JSON::Serializable

      getter id : String
      getter generation_id : Int64
      getter gossip_addr : String

      def initialize(@id : String, @generation_id : Int64, @gossip_addr : String)
      end
    end

    # A single key-value entry tagged with a monotonically increasing version per node.
    struct VersionedValue
      include JSON::Serializable

      getter value : String
      getter version : Int64

      def initialize(@value : String, @version : Int64)
      end
    end

    # Replicated per-node state maintained by the SWIM/Scuttlebutt gossip engine.
    class NodeState
      getter node_id : NodeId
      property heartbeat : Int64
      property max_version : Int64
      getter kv : Hash(String, VersionedValue)
      property last_seen_mono : Time::Span
      property state : MemberState
      property incarnation : UInt64
      property state_changed_mono : Time::Span

      def initialize(
        @node_id : NodeId,
        @heartbeat : Int64 = 0_i64,
        @max_version : Int64 = 0_i64,
        @kv : Hash(String, VersionedValue) = {} of String => VersionedValue,
        @last_seen_mono : Time::Span = Cluster.monotonic_now,
        @state : MemberState = MemberState::Alive,
        @incarnation : UInt64 = 0_u64,
        state_changed_mono : Time::Span? = nil,
      )
        @state_changed_mono = state_changed_mono || @last_seen_mono
      end

      def clone : NodeState
        NodeState.new(
          node_id: @node_id,
          heartbeat: @heartbeat,
          max_version: @max_version,
          kv: @kv.dup,
          last_seen_mono: @last_seen_mono,
          state: @state,
          incarnation: @incarnation,
          state_changed_mono: @state_changed_mono
        )
      end
    end

    # Delta carrying KV entries newer than a remote peer's digest plus SWIM membership state.
    struct NodeDelta
      include JSON::Serializable

      getter node_id : NodeId
      getter heartbeat : Int64
      getter max_version : Int64
      getter kv : Hash(String, VersionedValue)
      getter state : MemberState = MemberState::Alive
      getter incarnation : UInt64 = 0_u64

      def initialize(
        @node_id : NodeId,
        @heartbeat : Int64,
        @max_version : Int64,
        @kv : Hash(String, VersionedValue),
        @state : MemberState = MemberState::Alive,
        @incarnation : UInt64 = 0_u64,
      )
      end
    end

    # Authenticated and replay-protected UDP envelope using HMAC-SHA256.
    #
    # When `cluster_secret` is configured on `GossipNode`, all outgoing datagrams are
    # wrapped in a `SignedEnvelope` and all unsigned, tampered, expired, or replayed
    # incoming datagrams are rejected using constant-time MAC comparison.
    struct SignedEnvelope
      include JSON::Serializable

      CURRENT_VERSION = 1

      getter version : Int32 = CURRENT_VERSION
      getter timestamp_ms : Int64
      getter nonce : String
      getter payload : String
      getter mac : String

      def initialize(
        @timestamp_ms : Int64,
        @nonce : String,
        @payload : String,
        @mac : String,
        @version : Int32 = CURRENT_VERSION,
      )
      end

      def self.compute_mac(
        secret : String,
        version : Int32,
        timestamp_ms : Int64,
        nonce : String,
        payload : String,
      ) : String
        canonical = "v#{version}\0#{timestamp_ms}\0#{nonce}\0#{payload}"
        OpenSSL::HMAC.hexdigest(OpenSSL::Algorithm::SHA256, secret, canonical)
      end

      def self.seal(
        payload : String,
        secret : String,
        timestamp_ms : Int64 = Time.utc.to_unix_ms,
        nonce : String = Random::Secure.hex(16),
      ) : SignedEnvelope
        mac = compute_mac(secret, CURRENT_VERSION, timestamp_ms, nonce, payload)
        new(
          timestamp_ms: timestamp_ms,
          nonce: nonce,
          payload: payload,
          mac: mac,
          version: CURRENT_VERSION
        )
      end

      def verify_mac(secret : String) : Bool
        return false unless @version == CURRENT_VERSION
        expected = SignedEnvelope.compute_mac(secret, @version, @timestamp_ms, @nonce, @payload)
        Crypto::Subtle.constant_time_compare(expected, @mac)
      end
    end

    # Base type for compact JSON UDP gossip and SWIM wire messages.
    abstract struct GossipMessage
      include JSON::Serializable

      use_json_discriminator "type", {
        syn:      Syn,
        syn_ack:  SynAck,
        ack:      Ack,
        ping:     Ping,
        ping_req: PingReq,
        ping_ack: PingAck,
        leave:    Leave,
      }

      getter cluster_id : String
      getter sender : NodeId
    end

    struct Syn < GossipMessage
      getter type : String = "syn"
      getter digest : Hash(String, Int64)
      getter events : Array(NodeDelta) = [] of NodeDelta

      def initialize(
        @cluster_id : String,
        @sender : NodeId,
        @digest : Hash(String, Int64),
        @events : Array(NodeDelta) = [] of NodeDelta,
      )
      end
    end

    struct SynAck < GossipMessage
      getter type : String = "syn_ack"
      getter digest : Hash(String, Int64)
      getter delta : Array(NodeDelta)

      def initialize(
        @cluster_id : String,
        @sender : NodeId,
        @digest : Hash(String, Int64),
        @delta : Array(NodeDelta),
      )
      end
    end

    struct Ack < GossipMessage
      getter type : String = "ack"
      getter delta : Array(NodeDelta)

      def initialize(
        @cluster_id : String,
        @sender : NodeId,
        @delta : Array(NodeDelta),
      )
      end
    end

    # Direct SWIM health probe sent to verify whether `target_id` is reachable.
    struct Ping < GossipMessage
      getter type : String = "ping"
      getter seq : UInt64
      getter target_id : String

      def initialize(
        @cluster_id : String,
        @sender : NodeId,
        @seq : UInt64,
        @target_id : String,
      )
      end
    end

    # Indirect SWIM probe request asking a live intermediary peer to ping `target`.
    struct PingReq < GossipMessage
      getter type : String = "ping_req"
      getter seq : UInt64
      getter target : NodeId
      getter requester_addr : String

      def initialize(
        @cluster_id : String,
        @sender : NodeId,
        @seq : UInt64,
        @target : NodeId,
        @requester_addr : String,
      )
      end
    end

    # Direct or relayed SWIM probe acknowledgement confirming `target_id` is alive.
    struct PingAck < GossipMessage
      getter type : String = "ping_ack"
      getter seq : UInt64
      getter target_id : String
      getter incarnation : UInt64

      def initialize(
        @cluster_id : String,
        @sender : NodeId,
        @seq : UInt64,
        @target_id : String,
        @incarnation : UInt64,
      )
      end
    end

    # Explicit graceful departure announcement broadcast on `leave` / `start_draining`.
    struct Leave < GossipMessage
      getter type : String = "leave"
      getter incarnation : UInt64

      def initialize(
        @cluster_id : String,
        @sender : NodeId,
        @incarnation : UInt64 = 0_u64,
      )
      end
    end

    # Pure-Crystal hardened SWIM + Scuttlebutt gossip engine over UDP.
    #
    # Features:
    # - 3-way `Syn` -> `SynAck` -> `Ack` exchanges carrying compact version digests and KV deltas
    # - True SWIM failure detection (`Alive` -> `Suspect` -> `Dead` / `Left`), incarnation
    #   counters, indirect probing (`PingReq` / `Ping` / `PingAck`), and self-refutation
    # - Optional HMAC-SHA256 authenticated & replay-protected UDP envelopes (`cluster_secret`)
    # - Dead/Left peer TTL eviction to prevent unbounded memory growth under pod churn
    # - Automatic datagram chunking under `SAFE_DATAGRAM_BYTES` (32 KiB)
    # - Graceful `Leave` broadcast and epidemic dissemination
    class GossipNode
      MAX_DATAGRAM_BYTES         = 65_535
      SAFE_DATAGRAM_BYTES        = 32_768
      MIN_DATAGRAM_BYTES         =    512
      DEFAULT_FANOUT             =      2
      INDIRECT_PROBE_FANOUT      =      2
      DEFAULT_DEAD_EVICT_TIMEOUT = 5.minutes
      DEFAULT_REPLAY_WINDOW      = 30.seconds
      DISSEMINATION_RETRANSMITS  = 4

      private struct PendingRelay
        getter orig_seq : UInt64
        getter requester_addr : Socket::IPAddress
        getter target_id : String
        getter created_mono : Time::Span

        def initialize(
          @orig_seq : UInt64,
          @requester_addr : Socket::IPAddress,
          @target_id : String,
          @created_mono : Time::Span,
        )
        end
      end

      private class DisseminationEntry
        property delta : NodeDelta
        property remaining : Int32

        def initialize(@delta : NodeDelta, @remaining : Int32)
        end
      end

      getter node_id : NodeId
      getter cluster_id : String
      getter bound_addr : String
      getter gossip_interval : Time::Span
      getter dead_node_timeout : Time::Span
      getter suspect_timeout : Time::Span
      getter dead_evict_timeout : Time::Span
      getter replay_window : Time::Span
      getter max_datagram_bytes : Int32

      @socket : UDPSocket
      @socket_family : Socket::Family
      @mutex : Mutex
      @nodes : Hash(String, NodeState)
      @seed_addrs : Array(String)
      @cluster_secret : String?
      @suspect_threshold : Time::Span
      @seen_nonces : Hash(String, Time::Span)
      @pending_relays : Hash(UInt64, PendingRelay)
      @dissemination_queue : Hash(String, DisseminationEntry)
      @probe_seq : UInt64
      @running : Atomic(Int32)
      @started : Atomic(Int32)
      @rejected_datagrams : Atomic(Int64)
      @datagrams_chunked : Atomic(Int64)
      @stop_channel : Channel(Nil)
      @done_channel : Channel(Nil)
      @rng : Random
      @tick_count : Int64

      def initialize(
        node_id : String,
        @cluster_id : String = "querious",
        listen_addr : String = "127.0.0.1:0",
        advertise_addr : String? = nil,
        seeds : Array(String) = [] of String,
        @gossip_interval : Time::Span = 500.milliseconds,
        @dead_node_timeout : Time::Span = 10.seconds,
        generation_id : Int64 = Time.utc.to_unix_ns.to_i64,
        initial_kv : Hash(String, String) = {} of String => String,
        cluster_secret : String? = nil,
        suspect_timeout : Time::Span? = nil,
        @dead_evict_timeout : Time::Span = DEFAULT_DEAD_EVICT_TIMEOUT,
        @replay_window : Time::Span = DEFAULT_REPLAY_WINDOW,
        max_datagram_bytes : Int32 = SAFE_DATAGRAM_BYTES,
      )
        if cluster_secret && cluster_secret.empty?
          raise ClusterError.new("cluster_secret cannot be an empty string (pass nil to disable authentication)")
        end
        if max_datagram_bytes < MIN_DATAGRAM_BYTES || max_datagram_bytes > MAX_DATAGRAM_BYTES
          raise ClusterError.new("max_datagram_bytes must be between #{MIN_DATAGRAM_BYTES} and #{MAX_DATAGRAM_BYTES}")
        end

        @cluster_secret = cluster_secret
        @max_datagram_bytes = max_datagram_bytes

        if explicit_suspect = suspect_timeout
          @suspect_timeout = explicit_suspect
          remaining = @dead_node_timeout - explicit_suspect
          @suspect_threshold = remaining > Time::Span::ZERO ? remaining : @dead_node_timeout
        else
          half = @dead_node_timeout / 2
          @suspect_timeout = half
          @suspect_threshold = @dead_node_timeout - half
        end

        bind_ip, bind_port = Cluster.resolve_host_port(listen_addr)
        @socket_family = bind_ip.includes?(':') ? Socket::Family::INET6 : Socket::Family::INET
        @socket = UDPSocket.new(@socket_family)
        begin
          @socket.bind(bind_ip, bind_port)
        rescue ex : Socket::Error
          @socket.close
          raise ClusterError.new("Failed to bind gossip UDP socket on '#{listen_addr}': #{ex.message}")
        end

        local = @socket.local_address
        @bound_addr = Cluster.format_host_port(local.address, local.port)
        effective_advertise = advertise_addr.try(&.strip)
        effective_advertise = @bound_addr if effective_advertise.nil? || effective_advertise.empty?

        @node_id = NodeId.new(node_id, generation_id, effective_advertise)
        @mutex = Mutex.new
        @nodes = {} of String => NodeState
        @seen_nonces = {} of String => Time::Span
        @pending_relays = {} of UInt64 => PendingRelay
        @dissemination_queue = {} of String => DisseminationEntry
        @probe_seq = 0_u64
        @running = Atomic(Int32).new(0)
        @started = Atomic(Int32).new(0)
        @rejected_datagrams = Atomic(Int64).new(0_i64)
        @datagrams_chunked = Atomic(Int64).new(0_i64)
        @stop_channel = Channel(Nil).new(2)
        @done_channel = Channel(Nil).new(2)
        @rng = Random.new
        @tick_count = 0_i64

        now = Cluster.monotonic_now
        self_state = NodeState.new(
          @node_id,
          heartbeat: 0_i64,
          max_version: 0_i64,
          last_seen_mono: now,
          state: MemberState::Alive,
          incarnation: 0_u64,
          state_changed_mono: now
        )
        initial_kv.each do |k, v|
          self_state.max_version += 1
          self_state.kv[k] = VersionedValue.new(v, self_state.max_version)
        end
        @nodes[@node_id.id] = self_state

        @seed_addrs = SeedSource.filter_seeds(seeds, @node_id.gossip_addr)
        @seed_addrs.reject! { |addr| addr == @bound_addr }
      end

      def running? : Bool
        @running.get == 1
      end

      def authenticated? : Bool
        !@cluster_secret.nil?
      end

      def rejected_datagrams : Int64
        @rejected_datagrams.get
      end

      def datagrams_chunked : Int64
        @datagrams_chunked.get
      end

      def incarnation : UInt64
        @mutex.synchronize { @nodes[@node_id.id].incarnation }
      end

      def peer_incarnation(node_id : String) : UInt64?
        @mutex.synchronize { @nodes[node_id]?.try(&.incarnation) }
      end

      def member_state(node_id : String) : MemberState?
        @mutex.synchronize { @nodes[node_id]?.try(&.state) }
      end

      def tracked_node_count : Int32
        @mutex.synchronize { @nodes.size }
      end

      def seed_addrs : Array(String)
        @mutex.synchronize { @seed_addrs.dup }
      end

      def update_seeds(seeds : Array(String)) : Nil
        filtered = SeedSource.filter_seeds(seeds, @node_id.gossip_addr)
        filtered.reject! { |addr| addr == @bound_addr }
        @mutex.synchronize do
          @seed_addrs = filtered
        end
      end

      # Starts the UDP receiver fiber and periodic gossip tick fiber.
      def start : Nil
        return unless @started.compare_and_set(0, 1)[1]
        @running.set(1)

        spawn(name: "gossip-recv-#{@node_id.id}") do
          receive_loop
        ensure
          @done_channel.send(nil) rescue nil
        end

        spawn(name: "gossip-tick-#{@node_id.id}") do
          gossip_loop
        ensure
          @done_channel.send(nil) rescue nil
        end
      end

      # Sets a versioned key on the local node's replicated state.
      def set_key(key : String, value : String) : Nil
        @mutex.synchronize do
          self_state = @nodes[@node_id.id]
          self_state.max_version += 1
          self_state.kv[key] = VersionedValue.new(value, self_state.max_version)
          self_state.last_seen_mono = Cluster.monotonic_now
        end
      end

      # Reads a key from the local node's state.
      def get_key?(key : String) : String?
        @mutex.synchronize do
          @nodes[@node_id.id].kv[key]?.try(&.value)
        end
      end

      # Reads a key from a live peer (or self). Returns nil if peer is unknown, dead, or left.
      def peer_key?(node_id : String, key : String) : String?
        now = Cluster.monotonic_now
        @mutex.synchronize do
          state = @nodes[node_id]?
          return nil unless state
          return nil unless node_live_locked?(state, now)
          state.kv[key]?.try(&.value)
        end
      end

      # Returns snapshots of all currently live non-self peers (Alive or Suspect within window).
      def live_peer_states : Array(NodeState)
        now = Cluster.monotonic_now
        result = [] of NodeState
        @mutex.synchronize do
          @nodes.each_value do |state|
            next if state.node_id.id == @node_id.id
            next unless node_live_locked?(state, now)
            result << state.clone
          end
        end
        result
      end

      # Returns node IDs of peers currently in `MemberState::Suspect`.
      def suspect_peer_ids : Array(String)
        result = [] of String
        @mutex.synchronize do
          @nodes.each_value do |state|
            next if state.node_id.id == @node_id.id
            result << state.node_id.id if state.state == MemberState::Suspect
          end
        end
        result.sort!
      end

      # Returns node IDs of peers that have been declared `MemberState::Dead`
      # (or have exceeded `dead_node_timeout`).
      def dead_peer_ids : Array(String)
        now = Cluster.monotonic_now
        result = [] of String
        @mutex.synchronize do
          @nodes.each_value do |state|
            next if state.node_id.id == @node_id.id
            next if state.state == MemberState::Left
            next if node_live_locked?(state, now)
            result << state.node_id.id
          end
        end
        result.sort!
      end

      # Returns node IDs of peers that gracefully departed via `Leave`.
      def left_peer_ids : Array(String)
        result = [] of String
        @mutex.synchronize do
          @nodes.each_value do |state|
            next if state.node_id.id == @node_id.id
            result << state.node_id.id if state.state == MemberState::Left
          end
        end
        result.sort!
      end

      # Immediately pushes a gossip Syn round to all currently live peers (and configured seeds).
      def gossip_now : Nil
        return unless running?

        targets, syn = @mutex.synchronize do
          now = Cluster.monotonic_now
          self_state = @nodes[@node_id.id]
          return if self_state.state == MemberState::Left
          bump_self_heartbeat_locked(now)
          addrs = all_peer_and_seed_addrs_locked(now)
          events = collect_dissemination_events_locked(decrement: false)
          {addrs, build_sized_syn(compute_digest_locked(now), events)}
        end

        send_message_to_targets(targets, syn)
      end

      # Marks this node as `MemberState::Left` and broadcasts a `Leave` message to all
      # live peers and seeds so peers remove this node cleanly without waiting for failure timeouts.
      def leave : Nil
        targets, leave_msg = @mutex.synchronize do
          now = Cluster.monotonic_now
          self_state = @nodes[@node_id.id]
          self_state.state = MemberState::Left
          self_state.state_changed_mono = now
          addrs = all_peer_and_seed_addrs_locked(now)
          {addrs, Leave.new(@cluster_id, @node_id, self_state.incarnation)}
        end

        return unless running?
        send_message_to_targets(targets, leave_msg)
      end

      # Triggers a SWIM indirect probe (`PingReq` via live intermediaries + direct `Ping`)
      # for `target_node_id`. Useful for active health checks and deterministic testing.
      def probe_peer(target_node_id : String) : Bool
        return false unless running?

        direct_ping : {String, Ping}? = nil
        indirect_reqs = [] of {String, PingReq}

        @mutex.synchronize do
          target_state = @nodes[target_node_id]?
          return false unless target_state
          return false if target_node_id == @node_id.id

          seq = next_probe_seq_locked
          direct_ping = {target_state.node_id.gossip_addr, Ping.new(@cluster_id, @node_id, seq, target_node_id)}

          intermediaries = select_indirect_probers_locked(target_node_id)
          intermediaries.each do |proxy_addr|
            req_seq = next_probe_seq_locked
            indirect_reqs << {
              proxy_addr,
              PingReq.new(@cluster_id, @node_id, req_seq, target_state.node_id, @node_id.gossip_addr),
            }
          end
        end

        if dp = direct_ping
          send_message_to_addr(dp[1], dp[0])
        end
        indirect_reqs.each do |(addr, req)|
          send_message_to_addr(req, addr)
        end
        true
      end

      # Stops background fibers and closes the UDP socket cleanly. Idempotent.
      def shutdown : Nil
        was_running = @running.swap(0) == 1
        @stop_channel.close unless @stop_channel.closed?
        @socket.close unless @socket.closed?

        if was_running && @started.get == 1
          2.times do
            select
            when @done_channel.receive?
            when timeout(500.milliseconds)
            end
          end
        end
      end

      private def gossip_loop : Nil
        # Trigger an immediate initial gossip round so joins converge quickly.
        gossip_tick

        while running?
          select
          when @stop_channel.receive?
            break
          when timeout(@gossip_interval)
            break unless running?
            gossip_tick
          end
        end
      end

      private def gossip_tick : Nil
        targets = [] of String
        syn : Syn? = nil
        direct_pings = [] of {String, Ping}
        indirect_reqs = [] of {String, PingReq}

        @mutex.synchronize do
          now = Cluster.monotonic_now
          @tick_count += 1

          prune_expired_nonces_locked(now)
          prune_pending_relays_locked(now)
          evict_expired_dead_nodes_locked(now)

          self_state = @nodes[@node_id.id]
          return if self_state.state == MemberState::Left

          bump_self_heartbeat_locked(now)
          run_failure_detection_locked(now, direct_pings, indirect_reqs)

          targets = select_gossip_targets_locked(now)
          events = collect_dissemination_events_locked(decrement: true)
          syn = build_sized_syn(compute_digest_locked(now), events)
        end

        if msg = syn
          send_message_to_targets(targets, msg)
        end
        direct_pings.each do |(addr, ping)|
          send_message_to_addr(ping, addr)
        end
        indirect_reqs.each do |(addr, req)|
          send_message_to_addr(req, addr)
        end
      end

      private def receive_loop : Nil
        buf = Bytes.new(MAX_DATAGRAM_BYTES)
        while running?
          begin
            bytes_read, remote_addr = @socket.receive(buf)
          rescue IO::Error | Socket::Error
            break unless running?
            next
          end

          next if bytes_read <= 0
          payload = String.new(buf[0, bytes_read])
          handle_datagram(payload, remote_addr)
        end
      end

      private def handle_datagram(raw_payload : String, remote_addr : Socket::IPAddress) : Nil
        now = Cluster.monotonic_now
        inner_json = decode_wire(raw_payload, now)
        unless inner_json
          @rejected_datagrams.add(1_i64)
          return
        end

        msg = begin
          GossipMessage.from_json(inner_json)
        rescue JSON::ParseException | JSON::SerializableError
          @rejected_datagrams.add(1_i64)
          return
        end

        return unless msg.cluster_id == @cluster_id
        return if msg.sender.id == @node_id.id

        replies = [] of {Socket::IPAddress, GossipMessage}
        outbound_addrs = [] of {String, GossipMessage}

        @mutex.synchronize do
          case msg
          when Syn
            record_sender_locked(msg.sender, now)
            refuted = msg.events.empty? ? false : apply_delta_locked(msg.events, now)
            delta = compute_delta_locked(msg.digest, msg.sender.id, now)
            ensure_self_refutation_delta_locked(delta) if refuted
            digest = compute_digest_locked(now)
            chunked = build_chunked_syn_ack(digest, delta)
            chunked.each { |m| replies << {remote_addr, m} }
          when SynAck
            record_sender_locked(msg.sender, now)
            refuted = apply_delta_locked(msg.delta, now)
            delta = compute_delta_locked(msg.digest, msg.sender.id, now)
            ensure_self_refutation_delta_locked(delta) if refuted
            chunked = build_chunked_acks(delta)
            chunked.each { |m| replies << {remote_addr, m} }
          when Ack
            record_sender_locked(msg.sender, now)
            refuted = apply_delta_locked(msg.delta, now)
            if refuted
              # Immediately push our incremented incarnation back to the sender.
              replies << {remote_addr, Ack.new(@cluster_id, @node_id, [build_self_refutation_delta_locked])}
            end
          when Ping
            record_sender_locked(msg.sender, now)
            self_state = @nodes[@node_id.id]
            if msg.target_id == @node_id.id && self_state.state != MemberState::Left
              replies << {
                remote_addr,
                PingAck.new(@cluster_id, @node_id, msg.seq, @node_id.id, self_state.incarnation),
              }
            end
          when PingReq
            record_sender_locked(msg.sender, now)
            self_state = @nodes[@node_id.id]
            if msg.target.id == @node_id.id && self_state.state != MemberState::Left
              replies << {
                remote_addr,
                PingAck.new(@cluster_id, @node_id, msg.seq, @node_id.id, self_state.incarnation),
              }
            elsif msg.target.id != @node_id.id &&
                  msg.target.gossip_addr != @bound_addr &&
                  msg.target.gossip_addr != @node_id.gossip_addr
              relay_seq = next_probe_seq_locked
              @pending_relays[relay_seq] = PendingRelay.new(
                orig_seq: msg.seq,
                requester_addr: remote_addr,
                target_id: msg.target.id,
                created_mono: now
              )
              outbound_addrs << {
                msg.target.gossip_addr,
                Ping.new(@cluster_id, @node_id, relay_seq, msg.target.id),
              }
            end
          when PingAck
            record_sender_locked(msg.sender, now)
            mark_target_alive_from_ack_locked(msg.target_id, msg.incarnation, now)
            if relay = @pending_relays.delete(msg.seq)
              if relay.target_id == msg.target_id
                replies << {
                  relay.requester_addr,
                  PingAck.new(@cluster_id, @node_id, relay.orig_seq, msg.target_id, msg.incarnation),
                }
              end
            end
          when Leave
            apply_leave_locked(msg.sender, msg.incarnation, now)
          end
        end

        replies.each do |(addr, resp)|
          send_to_ip_address(resp, addr)
        end
        outbound_addrs.each do |(addr, out_msg)|
          send_message_to_addr(out_msg, addr)
        end
      end

      private def encode_wire(msg : GossipMessage) : String
        json = msg.to_json
        if secret = @cluster_secret
          SignedEnvelope.seal(json, secret).to_json
        else
          json
        end
      end

      private def decode_wire(raw : String, now_mono : Time::Span) : String?
        secret = @cluster_secret
        return raw unless secret

        env = begin
          SignedEnvelope.from_json(raw)
        rescue JSON::ParseException | JSON::SerializableError
          return nil
        end

        now_ms = Time.utc.to_unix_ms
        window_ms = @replay_window.total_milliseconds.to_i64
        return nil if (now_ms - env.timestamp_ms).abs > window_ms
        return nil unless env.verify_mac(secret)
        return nil if env.nonce.empty?

        replay = @mutex.synchronize do
          prune_expired_nonces_locked(now_mono) if @seen_nonces.size > 4096
          if @seen_nonces.has_key?(env.nonce)
            true
          else
            @seen_nonces[env.nonce] = now_mono
            false
          end
        end
        return nil if replay

        env.payload
      end

      private def prune_expired_nonces_locked(now : Time::Span) : Nil
        return if @seen_nonces.empty?
        @seen_nonces.reject! { |_nonce, seen_at| (now - seen_at) > @replay_window }
      end

      private def prune_pending_relays_locked(now : Time::Span) : Nil
        return if @pending_relays.empty?
        max_age = @suspect_timeout * 2
        max_age = 5.seconds if max_age < 5.seconds
        @pending_relays.reject! { |_seq, relay| (now - relay.created_mono) > max_age }
      end

      private def evict_expired_dead_nodes_locked(now : Time::Span) : Nil
        evicted = [] of String
        @nodes.each do |id, state|
          next if id == @node_id.id
          next unless state.state == MemberState::Dead || state.state == MemberState::Left
          if (now - state.state_changed_mono) >= @dead_evict_timeout
            evicted << id
          end
        end
        evicted.each do |id|
          @nodes.delete(id)
          @dissemination_queue.delete(id)
        end
      end

      private def run_failure_detection_locked(
        now : Time::Span,
        direct_pings : Array({String, Ping}),
        indirect_reqs : Array({String, PingReq}),
      ) : Nil
        @nodes.each_value do |state|
          next if state.node_id.id == @node_id.id

          case state.state
          when MemberState::Alive
            if (now - state.last_seen_mono) >= @suspect_threshold
              state.state = MemberState::Suspect
              state.state_changed_mono = now
              enqueue_state_event_locked(state)

              # Direct ping + indirect PingReq probes before declaring Dead.
              seq = next_probe_seq_locked
              direct_pings << {
                state.node_id.gossip_addr,
                Ping.new(@cluster_id, @node_id, seq, state.node_id.id),
              }
              select_indirect_probers_locked(state.node_id.id).each do |proxy_addr|
                req_seq = next_probe_seq_locked
                indirect_reqs << {
                  proxy_addr,
                  PingReq.new(@cluster_id, @node_id, req_seq, state.node_id, @node_id.gossip_addr),
                }
              end
            end
          when MemberState::Suspect
            if (now - state.state_changed_mono) >= @suspect_timeout
              state.state = MemberState::Dead
              state.state_changed_mono = now
              enqueue_state_event_locked(state)
            end
          else
            # Dead / Left handled by TTL eviction
          end
        end
      end

      private def select_indirect_probers_locked(exclude_node_id : String) : Array(String)
        candidates = [] of String
        @nodes.each_value do |state|
          next if state.node_id.id == @node_id.id
          next if state.node_id.id == exclude_node_id
          next unless state.state == MemberState::Alive
          addr = state.node_id.gossip_addr
          next if addr == @bound_addr || addr == @node_id.gossip_addr
          candidates << addr
        end
        return candidates if candidates.size <= INDIRECT_PROBE_FANOUT
        candidates.shuffle(@rng).first(INDIRECT_PROBE_FANOUT)
      end

      private def next_probe_seq_locked : UInt64
        @probe_seq += 1_u64
        @probe_seq
      end

      private def enqueue_state_event_locked(state : NodeState) : Nil
        delta = NodeDelta.new(
          node_id: state.node_id,
          heartbeat: state.heartbeat,
          max_version: state.max_version,
          kv: {} of String => VersionedValue,
          state: state.state,
          incarnation: state.incarnation
        )
        @dissemination_queue[state.node_id.id] = DisseminationEntry.new(delta, DISSEMINATION_RETRANSMITS)
      end

      private def collect_dissemination_events_locked(decrement : Bool) : Array(NodeDelta)
        return [] of NodeDelta if @dissemination_queue.empty?
        events = [] of NodeDelta
        to_delete = [] of String
        @dissemination_queue.each do |id, entry|
          events << entry.delta
          if decrement
            entry.remaining -= 1
            to_delete << id if entry.remaining <= 0
          end
        end
        to_delete.each { |id| @dissemination_queue.delete(id) }
        events
      end

      private def bump_self_heartbeat_locked(now : Time::Span) : Nil
        self_state = @nodes[@node_id.id]
        self_state.heartbeat += 1
        self_state.max_version += 1
        self_state.last_seen_mono = now
      end

      private def node_live_locked?(state : NodeState, now : Time::Span) : Bool
        if state.node_id.id == @node_id.id
          return state.state != MemberState::Left
        end

        case state.state
        when MemberState::Dead, MemberState::Left
          false
        when MemberState::Suspect
          (now - state.state_changed_mono) < @suspect_timeout
        when MemberState::Alive
          (now - state.last_seen_mono) < @dead_node_timeout
        else
          false
        end
      end

      private def all_peer_and_seed_addrs_locked(now : Time::Span) : Array(String)
        addrs = Set(String).new
        @nodes.each_value do |state|
          next if state.node_id.id == @node_id.id
          next unless node_live_locked?(state, now)
          addrs << state.node_id.gossip_addr
        end
        @seed_addrs.each { |seed| addrs << seed }
        addrs.delete(@bound_addr)
        addrs.delete(@node_id.gossip_addr)
        addrs.to_a
      end

      private def select_gossip_targets_locked(now : Time::Span) : Array(String)
        live_addrs = [] of String
        @nodes.each_value do |state|
          next if state.node_id.id == @node_id.id
          next unless node_live_locked?(state, now)
          addr = state.node_id.gossip_addr
          next if addr == @bound_addr || addr == @node_id.gossip_addr
          live_addrs << addr
        end

        targets = [] of String
        unless live_addrs.empty?
          shuffled = live_addrs.shuffle(@rng)
          targets.concat(shuffled.first(DEFAULT_FANOUT))
        end

        # Always contact seeds when we have no live peers; otherwise probe unconnected seeds periodically
        # so network partitions and staggered cluster startups heal automatically.
        if live_addrs.empty?
          @seed_addrs.each do |seed|
            targets << seed unless targets.includes?(seed)
          end
        elsif !@seed_addrs.empty?
          unconnected_seeds = @seed_addrs.reject { |s| live_addrs.includes?(s) }
          if !unconnected_seeds.empty?
            seed = unconnected_seeds[@rng.rand(unconnected_seeds.size)]
            targets << seed unless targets.includes?(seed)
          elsif @tick_count % 3 == 0
            seed = @seed_addrs[@rng.rand(@seed_addrs.size)]
            targets << seed unless targets.includes?(seed)
          end
        end

        targets
      end

      private def record_sender_locked(sender : NodeId, now : Time::Span) : Nil
        existing = @nodes[sender.id]?
        if existing.nil? || sender.generation_id > existing.node_id.generation_id
          @nodes[sender.id] = NodeState.new(
            node_id: sender,
            heartbeat: 0_i64,
            max_version: 0_i64,
            last_seen_mono: now,
            state: MemberState::Alive,
            incarnation: 0_u64,
            state_changed_mono: now
          )
        elsif sender.generation_id == existing.node_id.generation_id
          return if existing.state == MemberState::Left
          if existing.state == MemberState::Alive
            existing.last_seen_mono = now
          elsif existing.state == MemberState::Suspect
            # Direct communication proves reachability -> clear suspicion.
            existing.state = MemberState::Alive
            existing.last_seen_mono = now
            existing.state_changed_mono = now
            @dissemination_queue.delete(sender.id)
          end
        end
      end

      private def mark_target_alive_from_ack_locked(target_id : String, inc : UInt64, now : Time::Span) : Nil
        return if target_id == @node_id.id
        state = @nodes[target_id]?
        return unless state
        return if state.state == MemberState::Left

        if inc > state.incarnation
          state.incarnation = inc
        end
        if state.state == MemberState::Suspect || state.state == MemberState::Alive ||
           (state.state == MemberState::Dead && inc >= state.incarnation)
          changed = state.state != MemberState::Alive
          state.state = MemberState::Alive
          state.last_seen_mono = now
          if changed
            state.state_changed_mono = now
            @dissemination_queue.delete(target_id)
          end
        end
      end

      private def apply_leave_locked(sender : NodeId, inc : UInt64, now : Time::Span) : Nil
        existing = @nodes[sender.id]?
        if existing.nil? || sender.generation_id > existing.node_id.generation_id
          state = NodeState.new(
            node_id: sender,
            heartbeat: 0_i64,
            max_version: 0_i64,
            last_seen_mono: now,
            state: MemberState::Left,
            incarnation: inc,
            state_changed_mono: now
          )
          @nodes[sender.id] = state
          enqueue_state_event_locked(state)
        elsif sender.generation_id == existing.node_id.generation_id
          if existing.state != MemberState::Left || inc > existing.incarnation
            existing.state = MemberState::Left
            existing.incarnation = inc if inc > existing.incarnation
            existing.state_changed_mono = now
            enqueue_state_event_locked(existing)
          end
        end
      end

      private def compute_digest_locked(now : Time::Span) : Hash(String, Int64)
        digest = {} of String => Int64
        @nodes.each_value do |state|
          next unless node_live_locked?(state, now)
          # Omit nodes at max_version == 0 (e.g., newly registered Syn sender before Ack)
          # so the remote peer always sends its full initial state in the delta.
          next if state.max_version == 0_i64 && state.node_id.id != @node_id.id
          digest[state.node_id.id] = state.max_version
        end
        digest
      end

      private def compute_delta_locked(
        remote_digest : Hash(String, Int64),
        exclude_node_id : String,
        now : Time::Span,
      ) : Array(NodeDelta)
        deltas = [] of NodeDelta
        @nodes.each_value do |state|
          if state.node_id.id == exclude_node_id
            # If we believe the remote sender is Suspect or Dead, tell it so it can refute!
            if state.state == MemberState::Suspect || state.state == MemberState::Dead
              deltas << NodeDelta.new(
                node_id: state.node_id,
                heartbeat: state.heartbeat,
                max_version: state.max_version,
                kv: {} of String => VersionedValue,
                state: state.state,
                incarnation: state.incarnation
              )
            end
            next
          end

          unless node_live_locked?(state, now)
            # Propagate Dead/Left state if the remote peer still believes the node is alive.
            if remote_digest.has_key?(state.node_id.id) &&
               (state.state == MemberState::Dead || state.state == MemberState::Left)
              deltas << NodeDelta.new(
                node_id: state.node_id,
                heartbeat: state.heartbeat,
                max_version: state.max_version,
                kv: {} of String => VersionedValue,
                state: state.state,
                incarnation: state.incarnation
              )
            end
            next
          end

          remote_ver = remote_digest[state.node_id.id]?
          if remote_ver.nil?
            deltas << NodeDelta.new(
              node_id: state.node_id,
              heartbeat: state.heartbeat,
              max_version: state.max_version,
              kv: state.kv.dup,
              state: state.state,
              incarnation: state.incarnation
            )
          elsif state.max_version > remote_ver
            newer_kv = {} of String => VersionedValue
            state.kv.each do |k, v|
              newer_kv[k] = v if v.version > remote_ver
            end
            deltas << NodeDelta.new(
              node_id: state.node_id,
              heartbeat: state.heartbeat,
              max_version: state.max_version,
              kv: newer_kv,
              state: state.state,
              incarnation: state.incarnation
            )
          end
        end
        deltas
      end

      # Applies incoming `NodeDelta`s. Returns `true` if this node had to refute a
      # `Suspect` or `Dead` report about itself by incrementing its `incarnation`.
      private def apply_delta_locked(deltas : Array(NodeDelta), now : Time::Span) : Bool
        refuted = false

        deltas.each do |delta|
          if delta.node_id.id == @node_id.id
            if delta.node_id.generation_id == @node_id.generation_id
              self_state = @nodes[@node_id.id]
              if self_state.state != MemberState::Left &&
                 (delta.state == MemberState::Suspect || delta.state == MemberState::Dead) &&
                 delta.incarnation >= self_state.incarnation
                self_state.incarnation = delta.incarnation + 1_u64
                self_state.state = MemberState::Alive
                self_state.max_version += 1
                self_state.last_seen_mono = now
                self_state.state_changed_mono = now
                enqueue_state_event_locked(self_state)
                refuted = true
              end
            end
            next
          end

          existing = @nodes[delta.node_id.id]?
          if existing.nil?
            # Avoid re-inserting already-evicted Dead/Left zombie entries.
            next if delta.state == MemberState::Dead || delta.state == MemberState::Left
            new_state = NodeState.new(
              node_id: delta.node_id,
              heartbeat: delta.heartbeat,
              max_version: delta.max_version,
              kv: delta.kv.dup,
              last_seen_mono: now,
              state: delta.state,
              incarnation: delta.incarnation,
              state_changed_mono: now
            )
            @nodes[delta.node_id.id] = new_state
            enqueue_state_event_locked(new_state) if delta.state != MemberState::Alive
            next
          elsif delta.node_id.generation_id > existing.node_id.generation_id
            new_state = NodeState.new(
              node_id: delta.node_id,
              heartbeat: delta.heartbeat,
              max_version: delta.max_version,
              kv: delta.kv.dup,
              last_seen_mono: now,
              state: delta.state,
              incarnation: delta.incarnation,
              state_changed_mono: now
            )
            @nodes[delta.node_id.id] = new_state
            enqueue_state_event_locked(new_state) if delta.state != MemberState::Alive
            next
          end

          next if delta.node_id.generation_id < existing.node_id.generation_id

          # SWIM state/incarnation precedence merge
          supersedes = (delta.incarnation > existing.incarnation) ||
                       (delta.incarnation == existing.incarnation && delta.state.precedence > existing.state.precedence)
          if supersedes
            existing.state = delta.state
            existing.incarnation = delta.incarnation
            existing.state_changed_mono = now
            existing.last_seen_mono = now if delta.state == MemberState::Alive
            enqueue_state_event_locked(existing)
          end

          next if existing.state == MemberState::Left

          advanced = false
          if delta.heartbeat > existing.heartbeat
            existing.heartbeat = delta.heartbeat
            advanced = true
          end
          if delta.max_version > existing.max_version
            existing.max_version = delta.max_version
            advanced = true
          end
          delta.kv.each do |k, vv|
            cur = existing.kv[k]?
            if cur.nil? || vv.version > cur.version
              existing.kv[k] = vv
              advanced = true
              existing.max_version = vv.version if vv.version > existing.max_version
            end
          end

          if advanced && existing.state == MemberState::Alive && delta.state == MemberState::Alive
            existing.last_seen_mono = now
          end
        end

        refuted
      end

      private def build_self_refutation_delta_locked : NodeDelta
        self_state = @nodes[@node_id.id]
        NodeDelta.new(
          node_id: self_state.node_id,
          heartbeat: self_state.heartbeat,
          max_version: self_state.max_version,
          kv: {} of String => VersionedValue,
          state: MemberState::Alive,
          incarnation: self_state.incarnation
        )
      end

      private def ensure_self_refutation_delta_locked(deltas : Array(NodeDelta)) : Nil
        unless deltas.any? { |d| d.node_id.id == @node_id.id }
          deltas << build_self_refutation_delta_locked
        end
      end

      # --- Datagram size guard & chunking helpers ---

      private def wire_size(msg : GossipMessage) : Int32
        json = msg.to_json
        if @cluster_secret
          SignedEnvelope.new(
            timestamp_ms: 9_999_999_999_999_i64,
            nonce: "00000000000000000000000000000000",
            payload: json,
            mac: "0000000000000000000000000000000000000000000000000000000000000000"
          ).to_json.bytesize
        else
          json.bytesize
        end
      end

      private def build_sized_syn(digest : Hash(String, Int64), events : Array(NodeDelta)) : Syn
        syn = Syn.new(@cluster_id, @node_id, digest, events)
        return syn if events.empty? || wire_size(syn) <= @max_datagram_bytes

        trimmed = events.dup
        while !trimmed.empty?
          trimmed.pop
          candidate = Syn.new(@cluster_id, @node_id, digest, trimmed)
          if wire_size(candidate) <= @max_datagram_bytes
            @datagrams_chunked.add(1_i64)
            return candidate
          end
        end

        @datagrams_chunked.add(1_i64)
        Syn.new(@cluster_id, @node_id, digest, [] of NodeDelta)
      end

      private def build_chunked_syn_ack(
        digest : Hash(String, Int64),
        deltas : Array(NodeDelta),
      ) : Array(GossipMessage)
        full = SynAck.new(@cluster_id, @node_id, digest, deltas)
        return [full.as(GossipMessage)] if deltas.empty? || wire_size(full) <= @max_datagram_bytes

        @datagrams_chunked.add(1_i64)
        pieces = split_oversized_deltas(deltas)

        messages = [] of GossipMessage
        first_chunk = [] of NodeDelta
        idx = 0
        while idx < pieces.size
          trial = first_chunk + [pieces[idx]]
          if wire_size(SynAck.new(@cluster_id, @node_id, digest, trial)) <= @max_datagram_bytes
            first_chunk << pieces[idx]
            idx += 1
          else
            break
          end
        end

        messages << SynAck.new(@cluster_id, @node_id, digest, first_chunk).as(GossipMessage)

        if idx < pieces.size
          pack_acks(pieces[idx..], messages)
        end
        messages
      end

      private def build_chunked_acks(deltas : Array(NodeDelta)) : Array(GossipMessage)
        full = Ack.new(@cluster_id, @node_id, deltas)
        return [full.as(GossipMessage)] if deltas.empty? || wire_size(full) <= @max_datagram_bytes

        @datagrams_chunked.add(1_i64)
        pieces = split_oversized_deltas(deltas)
        messages = [] of GossipMessage
        pack_acks(pieces, messages)
        messages
      end

      private def pack_acks(pieces : Array(NodeDelta), out_messages : Array(GossipMessage)) : Nil
        current = [] of NodeDelta
        pieces.each do |piece|
          trial = current + [piece]
          if wire_size(Ack.new(@cluster_id, @node_id, trial)) <= @max_datagram_bytes
            current << piece
          else
            unless current.empty?
              out_messages << Ack.new(@cluster_id, @node_id, current).as(GossipMessage)
              current = [] of NodeDelta
            end
            if wire_size(Ack.new(@cluster_id, @node_id, [piece])) <= @max_datagram_bytes
              current << piece
            end
          end
        end
        unless current.empty?
          out_messages << Ack.new(@cluster_id, @node_id, current).as(GossipMessage)
        end
      end

      private def split_oversized_deltas(deltas : Array(NodeDelta)) : Array(NodeDelta)
        result = [] of NodeDelta
        deltas.each do |delta|
          single = Ack.new(@cluster_id, @node_id, [delta])
          if delta.kv.size <= 1 || wire_size(single) <= @max_datagram_bytes
            result << delta
            next
          end

          # Split a large KV map in ascending version order so intermediate chunks
          # carry accurate per-chunk max_version values and remain resilient to UDP loss.
          sorted_entries = delta.kv.to_a.sort_by { |(_k, v)| v.version }
          chunks = [] of Hash(String, VersionedValue)
          chunk_kv = {} of String => VersionedValue

          sorted_entries.each do |(k, v)|
            chunk_kv[k] = v
            candidate = NodeDelta.new(
              node_id: delta.node_id,
              heartbeat: delta.heartbeat,
              max_version: delta.max_version,
              kv: chunk_kv,
              state: delta.state,
              incarnation: delta.incarnation
            )
            if wire_size(Ack.new(@cluster_id, @node_id, [candidate])) > @max_datagram_bytes && chunk_kv.size > 1
              chunk_kv.delete(k)
              chunks << chunk_kv
              chunk_kv = {k => v}
            end
          end
          chunks << chunk_kv unless chunk_kv.empty?

          chunks.each_with_index do |kv_part, idx|
            is_last = idx == chunks.size - 1
            chunk_max_ver = is_last ? delta.max_version : kv_part.values.max_of(&.version)
            result << NodeDelta.new(
              node_id: delta.node_id,
              heartbeat: delta.heartbeat,
              max_version: chunk_max_ver,
              kv: kv_part,
              state: delta.state,
              incarnation: delta.incarnation
            )
          end
        end
        result
      end

      private def send_message_to_targets(targets : Array(String), msg : GossipMessage) : Nil
        return if targets.empty? || !running?
        payload = encode_wire(msg)
        return if payload.bytesize > MAX_DATAGRAM_BYTES

        targets.each do |target|
          break unless running?
          begin
            ip, port = Cluster.resolve_host_port(target)
            target_family = ip.includes?(':') ? Socket::Family::INET6 : Socket::Family::INET
            next unless target_family == @socket_family
            @socket.send(payload, to: Socket::IPAddress.new(ip, port))
          rescue ClusterError | Socket::Error | IO::Error
            # Ignore transient send errors for unreachable peers or during shutdown.
          end
        end
      end

      private def send_message_to_addr(msg : GossipMessage, target : String) : Nil
        return unless running?
        payload = encode_wire(msg)
        return if payload.bytesize > MAX_DATAGRAM_BYTES

        ip, port = Cluster.resolve_host_port(target)
        target_family = ip.includes?(':') ? Socket::Family::INET6 : Socket::Family::INET
        return unless target_family == @socket_family
        @socket.send(payload, to: Socket::IPAddress.new(ip, port))
      rescue ClusterError | Socket::Error | IO::Error
        # Ignore transient send errors or shutdown races.
      end

      private def send_to_ip_address(msg : GossipMessage, remote_addr : Socket::IPAddress) : Nil
        return unless running?
        return unless remote_addr.family == @socket_family
        payload = encode_wire(msg)
        return if payload.bytesize > MAX_DATAGRAM_BYTES
        @socket.send(payload, to: remote_addr)
      rescue Socket::Error | IO::Error
        # Ignore transient send errors or shutdown races.
      end
    end
  end
end
