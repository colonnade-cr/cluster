require "json"
require "socket"
require "atomic"
require "./seed_source"

module Querious
  module Cluster
    private MONO_EPOCH = Time.instant

    # Returns monotonic elapsed time since process/module start without deprecated `Time.monotonic`.
    def self.monotonic_now : Time::Span
      Time.instant - MONO_EPOCH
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

    # Replicated per-node state maintained by the Scuttlebutt gossip engine.
    class NodeState
      getter node_id : NodeId
      property heartbeat : Int64
      property max_version : Int64
      getter kv : Hash(String, VersionedValue)
      property last_seen_mono : Time::Span

      def initialize(
        @node_id : NodeId,
        @heartbeat : Int64 = 0_i64,
        @max_version : Int64 = 0_i64,
        @kv : Hash(String, VersionedValue) = {} of String => VersionedValue,
        @last_seen_mono : Time::Span = Cluster.monotonic_now,
      )
      end

      def clone : NodeState
        NodeState.new(
          node_id: @node_id,
          heartbeat: @heartbeat,
          max_version: @max_version,
          kv: @kv.dup,
          last_seen_mono: @last_seen_mono
        )
      end
    end

    # Delta carrying only KV entries newer than a remote peer's digest.
    struct NodeDelta
      include JSON::Serializable

      getter node_id : NodeId
      getter heartbeat : Int64
      getter max_version : Int64
      getter kv : Hash(String, VersionedValue)

      def initialize(
        @node_id : NodeId,
        @heartbeat : Int64,
        @max_version : Int64,
        @kv : Hash(String, VersionedValue),
      )
      end
    end

    # Base type for compact JSON UDP gossip wire messages (Syn -> SynAck -> Ack).
    abstract struct GossipMessage
      include JSON::Serializable

      use_json_discriminator "type", {
        syn:     Syn,
        syn_ack: SynAck,
        ack:     Ack,
      }

      getter cluster_id : String
      getter sender : NodeId
    end

    struct Syn < GossipMessage
      getter type : String = "syn"
      getter digest : Hash(String, Int64)

      def initialize(@cluster_id : String, @sender : NodeId, @digest : Hash(String, Int64))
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

    # Pure-Crystal Chitchat-style Scuttlebutt/SWIM gossip node over UDP.
    #
    # Performs 3-way `Syn` -> `SynAck` -> `Ack` exchanges carrying compact version digests
    # and strictly newer KV deltas for rapid cluster convergence and failure detection.
    class GossipNode
      MAX_DATAGRAM_BYTES = 65_535
      DEFAULT_FANOUT     =      2

      getter node_id : NodeId
      getter cluster_id : String
      getter bound_addr : String
      getter gossip_interval : Time::Span
      getter dead_node_timeout : Time::Span

      @socket : UDPSocket
      @socket_family : Socket::Family
      @mutex : Mutex
      @nodes : Hash(String, NodeState)
      @seed_addrs : Array(String)
      @running : Atomic(Int32)
      @started : Atomic(Int32)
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
      )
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
        @running = Atomic(Int32).new(0)
        @started = Atomic(Int32).new(0)
        @stop_channel = Channel(Nil).new(2)
        @done_channel = Channel(Nil).new(2)
        @rng = Random.new
        @tick_count = 0_i64

        self_state = NodeState.new(@node_id, heartbeat: 0_i64, max_version: 0_i64, last_seen_mono: Cluster.monotonic_now)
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

      # Reads a key from a live peer (or self). Returns nil if peer is unknown or dead.
      def peer_key?(node_id : String, key : String) : String?
        now = Cluster.monotonic_now
        @mutex.synchronize do
          state = @nodes[node_id]?
          return nil unless state
          return nil unless node_live_locked?(state, now)
          state.kv[key]?.try(&.value)
        end
      end

      # Returns snapshots of all currently live non-self peers.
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

      # Returns node IDs of peers that have exceeded `dead_node_timeout`.
      def dead_peer_ids : Array(String)
        now = Cluster.monotonic_now
        result = [] of String
        @mutex.synchronize do
          @nodes.each_value do |state|
            next if state.node_id.id == @node_id.id
            next if node_live_locked?(state, now)
            result << state.node_id.id
          end
        end
        result.sort!
      end

      # Immediately pushes a gossip Syn round to all currently live peers (and configured seeds).
      def gossip_now : Nil
        return unless running?

        targets, syn = @mutex.synchronize do
          now = Cluster.monotonic_now
          bump_self_heartbeat_locked(now)
          addrs = Set(String).new
          @nodes.each_value do |state|
            next if state.node_id.id == @node_id.id
            next unless node_live_locked?(state, now)
            addrs << state.node_id.gossip_addr
          end
          @seed_addrs.each { |seed| addrs << seed }
          addrs.delete(@bound_addr)
          addrs.delete(@node_id.gossip_addr)
          {addrs.to_a, Syn.new(@cluster_id, @node_id, compute_digest_locked(now))}
        end

        send_syn_to_targets(targets, syn)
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
        targets, syn = @mutex.synchronize do
          now = Cluster.monotonic_now
          @tick_count += 1
          bump_self_heartbeat_locked(now)
          chosen = select_gossip_targets_locked(now)
          {chosen, Syn.new(@cluster_id, @node_id, compute_digest_locked(now))}
        end

        send_syn_to_targets(targets, syn)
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

      private def handle_datagram(payload : String, remote_addr : Socket::IPAddress) : Nil
        msg = begin
          GossipMessage.from_json(payload)
        rescue JSON::ParseException | JSON::SerializableError
          return
        end

        return unless msg.cluster_id == @cluster_id
        return if msg.sender.id == @node_id.id

        reply : GossipMessage? = nil
        now = Cluster.monotonic_now

        @mutex.synchronize do
          case msg
          when Syn
            record_sender_locked(msg.sender, now)
            delta = compute_delta_locked(msg.digest, msg.sender.id, now)
            digest = compute_digest_locked(now)
            reply = SynAck.new(@cluster_id, @node_id, digest, delta)
          when SynAck
            record_sender_locked(msg.sender, now)
            apply_delta_locked(msg.delta, now)
            delta = compute_delta_locked(msg.digest, msg.sender.id, now)
            reply = Ack.new(@cluster_id, @node_id, delta)
          when Ack
            record_sender_locked(msg.sender, now)
            apply_delta_locked(msg.delta, now)
          end
        end

        if response = reply
          send_to_ip_address(response, remote_addr)
        end
      end

      private def bump_self_heartbeat_locked(now : Time::Span) : Nil
        self_state = @nodes[@node_id.id]
        self_state.heartbeat += 1
        self_state.max_version += 1
        self_state.last_seen_mono = now
      end

      private def node_live_locked?(state : NodeState, now : Time::Span) : Bool
        return true if state.node_id.id == @node_id.id
        (now - state.last_seen_mono) < @dead_node_timeout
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
            last_seen_mono: now
          )
        elsif sender.generation_id == existing.node_id.generation_id
          existing.last_seen_mono = now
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
          next if state.node_id.id == exclude_node_id
          next unless node_live_locked?(state, now)

          remote_ver = remote_digest[state.node_id.id]?
          if remote_ver.nil?
            deltas << NodeDelta.new(
              node_id: state.node_id,
              heartbeat: state.heartbeat,
              max_version: state.max_version,
              kv: state.kv.dup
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
              kv: newer_kv
            )
          end
        end
        deltas
      end

      private def apply_delta_locked(deltas : Array(NodeDelta), now : Time::Span) : Nil
        deltas.each do |delta|
          next if delta.node_id.id == @node_id.id

          existing = @nodes[delta.node_id.id]?
          if existing.nil? || delta.node_id.generation_id > existing.node_id.generation_id
            @nodes[delta.node_id.id] = NodeState.new(
              node_id: delta.node_id,
              heartbeat: delta.heartbeat,
              max_version: delta.max_version,
              kv: delta.kv.dup,
              last_seen_mono: now
            )
            next
          end

          next if delta.node_id.generation_id < existing.node_id.generation_id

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

          existing.last_seen_mono = now if advanced
        end
      end

      private def send_syn_to_targets(targets : Array(String), syn : Syn) : Nil
        return if targets.empty? || !running?
        payload = syn.to_json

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

      private def send_to_ip_address(msg : GossipMessage, remote_addr : Socket::IPAddress) : Nil
        return unless running?
        return unless remote_addr.family == @socket_family
        @socket.send(msg.to_json, to: remote_addr)
      rescue Socket::Error | IO::Error
        # Ignore transient send errors or shutdown races.
      end
    end
  end
end
