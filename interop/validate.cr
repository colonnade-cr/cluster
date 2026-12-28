require "socket"
require "atomic"
require "../src/colonnade-cluster"

include Colonnade::Cluster

# ---------------------------------------------------------------------------
# Helpers & Assertions
# ---------------------------------------------------------------------------

def assert_true(cond : Bool, msg : String) : Nil
  raise "ASSERTION FAILED: #{msg}" unless cond
end

def wait_until(timeout_span : Time::Span, interval : Time::Span = 15.milliseconds, &block : -> Bool) : Bool
  deadline = Time.instant + timeout_span
  while Time.instant < deadline
    return true if yield
    sleep interval
  end
  yield
end

# ---------------------------------------------------------------------------
# Fault-Injecting UDP Proxy Network for Real SWIM Gossip Over Localhost
# ---------------------------------------------------------------------------
#
# Each cluster node binds its real UDPSocket on 127.0.0.1:<real_port>, while
# advertising 127.0.0.1:<proxy_port> (owned by ChaosUdpNetwork).
# When node A sends a datagram to B's advertised proxy_port, ChaosUdpNetwork
# receives it on proxy_socket[B] from A's real_port, evaluates packet loss and
# directional partition rules for (A -> B), and forwards it to B's real_port
# FROM proxy_socket[A] so that B's replies route symmetrically back through
# proxy_socket[A] -> (B -> A rules) -> A's real_port!
class ChaosUdpNetwork
  @mutex = Mutex.new
  @proxy_sockets = {} of String => UDPSocket
  @proxy_addrs = {} of String => String
  @real_addrs = {} of String => Socket::IPAddress
  @node_by_real = {} of String => String
  @blocked_links = Set({String, String}).new
  @drop_rate : Float64 = 0.0
  @rng : Random
  @running = Atomic(Int32).new(1)
  @done_ch : Channel(Nil)
  @fiber_count = 0

  getter forwarded_packets = Atomic(Int64).new(0_i64)
  getter dropped_loss_packets = Atomic(Int64).new(0_i64)
  getter dropped_partition_packets = Atomic(Int64).new(0_i64)

  def initialize(node_ids : Array(String), seed : UInt64 = 20260401_u64)
    @rng = Random.new(seed)
    @done_ch = Channel(Nil).new(node_ids.size)
    @fiber_count = node_ids.size

    node_ids.each do |id|
      sock = UDPSocket.new(Socket::Family::INET)
      sock.bind("127.0.0.1", 0)
      local = sock.local_address
      addr_str = "#{local.address}:#{local.port}"
      @proxy_sockets[id] = sock
      @proxy_addrs[id] = addr_str
    end

    node_ids.each do |dst_id|
      sock = @proxy_sockets[dst_id]
      spawn(name: "chaos-udp-#{dst_id}") do
        proxy_loop(dst_id, sock)
      ensure
        @done_ch.send(nil) rescue nil
      end
    end
  end

  def proxy_addr(node_id : String) : String
    @proxy_addrs[node_id]
  end

  def all_proxy_addrs : Array(String)
    @proxy_addrs.values
  end

  def register_real_addr(node_id : String, bound_addr : String) : Nil
    host, port = Colonnade::Cluster.resolve_host_port(bound_addr)
    ip = Socket::IPAddress.new(host, port)
    canonical = "#{ip.address}:#{ip.port}"
    @mutex.synchronize do
      if old = @real_addrs[node_id]?
        @node_by_real.delete("#{old.address}:#{old.port}")
      end
      @real_addrs[node_id] = ip
      @node_by_real[canonical] = node_id
    end
  end

  def unregister_real_addr(node_id : String) : Nil
    @mutex.synchronize do
      if old = @real_addrs.delete(node_id)
        @node_by_real.delete("#{old.address}:#{old.port}")
      end
    end
  end

  def set_drop_rate(rate : Float64) : Nil
    @mutex.synchronize { @drop_rate = rate }
  end

  def block_direction(from_id : String, to_id : String) : Nil
    @mutex.synchronize { @blocked_links.add({from_id, to_id}) }
  end

  def partition_asymmetric(group_a : Array(String), group_b : Array(String), bidirectional : Bool = true) : Nil
    @mutex.synchronize do
      group_a.each do |a|
        group_b.each do |b|
          @blocked_links.add({a, b})
          @blocked_links.add({b, a}) if bidirectional
        end
      end
    end
  end

  def heal_all : Nil
    @mutex.synchronize do
      @blocked_links.clear
      @drop_rate = 0.0
    end
  end

  def shutdown : Nil
    return unless @running.swap(0) == 1
    @proxy_sockets.each_value do |sock|
      sock.close unless sock.closed?
    end
    @fiber_count.times do
      select
      when @done_ch.receive?
      when timeout(500.milliseconds)
      end
    end
  end

  private def proxy_loop(dst_id : String, sock : UDPSocket) : Nil
    buf = Bytes.new(65_535)
    while @running.get == 1
      begin
        bytes_read, remote_addr = sock.receive(buf)
      rescue IO::Error | Socket::Error
        break if @running.get == 0
        next
      end
      next if bytes_read <= 0

      from_key = "#{remote_addr.address}:#{remote_addr.port}"
      decision = @mutex.synchronize do
        src_id = @node_by_real[from_key]?
        dst_ip = @real_addrs[dst_id]?
        if src_id.nil? || dst_ip.nil?
          {:ignore, nil, nil}
        elsif @blocked_links.includes?({src_id, dst_id})
          {:partition_drop, nil, nil}
        elsif @drop_rate > 0.0 && @rng.rand < @drop_rate
          {:loss_drop, nil, nil}
        else
          {:forward, @proxy_sockets[src_id]?, dst_ip}
        end
      end

      case decision[0]
      when :partition_drop
        @dropped_partition_packets.add(1_i64)
      when :loss_drop
        @dropped_loss_packets.add(1_i64)
      when :forward
        src_sock = decision[1]
        dst_ip = decision[2]
        if src_sock && dst_ip && !src_sock.closed?
          begin
            src_sock.send(buf[0, bytes_read], to: dst_ip)
            @forwarded_packets.add(1_i64)
          rescue IO::Error | Socket::Error
            # Ignore transient send errors during shutdown/kill
          end
        end
      end
    end
  end
end

# ---------------------------------------------------------------------------
# Partitionable Lease Backend Wrapper
# ---------------------------------------------------------------------------
# Wraps a shared `InMemoryLeaseStore` with per-node network reachability so
# minority-partitioned nodes lose access to the CAS store cleanly while
# majority nodes retain quorum access.
class PartitionableLeaseBackend
  include LeaseBackend

  def initialize(
    @store : InMemoryLeaseStore,
    @node_id : String,
    @isolated_nodes : Set(String),
    @iso_mutex : Mutex,
  )
  end

  private def isolated? : Bool
    @iso_mutex.synchronize { @isolated_nodes.includes?(@node_id) }
  end

  def get(key : String) : LeaseObject?
    return nil if isolated?
    @store.get(key)
  end

  def put_if_absent(key : String, data : Bytes) : String?
    return nil if isolated?
    @store.put_if_absent(key, data)
  end

  def put_if_match(key : String, data : Bytes, expected_etag : String) : String?
    return nil if isolated?
    @store.put_if_match(key, data, expected_etag)
  end

  def put(key : String, data : Bytes) : String
    raise ClusterError.new("Backend unreachable from isolated node #{@node_id}") if isolated?
    @store.put(key, data)
  end

  def delete(key : String, expected_etag : String? = nil) : Bool
    return false if isolated?
    @store.delete(key, expected_etag)
  end
end

# ---------------------------------------------------------------------------
# Safety Invariant Tracker (Zero Split-Brain + Strict Monotonic Fencing)
# ---------------------------------------------------------------------------
class SafetyMonitor
  getter observed_tokens = [] of {String, UInt64}
  getter checks_run = 0_i64

  def initialize(@auth_mgr : CasLeaseManager, @lease_name : String)
  end

  def record_and_verify!(nodes : Hash(String, ClusterMembership)) : Nil
    @checks_run += 1

    # 1. Local validity check: at most ONE node may simultaneously believe it
    #    holds a valid compaction lease!
    local_holders = [] of {String, UInt64}
    auth_holders = [] of {String, UInt64}

    nodes.each do |id, membership|
      if lease = membership.compaction_lease
        if lease.valid?
          local_holders << {id, lease.fencing_token}
          if @auth_mgr.verify_fencing_token(@lease_name, lease.fencing_token, holder_id: id)
            auth_holders << {id, lease.fencing_token}
          end
        end
      end
    end

    assert_true(
      local_holders.size <= 1,
      "SPLIT-BRAIN DETECTED (local valid leases): #{local_holders.inspect}"
    )
    assert_true(
      auth_holders.size <= 1,
      "SPLIT-BRAIN DETECTED (authoritative leases): #{auth_holders.inspect}"
    )

    if auth_holders.size == 1
      holder_id, token = auth_holders[0]
      if prev = @observed_tokens.last?
        prev_holder, prev_token = prev
        if prev_holder == holder_id && prev_token == token
          # Same active lease epoch renewed
        else
          assert_true(
            token > prev_token,
            "NON-MONOTONIC FENCING TOKEN: prev=#{prev.inspect}, new={#{holder_id}, #{token}}"
          )
          # Old token must be authoritatively rejected once superseded!
          assert_true(
            !@auth_mgr.verify_fencing_token(@lease_name, prev_token),
            "STALE FENCING TOKEN #{prev_token} was NOT rejected after token #{token} took over!"
          )
          @observed_tokens << {holder_id, token}
        end
      else
        assert_true(token >= 1_u64, "Initial fencing token must be >= 1, got #{token}")
        @observed_tokens << {holder_id, token}
      end
    end
  end
end

# ---------------------------------------------------------------------------
# Main Chaos & Safety Validation Suite
# ---------------------------------------------------------------------------

puts "=== colonnade-cluster Interop Chaos & Safety Validation ==="

node_ids = ["node-a", "node-b", "node-c", "node-d", "node-e"]
cluster_id = "chaos-5node-cluster"
cluster_secret = "chaos-hmac-secret-2026"
lease_name = "compaction"
lease_ttl = 300.milliseconds

chaos = ChaosUdpNetwork.new(node_ids, seed: 1337_u64)
lease_store = InMemoryLeaseStore.new
isolated_nodes = Set(String).new
iso_mutex = Mutex.new
auth_mgr = CasLeaseManager.new(lease_store)
monitor = SafetyMonitor.new(auth_mgr, lease_name)

nodes = {} of String => ClusterMembership
node_mgrs = {} of String => CasLeaseManager

join_node = ->(id : String, idx : Int32) : ClusterMembership do
  backend = PartitionableLeaseBackend.new(lease_store, id, isolated_nodes, iso_mutex)
  mgr = CasLeaseManager.new(backend)
  node_mgrs[id] = mgr

  # Seed each node with node-a and node-c proxy addrs so both sides of any
  # partition can always discover & heal cleanly once the partition lifts.
  seeds = [chaos.proxy_addr("node-a"), chaos.proxy_addr("node-c")].reject { |a| a == chaos.proxy_addr(id) }

  m = ClusterMembership.join(
    ClusterConfig.new(
      node_id: id,
      cluster_id: cluster_id,
      gossip_listen_addr: "127.0.0.1:0",
      gossip_advertise_addr: chaos.proxy_addr(id),
      query_addr: "127.0.0.1:#{19500 + idx}",
      seeds: SeedSource.static(seeds),
      gossip_interval: 35.milliseconds,
      dead_node_timeout: 500.milliseconds,
      suspect_timeout: 220.milliseconds,
      dead_evict_timeout: 30.seconds,
      cluster_secret: cluster_secret,
      role: NodeRole::All,
      lease_manager: mgr,
      compaction_lease_name: lease_name,
      compaction_lease_ttl: lease_ttl,
    )
  )
  chaos.register_real_addr(id, m.gossip_node.bound_addr)
  m.gossip_node.gossip_now
  m
end

begin
  # -------------------------------------------------------------------------
  # Phase 1: Spin up 5-node authenticated SWIM cluster & verify convergence
  # -------------------------------------------------------------------------
  puts "[1/5] Starting 5-node SWIM gossip cluster (A, B, C, D, E) with HMAC auth + CAS leases..."
  node_ids.each_with_index do |id, idx|
    nodes[id] = join_node.call(id, idx)
  end

  converged = wait_until(4.seconds) do
    node_ids.all? { |id| nodes[id].all_live_node_ids == node_ids }
  end
  assert_true(converged, "Initial 5-node cluster failed to converge: #{node_ids.map { |id| {id, nodes[id].all_live_node_ids} }}")

  # Acquire initial compaction lease on node-a (inside minority group [A, B])
  assert_true(nodes["node-a"].is_compaction_owner?, "node-a failed to acquire initial compaction lease")
  token1 = nodes["node-a"].compaction_fencing_token.not_nil!
  assert_true(token1 == 1_u64, "Expected initial fencing token 1, got #{token1}")

  # Verify no other node can steal the active lease
  ["node-b", "node-c", "node-d", "node-e"].each do |id|
    assert_true(!nodes[id].is_compaction_owner?, "#{id} stole active lease from node-a!")
  end
  monitor.record_and_verify!(nodes)
  puts "      Converged 5/5 nodes; node-a holds compaction lease (token=#{token1}), forwarded=#{chaos.forwarded_packets.get} pkts."

  # -------------------------------------------------------------------------
  # Phase 2: 20% Packet Loss Chaos -> membership converges & stays healthy
  # -------------------------------------------------------------------------
  puts "[2/5] Injecting 20% UDP packet loss and verifying gossip stability & KV propagation..."
  chaos.set_drop_rate(0.20)
  nodes["node-e"].set_key("chaos:epoch", "loss-test-1")

  # Keep cluster under 20% packet loss for 700ms while verifying KV propagation,
  # zero false deaths, and lease safety!
  kv_propagated = wait_until(3.seconds) do
    monitor.record_and_verify!(nodes)
    node_ids.all? { |id| nodes[id].peer_key?("node-e", "chaos:epoch") == "loss-test-1" }
  end
  assert_true(kv_propagated, "KV update failed to propagate under 20% packet loss")

  # Wait past dead_node_timeout (500ms) under 20% loss to confirm SWIM indirect
  # probing + retries keep all 5 nodes alive without spurious failure detections.
  20.times do
    sleep 35.milliseconds
    monitor.record_and_verify!(nodes)
  end
  all_healthy = wait_until(2.seconds) do
    node_ids.all? { |id| nodes[id].all_live_node_ids == node_ids }
  end
  assert_true(all_healthy, "Membership degraded under 20% packet loss: #{node_ids.map { |id| {id, nodes[id].all_live_node_ids} }}")
  assert_true(chaos.dropped_loss_packets.get > 0_i64, "Expected packet loss counter > 0")
  puts "      Healthy 5/5 under 20% packet loss (dropped_loss=#{chaos.dropped_loss_packets.get}, lease token=#{nodes["node-a"].compaction_fencing_token})."
  chaos.set_drop_rate(0.0)

  # -------------------------------------------------------------------------
  # Phase 3: Asymmetric Network Partition ([A, B] vs [C, D, E])
  # -------------------------------------------------------------------------
  puts "[3/5] Injecting asymmetric network partition ([A, B] vs [C, D, E])..."
  minority = ["node-a", "node-b"]
  majority = ["node-c", "node-d", "node-e"]

  # Step 3a: One-way asymmetric drop ([A,B] -> [C,D,E] dropped, while [C,D,E] -> [A,B] still flows)
  chaos.partition_asymmetric(minority, majority, bidirectional: false)
  # Simultaneously cut minority off from the CAS lease store (simulating majority-side quorum storage)
  iso_mutex.synchronize do
    minority.each { |id| isolated_nodes.add(id) }
  end

  # Verify zero split-brain while node-a's lease is still locally valid and then expires!
  # Poll all 5 nodes aggressively for ownership while checking SafetyMonitor on every step.
  majority_took_over = false
  new_holder = ""
  token2 = 0_u64

  took_over = wait_until(3.seconds, interval: 15.milliseconds) do
    # Race all nodes across BOTH sides of the partition!
    node_ids.each do |id|
      nodes[id].is_compaction_owner?
    end
    monitor.record_and_verify!(nodes)

    winner = majority.find { |id| nodes[id].compaction_lease.try(&.valid?) == true }
    if winner
      tok = nodes[winner].compaction_fencing_token
      if tok && tok > token1
        majority_took_over = true
        new_holder = winner
        token2 = tok
        true
      else
        false
      end
    else
      false
    end
  end
  assert_true(took_over && majority_took_over, "Majority partition [C,D,E] failed to take over lease after minority expiry")
  assert_true(token2 > token1, "Expected strictly higher fencing token after takeover: #{token2} <= #{token1}")

  # Step 3b: Escalate to full bidirectional partition ([A,B] <-> [C,D,E] blocked)
  # and verify SWIM detects the split on BOTH sides while keeping zero split-brain leases.
  chaos.partition_asymmetric(minority, majority, bidirectional: true)

  split_detected = wait_until(3.seconds, interval: 20.milliseconds) do
    # Keep racing ownership checks on both sides!
    node_ids.each { |id| nodes[id].is_compaction_owner? }
    monitor.record_and_verify!(nodes)

    min_views_ok = minority.all? { |id| nodes[id].all_live_node_ids == minority }
    maj_views_ok = majority.all? { |id| nodes[id].all_live_node_ids == majority }
    min_views_ok && maj_views_ok
  end
  assert_true(
    split_detected,
    "Partition not detected cleanly by SWIM: #{node_ids.map { |id| {id, nodes[id].all_live_node_ids} }}"
  )

  # Confirm minority node-a cannot verify its stale token1 and holds NO valid lease
  assert_true(nodes["node-a"].compaction_lease.nil?, "Isolated node-a still holds a lease!")
  assert_true(!auth_mgr.verify_fencing_token(lease_name, token1), "Stale token #{token1} must be rejected!")
  assert_true(auth_mgr.verify_fencing_token(lease_name, token2, holder_id: new_holder), "Active token #{token2} must verify!")
  puts "      Split verified ([A,B] vs [C,D,E]); zero split-brain; #{new_holder} took over with token=#{token2} (dropped_part=#{chaos.dropped_partition_packets.get})."

  # -------------------------------------------------------------------------
  # Phase 4: Partition Healing -> full 5-node convergence + stale token rejection
  # -------------------------------------------------------------------------
  puts "[4/5] Healing partition and verifying 5-node membership convergence..."
  chaos.heal_all
  iso_mutex.synchronize { isolated_nodes.clear }

  # Push a gossip nudge to speed up immediate post-heal convergence
  node_ids.each { |id| nodes[id].gossip_node.gossip_now }

  healed = wait_until(4.seconds, interval: 20.milliseconds) do
    node_ids.each { |id| nodes[id].is_compaction_owner? }
    monitor.record_and_verify!(nodes)
    node_ids.all? { |id| nodes[id].all_live_node_ids == node_ids }
  end
  assert_true(
    healed,
    "Cluster failed to converge back to 5/5 after heal: #{node_ids.map { |id| {id, nodes[id].all_live_node_ids} }}"
  )

  # Even after heal, old minority holder's token1 is permanently rejected and new_holder keeps token2
  assert_true(!node_mgrs["node-a"].verify_fencing_token(lease_name, token1), "node-a stale token1 accepted after heal!")
  assert_true(nodes[new_holder].compaction_fencing_token == token2, "Expected #{new_holder} to retain token #{token2} after heal")
  puts "      Healed 5/5 nodes; #{new_holder} still holds valid lease (token=#{token2}); stale token #{token1} rejected."

  # -------------------------------------------------------------------------
  # Phase 5: Hard Node Kill (Lease Holder Crash) -> Lease Failover & Rejoin
  # -------------------------------------------------------------------------
  puts "[5/5] Simulating hard crash of lease holder (#{new_holder}), lease failover, and rejoin..."
  killed_id = new_holder
  killed_idx = node_ids.index(killed_id).not_nil!
  survivors = node_ids.reject { |id| id == killed_id }

  # Simulate abrupt crash (SIGKILL): stop renewal & gossip WITHOUT calling
  # graceful `leave` or `release_compaction_lease`, and unlink its proxy addr!
  killed_node = nodes.delete(killed_id).not_nil!
  if active_lease = killed_node.compaction_lease
    active_lease.stop_renewal
  end
  chaos.unregister_real_addr(killed_id)
  killed_node.gossip_node.shutdown

  # Wait for SWIM to detect killed_id as Dead AND for a survivor to take over
  # the expired lease with a strictly higher fencing token!
  failover_holder = ""
  token3 = 0_u64

  failed_over = wait_until(4.seconds, interval: 15.milliseconds) do
    survivors.each { |id| nodes[id].is_compaction_owner? }
    monitor.record_and_verify!(nodes)

    dead_detected = survivors.all? { |id| nodes[id].all_live_node_ids == survivors }
    winner = survivors.find { |id| nodes[id].compaction_lease.try(&.valid?) == true }
    if dead_detected && winner
      tok = nodes[winner].compaction_fencing_token
      if tok && tok > token2
        failover_holder = winner
        token3 = tok
        true
      else
        false
      end
    else
      false
    end
  end
  assert_true(failed_over, "Survivors failed to detect crash of #{killed_id} and take over lease")
  assert_true(token3 > token2, "Expected token3 (#{token3}) > token2 (#{token2})")
  assert_true(!auth_mgr.verify_fencing_token(lease_name, token2), "Crashed holder's token #{token2} must be rejected!")
  assert_true(auth_mgr.verify_fencing_token(lease_name, token3, holder_id: failover_holder), "New holder token #{token3} failed verification!")
  puts "      Crash detected by 4/4 survivors; #{failover_holder} acquired lease with token=#{token3}."

  # Rejoin the killed node with a new generation_id and verify full 5-node convergence!
  nodes[killed_id] = join_node.call(killed_id, killed_idx)

  rejoined = wait_until(4.seconds, interval: 20.milliseconds) do
    node_ids.each { |id| nodes[id].is_compaction_owner? }
    monitor.record_and_verify!(nodes)
    node_ids.all? { |id| nodes[id].all_live_node_ids == node_ids }
  end
  assert_true(
    rejoined,
    "Rejoined node #{killed_id} failed to converge with cluster: #{node_ids.map { |id| {id, nodes[id].all_live_node_ids} }}"
  )

  # Confirm rejoined node cannot steal active lease and sees current fencing token
  assert_true(!nodes[killed_id].is_compaction_owner?, "Rejoined #{killed_id} stole active lease from #{failover_holder}!")
  assert_true(
    node_mgrs[killed_id].verify_fencing_token(lease_name, token3, holder_id: failover_holder),
    "Rejoined #{killed_id} failed to verify current holder's token #{token3}"
  )

  # Final strict monotonicity check on complete fencing token history
  tokens = monitor.observed_tokens.map(&.[1])
  assert_true(tokens.size >= 3, "Expected at least 3 lease epochs, observed #{monitor.observed_tokens.inspect}")
  (1...tokens.size).each do |i|
    assert_true(tokens[i] > tokens[i - 1], "Fencing tokens not strictly monotonic: #{tokens.inspect}")
  end

  puts "      Rejoined #{killed_id}; 5/5 converged; fencing token history=#{monitor.observed_tokens.inspect}."
  puts "=== PASS: colonnade-cluster (#{monitor.checks_run} safety checks, 0 split-brain, monotonic tokens #{tokens}) ==="
ensure
  nodes.each_value do |m|
    m.shutdown rescue nil
  end
  chaos.shutdown
end
