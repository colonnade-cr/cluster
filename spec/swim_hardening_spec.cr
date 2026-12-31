require "./spec_helper"

private class DynamicTestSeedSource < QueryFlow::Cluster::SeedSource
  @mutex : Mutex
  @seeds : Array(String)
  @resolve_calls : Atomic(Int32)

  def initialize(initial : Array(String) = [] of String)
    @mutex = Mutex.new
    @seeds = initial.dup
    @resolve_calls = Atomic(Int32).new(0)
  end

  def set_seeds(seeds : Array(String)) : Nil
    @mutex.synchronize { @seeds = seeds.dup }
  end

  def resolve_calls : Int32
    @resolve_calls.get
  end

  def resolve(self_advertise_addr : String? = nil) : Array(String)
    @resolve_calls.add(1)
    current = @mutex.synchronize { @seeds.dup }
    QueryFlow::Cluster::SeedSource.filter_seeds(current, self_advertise_addr)
  end
end

describe "Hardened SWIM Gossip & Dynamic Seed Refresh" do
  describe "HMAC-SHA256 Authenticated Envelopes & Replay Protection" do
    it "verifies SignedEnvelope MACs in constant time and detects tampering" do
      env = QueryFlow::Cluster::SignedEnvelope.seal(%({"hello":"world"}), "super-secret-key")
      env.verify_mac("super-secret-key").should be_true
      env.verify_mac("wrong-secret-key").should be_false

      tampered = QueryFlow::Cluster::SignedEnvelope.new(
        timestamp_ms: env.timestamp_ms,
        nonce: env.nonce,
        payload: %({"hello":"pwned"}),
        mac: env.mac
      )
      tampered.verify_mac("super-secret-key").should be_false

      bad_version = QueryFlow::Cluster::SignedEnvelope.new(
        timestamp_ms: env.timestamp_ms,
        nonce: env.nonce,
        payload: env.payload,
        mac: env.mac,
        version: 2
      )
      bad_version.verify_mac("super-secret-key").should be_false
    end

    it "lists a peer only once its query address has arrived" do
      membership = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(node_id: "a", cluster_id: "late-metadata", gossip_interval: 20.milliseconds)
      )
      # A bare gossip node stands in for a peer whose metadata is still on its way.
      late = QueryFlow::Cluster::GossipNode.new(
        node_id: "b",
        cluster_id: "late-metadata",
        seeds: [membership.gossip_addr],
        gossip_interval: 20.milliseconds,
      )
      late.start
      begin
        late.set_key("probe", "1")
        wait_until(2.seconds) { membership.peer_key?("b", "probe") == "1" }.should be_true
        membership.live_peers.should be_empty
        membership.ingester_peers.should be_empty

        late.set_key(QueryFlow::Cluster::KEY_ROLE, "query_worker")
        late.set_key(QueryFlow::Cluster::KEY_QUERY_ADDR, "127.0.0.1:4000")
        wait_until(2.seconds) { membership.live_peers.map(&.query_addr) == ["127.0.0.1:4000"] }.should be_true
      ensure
        late.shutdown
        membership.shutdown
      end
    end

    it "rejects empty cluster_secret strings" do
      expect_raises(QueryFlow::Cluster::ClusterError) do
        QueryFlow::Cluster::GossipNode.new(node_id: "bad-secret", cluster_secret: "")
      end
    end

    it "allows nodes with matching cluster_secret and rejects unsigned, wrong-secret, expired, and replayed packets" do
      secret = "prod-cluster-hmac-secret-256"
      node_a = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "sec-cluster",
          gossip_interval: 40.milliseconds,
          cluster_secret: secret,
          replay_window: 5.seconds
        )
      )

      node_b = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-b",
          cluster_id: "sec-cluster",
          seeds: QueryFlow::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 40.milliseconds,
          cluster_secret: secret,
          replay_window: 5.seconds
        )
      )

      node_wrong = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-wrong",
          cluster_id: "sec-cluster",
          seeds: QueryFlow::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 40.milliseconds,
          cluster_secret: "wrong-secret"
        )
      )

      node_unsigned = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-unsigned",
          cluster_id: "sec-cluster",
          seeds: QueryFlow::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 40.milliseconds,
          cluster_secret: nil
        )
      )

      attacker_sock = UDPSocket.new(Socket::Family::INET)
      begin
        converged = wait_until(2.seconds) do
          node_a.all_live_node_ids == ["node-a", "node-b"] &&
            node_b.all_live_node_ids == ["node-a", "node-b"]
        end
        converged.should be_true

        # Wait briefly so wrong-secret and unsigned nodes attempt gossip
        sleep(120.milliseconds)
        node_a.all_live_node_ids.should eq(["node-a", "node-b"])
        node_wrong.live_peers.should be_empty
        node_unsigned.live_peers.should be_empty
        node_a.gossip_node.rejected_datagrams.should be > 0_i64

        # Craft an expired signed packet (timestamp 60s in the past, outside 5s replay_window)
        ip, port = QueryFlow::Cluster.resolve_host_port(node_a.gossip_addr)
        target_ip = Socket::IPAddress.new(ip, port)
        spoof_sender = QueryFlow::Cluster::NodeId.new("spoof-expired", 100_i64, "127.0.0.1:19999")
        expired_syn = QueryFlow::Cluster::Syn.new("sec-cluster", spoof_sender, {} of String => Int64)
        expired_env = QueryFlow::Cluster::SignedEnvelope.seal(
          expired_syn.to_json,
          secret,
          timestamp_ms: Time.utc.to_unix_ms - 60_000_i64
        )
        before_rej = node_a.gossip_node.rejected_datagrams
        attacker_sock.send(expired_env.to_json, to: target_ip)

        rejected_expired = wait_until(1.second) { node_a.gossip_node.rejected_datagrams > before_rej }
        rejected_expired.should be_true
        node_a.gossip_node.member_state("spoof-expired").should be_nil

        # Send a valid signed packet once (accepted), then replay the EXACT same envelope (nonce rejected!)
        replay_sender = QueryFlow::Cluster::NodeId.new("replay-probe", 200_i64, "127.0.0.1:19998")
        replay_syn = QueryFlow::Cluster::Syn.new("sec-cluster", replay_sender, {} of String => Int64)
        valid_env = QueryFlow::Cluster::SignedEnvelope.seal(replay_syn.to_json, secret)
        wire = valid_env.to_json

        attacker_sock.send(wire, to: target_ip)
        accepted = wait_until(1.second) { node_a.gossip_node.member_state("replay-probe") == QueryFlow::Cluster::MemberState::Alive }
        accepted.should be_true

        before_replay = node_a.gossip_node.rejected_datagrams
        attacker_sock.send(wire, to: target_ip)
        rejected_replay = wait_until(1.second) { node_a.gossip_node.rejected_datagrams > before_replay }
        rejected_replay.should be_true
      ensure
        attacker_sock.close
        node_unsigned.shutdown
        node_wrong.shutdown
        node_b.shutdown
        node_a.shutdown
      end
    end
  end

  describe "SWIM Failure Detection, Indirect Probing, Self-Refutation, and Eviction" do
    it "round-trips Ping, PingReq, PingAck, Leave, and legacy NodeDelta JSON messages" do
      sender = QueryFlow::Cluster::NodeId.new("n1", 10_i64, "127.0.0.1:7001")
      target = QueryFlow::Cluster::NodeId.new("n2", 20_i64, "127.0.0.1:7002")

      ping = QueryFlow::Cluster::Ping.new("c", sender, 42_u64, "n2")
      QueryFlow::Cluster::GossipMessage.from_json(ping.to_json).as(QueryFlow::Cluster::Ping).seq.should eq(42_u64)

      ping_req = QueryFlow::Cluster::PingReq.new("c", sender, 43_u64, target, "127.0.0.1:7001")
      parsed_req = QueryFlow::Cluster::GossipMessage.from_json(ping_req.to_json).as(QueryFlow::Cluster::PingReq)
      parsed_req.target.id.should eq("n2")
      parsed_req.requester_addr.should eq("127.0.0.1:7001")

      ping_ack = QueryFlow::Cluster::PingAck.new("c", sender, 43_u64, "n2", 7_u64)
      parsed_ack = QueryFlow::Cluster::GossipMessage.from_json(ping_ack.to_json).as(QueryFlow::Cluster::PingAck)
      parsed_ack.incarnation.should eq(7_u64)

      leave = QueryFlow::Cluster::Leave.new("c", sender, 3_u64)
      parsed_leave = QueryFlow::Cluster::GossipMessage.from_json(leave.to_json).as(QueryFlow::Cluster::Leave)
      parsed_leave.incarnation.should eq(3_u64)

      # Legacy NodeDelta JSON without state/incarnation defaults to Alive / 0
      legacy_json = %({"node_id":{"id":"n1","generation_id":10,"gossip_addr":"127.0.0.1:7001"},"heartbeat":1,"max_version":1,"kv":{}})
      legacy = QueryFlow::Cluster::NodeDelta.from_json(legacy_json)
      legacy.state.should eq(QueryFlow::Cluster::MemberState::Alive)
      legacy.incarnation.should eq(0_u64)
    end

    it "relays PingReq -> Ping -> PingAck across an intermediary node" do
      node_a = QueryFlow::Cluster::GossipNode.new(node_id: "node-a", cluster_id: "swim-probe", gossip_interval: 500.milliseconds)
      node_b = QueryFlow::Cluster::GossipNode.new(node_id: "node-b", cluster_id: "swim-probe", gossip_interval: 500.milliseconds)
      node_a.start
      node_b.start

      requester_sock = UDPSocket.new(Socket::Family::INET)
      requester_sock.bind("127.0.0.1", 0)
      requester_sock.read_timeout = 1.second

      begin
        local = requester_sock.local_address
        req_addr = QueryFlow::Cluster.format_host_port(local.address, local.port)
        req_id = QueryFlow::Cluster::NodeId.new("requester", 1_i64, req_addr)

        # Ask node_a to indirectly probe node_b via PingReq
        ping_req = QueryFlow::Cluster::PingReq.new("swim-probe", req_id, 99_u64, node_b.node_id, req_addr)
        ip, port = QueryFlow::Cluster.resolve_host_port(node_a.bound_addr)
        requester_sock.send(ping_req.to_json, to: Socket::IPAddress.new(ip, port))

        # Requester must receive relayed PingAck(seq=99, target_id="node-b") from node_a
        # (ignoring any interleaved gossip Syn packets from node_a's background tick).
        buf = Bytes.new(4096)
        ack : QueryFlow::Cluster::PingAck? = nil
        deadline = Time.instant + 1.second
        while Time.instant < deadline
          n, _remote = requester_sock.receive(buf)
          reply = QueryFlow::Cluster::GossipMessage.from_json(String.new(buf[0, n]))
          if reply.is_a?(QueryFlow::Cluster::PingAck)
            ack = reply
            break
          end
        end
        ack.should_not be_nil
        ack = ack.not_nil!
        ack.seq.should eq(99_u64)
        ack.target_id.should eq("node-b")
        ack.sender.id.should eq("node-a")
      ensure
        requester_sock.close
        node_b.shutdown
        node_a.shutdown
      end
    end

    it "self-refutes by incrementing incarnation when accused of being Suspect" do
      node_a = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "swim-refute",
          gossip_interval: 40.milliseconds
        )
      )

      node_b = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-b",
          cluster_id: "swim-refute",
          seeds: QueryFlow::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 40.milliseconds
        )
      )

      accuser_sock = UDPSocket.new(Socket::Family::INET)
      accuser_sock.bind("127.0.0.1", 0)
      accuser_sock.read_timeout = 1.second

      begin
        converged = wait_until(2.seconds) { node_a.live_peers.size == 1 && node_b.live_peers.size == 1 }
        converged.should be_true
        node_a.gossip_node.incarnation.should eq(0_u64)

        # Send a Syn accusing node-a of being Suspect at incarnation 0
        local = accuser_sock.local_address
        accuser_id = QueryFlow::Cluster::NodeId.new("accuser", 50_i64, QueryFlow::Cluster.format_host_port(local.address, local.port))
        suspect_delta = QueryFlow::Cluster::NodeDelta.new(
          node_id: node_a.gossip_node.node_id,
          heartbeat: 1_i64,
          max_version: 1_i64,
          kv: {} of String => QueryFlow::Cluster::VersionedValue,
          state: QueryFlow::Cluster::MemberState::Suspect,
          incarnation: 0_u64
        )
        syn = QueryFlow::Cluster::Syn.new("swim-refute", accuser_id, {"node-a" => 999_999_i64}, [suspect_delta])
        ip, port = QueryFlow::Cluster.resolve_host_port(node_a.gossip_addr)
        accuser_sock.send(syn.to_json, to: Socket::IPAddress.new(ip, port))

        # node-a must refute by bumping incarnation to 1 and staying Alive, and propagate to node-b!
        refuted = wait_until(2.seconds) do
          node_a.gossip_node.incarnation == 1_u64 &&
            node_a.gossip_node.member_state("node-a") == QueryFlow::Cluster::MemberState::Alive &&
            node_b.gossip_node.peer_incarnation("node-a") == 1_u64 &&
            node_b.gossip_node.member_state("node-a") == QueryFlow::Cluster::MemberState::Alive
        end
        refuted.should be_true
      ensure
        accuser_sock.close
        node_b.shutdown
        node_a.shutdown
      end
    end

    it "evicts Dead peers from @nodes after dead_evict_timeout to prevent memory leaks" do
      node_a = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "swim-evict",
          gossip_interval: 25.milliseconds,
          dead_node_timeout: 120.milliseconds,
          dead_evict_timeout: 150.milliseconds
        )
      )

      node_b = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-b",
          cluster_id: "swim-evict",
          seeds: QueryFlow::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 25.milliseconds,
          dead_node_timeout: 120.milliseconds,
          dead_evict_timeout: 150.milliseconds
        )
      )

      begin
        converged = wait_until(2.seconds) do
          node_a.gossip_node.tracked_node_count == 2 && node_b.gossip_node.tracked_node_count == 2
        end
        converged.should be_true

        node_b.shutdown

        # First transitions to Dead
        marked_dead = wait_until(2.seconds) do
          node_a.gossip_node.member_state("node-b") == QueryFlow::Cluster::MemberState::Dead
        end
        marked_dead.should be_true

        # Then gets pruned completely from @nodes after dead_evict_timeout!
        evicted = wait_until(2.seconds) do
          node_a.gossip_node.tracked_node_count == 1 &&
            node_a.gossip_node.member_state("node-b").nil?
        end
        evicted.should be_true
      ensure
        node_b.shutdown
        node_a.shutdown
      end
    end

    it "handles graceful Leave immediately without waiting for dead_node_timeout and evicts Left peers" do
      node_a = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "swim-leave",
          gossip_interval: 30.milliseconds,
          dead_node_timeout: 30.seconds,
          dead_evict_timeout: 200.milliseconds
        )
      )

      node_b = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-b",
          cluster_id: "swim-leave",
          seeds: QueryFlow::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 30.milliseconds,
          dead_node_timeout: 30.seconds,
          dead_evict_timeout: 200.milliseconds
        )
      )

      node_c = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-c",
          cluster_id: "swim-leave",
          seeds: QueryFlow::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 30.milliseconds,
          dead_node_timeout: 30.seconds,
          dead_evict_timeout: 200.milliseconds
        )
      )

      begin
        converged = wait_until(2.seconds) do
          node_a.live_peers.size == 2 && node_b.live_peers.size == 2 && node_c.live_peers.size == 2
        end
        converged.should be_true

        # node-c gracefully leaves despite 30s dead_node_timeout
        node_c.leave

        left_seen = wait_until(1.second) do
          node_a.all_live_node_ids == ["node-a", "node-b"] &&
            node_b.all_live_node_ids == ["node-a", "node-b"] &&
            node_a.gossip_node.left_peer_ids.includes?("node-c") &&
            node_b.gossip_node.left_peer_ids.includes?("node-c")
        end
        left_seen.should be_true

        # After dead_evict_timeout, node-c is cleanly pruned from memory
        evicted = wait_until(2.seconds) do
          node_a.gossip_node.tracked_node_count == 2 && node_b.gossip_node.tracked_node_count == 2
        end
        evicted.should be_true
      ensure
        node_c.shutdown
        node_b.shutdown
        node_a.shutdown
      end
    end

    it "chunks oversized KV deltas under max_datagram_bytes (including with HMAC envelopes) and converges all keys" do
      large_kv = {} of String => String
      30.times do |i|
        large_kv["key_#{i}"] = "v#{i}_" + ("x" * 180)
      end

      secret = "chunk-test-secret"
      node_a = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "swim-chunk",
          gossip_interval: 40.milliseconds,
          initial_kv: large_kv,
          cluster_secret: secret,
          max_datagram_bytes: 1_536
        )
      )

      node_b = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-b",
          cluster_id: "swim-chunk",
          seeds: QueryFlow::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 40.milliseconds,
          cluster_secret: secret,
          max_datagram_bytes: 1_536
        )
      )

      begin
        all_synced = wait_until(3.seconds) do
          (0...30).all? { |i| node_b.peer_key?("node-a", "key_#{i}") == large_kv["key_#{i}"] }
        end
        all_synced.should be_true
        node_a.gossip_node.datagrams_chunked.should be > 0_i64
      ensure
        node_b.shutdown
        node_a.shutdown
      end
    end
  end

  describe "Periodic Dynamic Seed Re-Resolution" do
    it "identifies static vs dynamic seed sources and supports non-blocking Dns#resolve_once" do
      QueryFlow::Cluster::SeedSource.static(["127.0.0.1:7280"]).dynamic?.should be_false
      QueryFlow::Cluster::SeedSource.env("QUERYFLOW_TEST_DYN").dynamic?.should be_true
      dns = QueryFlow::Cluster::SeedSource.dns("127.0.0.1:7280", timeout: 10.seconds, poll_interval: 1.second)
      dns.dynamic?.should be_true

      # Non-blocking resolve_once returns immediately even when only self is present (does NOT sleep 10s!)
      t0 = Time.instant
      dns.resolve_once(self_advertise_addr: "127.0.0.1:7280").should eq([] of String)
      (Time.instant - t0).should be < 500.milliseconds
    end

    it "periodically re-resolves dynamic seeds so isolated pods automatically join when seeds appear" do
      node_a = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "seed-refresh",
          gossip_interval: 30.milliseconds
        )
      )

      # Dynamic seed source starts empty (simulating K8s headless DNS cold-start or partition)
      dyn_seeds = DynamicTestSeedSource.new([] of String)
      node_b = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "node-b",
          cluster_id: "seed-refresh",
          seeds: dyn_seeds,
          gossip_interval: 30.milliseconds,
          seed_refresh_interval: 40.milliseconds
        )
      )

      begin
        sleep(80.milliseconds)
        node_b.live_peers.should be_empty

        # Now DNS / dynamic source starts returning node_a's address
        dyn_seeds.set_seeds([node_a.gossip_addr])

        rejoined = wait_until(2.seconds) do
          node_a.all_live_node_ids == ["node-a", "node-b"] &&
            node_b.all_live_node_ids == ["node-a", "node-b"]
        end
        rejoined.should be_true
        dyn_seeds.resolve_calls.should be >= 2
      ensure
        node_b.shutdown
        node_a.shutdown
      end
    end
  end
end
