require "./spec_helper"

private def send_peer_batch(
  sock : UDPSocket,
  target : Socket::IPAddress,
  cluster_id : String,
  sender : Colonnade::Cluster::NodeId,
  deltas : Array(Colonnade::Cluster::NodeDelta),
  secret : String? = nil,
) : Nil
  deltas.each_slice(20) do |slice|
    ack = Colonnade::Cluster::Ack.new(cluster_id, sender, slice)
    wire = if secret
             Colonnade::Cluster::SignedEnvelope.seal(ack.to_json, secret).to_json
           else
             ack.to_json
           end
    sock.send(wire, to: target)
  end
end

describe "Wave 1B: 500-Node SWIM Scalability & Epoch-Cached Topology" do
  describe "Bounded Partial-Subset Syn Digests (500-Node Single-MTU UDP)" do
    it "uses DEFAULT_FANOUT = 3 and validates max_digest_entries" do
      Colonnade::Cluster::GossipNode::DEFAULT_FANOUT.should eq(3)
      Colonnade::Cluster::GossipNode::DEFAULT_MAX_DIGEST_ENTRIES.should eq(32)

      expect_raises(Colonnade::Cluster::ClusterError) do
        Colonnade::Cluster::GossipNode.new(node_id: "bad-digest", max_digest_entries: 0)
      end
    end

    it "keeps every Syn datagram under 2048 bytes with 500 nodes registered (plain and HMAC) and rotates across all 500 peers" do
      [nil, "prod-500-node-hmac-secret"].each do |secret|
        node = Colonnade::Cluster::GossipNode.new(
          node_id: "coord-000",
          cluster_id: "scale-500",
          gossip_interval: 5.seconds,
          dead_node_timeout: 30.seconds,
          cluster_secret: secret,
          max_digest_entries: 32
        )
        node.start

        injector = UDPSocket.new(Socket::Family::INET)
        listener = UDPSocket.new(Socket::Family::INET)
        listener.bind("127.0.0.1", 0)
        listener.read_timeout = 2.seconds

        begin
          ip, port = Colonnade::Cluster.resolve_host_port(node.bound_addr)
          node_addr = Socket::IPAddress.new(ip, port)

          # Register 500 distinct live peers into `node` via Ack datagrams.
          peers = Array(Colonnade::Cluster::NodeDelta).new(500) do |i|
            nid = Colonnade::Cluster::NodeId.new(
              "ingester-#{i.to_s.rjust(3, '0')}",
              1_000_i64 + i,
              "10.0.#{i // 250}.#{(i % 250) + 1}:7280"
            )
            kv = {
              Colonnade::Cluster::KEY_QUERY_ADDR => Colonnade::Cluster::VersionedValue.new("10.0.#{i // 250}.#{(i % 250) + 1}:4319", 1_i64),
              Colonnade::Cluster::KEY_ROLE       => Colonnade::Cluster::VersionedValue.new("ingester", 2_i64),
              Colonnade::Cluster::KEY_DRAINING   => Colonnade::Cluster::VersionedValue.new("false", 3_i64),
            }
            Colonnade::Cluster::NodeDelta.new(
              node_id: nid,
              heartbeat: 10_i64,
              max_version: 3_i64,
              kv: kv,
              state: Colonnade::Cluster::MemberState::Alive,
              incarnation: 0_u64
            )
          end

          send_peer_batch(injector, node_addr, "scale-500", peers.first.node_id, peers, secret: secret)

          loaded = wait_until(3.seconds) { node.tracked_node_count == 501 }
          loaded.should be_true

          # Verify 20 consecutive rotating Syn snapshots:
          # - Always include self ("coord-000")
          # - Bounded to at most max_digest_entries + 1 = 33 entries
          # - Wire bytes (plain or HMAC-sealed) strictly < 2048 bytes (single-MTU class)
          # - Cover all 500 peers within ceil(500 / 32) = 16 rotations
          seen_peers = Set(String).new
          16.times do
            syn = node.build_syn_message
            syn.digest.has_key?("coord-000").should be_true
            syn.digest.size.should eq(33)

            wire = if secret
                     Colonnade::Cluster::SignedEnvelope.seal(syn.to_json, secret).to_json
                   else
                     syn.to_json
                   end
            wire.bytesize.should be < 2048

            syn.digest.each_key do |id|
              seen_peers << id unless id == "coord-000"
            end
          end
          seen_peers.size.should eq(500)

          # Also verify an actual UDP Syn emitted by `gossip_now` onto the wire is < 2048 bytes!
          local = listener.local_address
          listener_addr = Colonnade::Cluster.format_host_port(local.address, local.port)
          node.update_seeds([listener_addr])
          node.gossip_now

          buf = Bytes.new(8192)
          n, _remote = listener.receive(buf)
          n.should be > 0
          n.should be < 2048

          raw = String.new(buf[0, n])
          inner = if secret
                    env = Colonnade::Cluster::SignedEnvelope.from_json(raw)
                    env.verify_mac(secret).should be_true
                    env.payload
                  else
                    raw
                  end
          parsed = Colonnade::Cluster::GossipMessage.from_json(inner).as(Colonnade::Cluster::Syn)
          parsed.digest.has_key?("coord-000").should be_true
          parsed.digest.size.should eq(33)
        ensure
          listener.close
          injector.close
          node.shutdown
        end
      end
    end
  end

  describe "Dynamic SWIM Retransmit Scaling" do
    it "scales dissemination_retransmits as max(4, ceil(log2(max(2, node_count)) * 2))" do
      Colonnade::Cluster::GossipNode.dissemination_retransmits(1).should eq(4)
      Colonnade::Cluster::GossipNode.dissemination_retransmits(2).should eq(4)
      Colonnade::Cluster::GossipNode.dissemination_retransmits(4).should eq(4)
      Colonnade::Cluster::GossipNode.dissemination_retransmits(8).should eq(6)
      Colonnade::Cluster::GossipNode.dissemination_retransmits(16).should eq(8)
      Colonnade::Cluster::GossipNode.dissemination_retransmits(64).should eq(12)
      Colonnade::Cluster::GossipNode.dissemination_retransmits(500).should eq(18)
      Colonnade::Cluster::GossipNode.dissemination_retransmits(1000).should eq(20)

      node = Colonnade::Cluster::GossipNode.new(
        node_id: "retransmit-self",
        cluster_id: "scale-retransmit",
        gossip_interval: 5.seconds,
        dead_node_timeout: 30.seconds
      )
      node.start
      injector = UDPSocket.new(Socket::Family::INET)
      begin
        # Initially only self (node_count == 1) -> 4
        node.dissemination_retransmits.should eq(4)

        ip, port = Colonnade::Cluster.resolve_host_port(node.bound_addr)
        node_addr = Socket::IPAddress.new(ip, port)

        peers = Array(Colonnade::Cluster::NodeDelta).new(499) do |i|
          nid = Colonnade::Cluster::NodeId.new("p-#{i}", 100_i64 + i, "10.1.#{i // 250}.#{(i % 250) + 1}:7280")
          Colonnade::Cluster::NodeDelta.new(nid, 1_i64, 1_i64, {} of String => Colonnade::Cluster::VersionedValue)
        end
        send_peer_batch(injector, node_addr, "scale-retransmit", peers.first.node_id, peers)

        loaded = wait_until(3.seconds) { node.tracked_node_count == 500 }
        loaded.should be_true
        node.dissemination_retransmits.should eq(18)
      ensure
        injector.close
        node.shutdown
      end
    end
  end

  describe "O(K) Delta Chunking" do
    it "chunks large multi-key KV payloads and large multi-peer deltas in O(K) strictly under max_datagram_bytes" do
      # 1) Large single-node KV map (120 keys) with HMAC enabled and tight 1536-byte datagram limit
      large_kv = {} of String => String
      120.times do |i|
        large_kv["metric_key_#{i.to_s.rjust(3, '0')}"] = "val_#{i}_" + ("a" * 80)
      end

      secret = "ok-chunk-secret"
      node_a = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "chunk-a",
          cluster_id: "scale-chunk-kv",
          gossip_interval: 40.milliseconds,
          initial_kv: large_kv,
          cluster_secret: secret,
          max_datagram_bytes: 1_536
        )
      )

      node_b = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "chunk-b",
          cluster_id: "scale-chunk-kv",
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 40.milliseconds,
          cluster_secret: secret,
          max_datagram_bytes: 1_536
        )
      )

      begin
        t0 = Time.instant
        synced = wait_until(3.seconds) do
          (0...120).all? { |i| node_b.peer_key?("chunk-a", "metric_key_#{i.to_s.rjust(3, '0')}") == large_kv["metric_key_#{i.to_s.rjust(3, '0')}"] }
        end
        elapsed = Time.instant - t0
        synced.should be_true
        node_a.gossip_node.datagrams_chunked.should be > 0_i64
        elapsed.should be < 2.seconds
      ensure
        node_b.shutdown
        node_a.shutdown
      end

      # 2) Multi-peer chunking: 200 peers responded to a fresh joiner's Syn under 2048-byte limit
      hub = Colonnade::Cluster::GossipNode.new(
        node_id: "hub",
        cluster_id: "scale-chunk-peers",
        gossip_interval: 5.seconds,
        dead_node_timeout: 30.seconds,
        cluster_secret: secret,
        max_datagram_bytes: 2_048
      )
      hub.start

      client_sock = UDPSocket.new(Socket::Family::INET)
      client_sock.bind("127.0.0.1", 0)
      client_sock.recv_buffer_size = 2 * 1024 * 1024
      client_sock.read_timeout = 500.milliseconds

      begin
        ip, port = Colonnade::Cluster.resolve_host_port(hub.bound_addr)
        hub_addr = Socket::IPAddress.new(ip, port)

        peers = Array(Colonnade::Cluster::NodeDelta).new(200) do |i|
          nid = Colonnade::Cluster::NodeId.new("peer-#{i.to_s.rjust(3, '0')}", 2_000_i64 + i, "10.2.0.#{(i % 250) + 1}:7280")
          kv = {
            Colonnade::Cluster::KEY_QUERY_ADDR => Colonnade::Cluster::VersionedValue.new("10.2.0.#{(i % 250) + 1}:4319", 1_i64),
            Colonnade::Cluster::KEY_ROLE       => Colonnade::Cluster::VersionedValue.new("ingester", 2_i64),
          }
          Colonnade::Cluster::NodeDelta.new(nid, 5_i64, 2_i64, kv)
        end
        send_peer_batch(client_sock, hub_addr, "scale-chunk-peers", peers.first.node_id, peers, secret: secret)
        wait_until(3.seconds) { hub.tracked_node_count == 201 }.should be_true

        # Send a fresh joiner Syn (digest has only itself -> full sync response, chunked!)
        local = client_sock.local_address
        joiner_id = Colonnade::Cluster::NodeId.new("fresh-joiner", 99_999_i64, Colonnade::Cluster.format_host_port(local.address, local.port))
        syn = Colonnade::Cluster::Syn.new("scale-chunk-peers", joiner_id, {"fresh-joiner" => 1_i64})
        t_start = Time.instant
        client_sock.send(Colonnade::Cluster::SignedEnvelope.seal(syn.to_json, secret).to_json, to: hub_addr)

        received_ids = Set(String).new
        datagram_count = 0
        max_seen_bytes = 0
        buf = Bytes.new(8192)

        loop do
          begin
            n, _remote = client_sock.receive(buf)
          rescue IO::TimeoutError
            break
          end
          datagram_count += 1
          max_seen_bytes = n if n > max_seen_bytes
          n.should be <= 2_048

          env = Colonnade::Cluster::SignedEnvelope.from_json(String.new(buf[0, n]))
          env.verify_mac(secret).should be_true
          msg = Colonnade::Cluster::GossipMessage.from_json(env.payload)
          case msg
          when Colonnade::Cluster::SynAck
            msg.delta.each { |d| received_ids << d.node_id.id }
          when Colonnade::Cluster::Ack
            msg.delta.each { |d| received_ids << d.node_id.id }
          end
          break if received_ids.size >= 201
        end

        chunk_elapsed = Time.instant - t_start
        chunk_elapsed.should be < 1.second
        datagram_count.should be > 1
        max_seen_bytes.should be <= 2_048
        received_ids.size.should eq(201) # hub + 200 peers
        hub.datagrams_chunked.should be > 0_i64
      ensure
        client_sock.close
        hub.shutdown
      end
    end
  end

  describe "Non-Blocking Cached DNS Resolution" do
    it "caches resolved hostname and numeric IP addresses and serves gossip without blocking" do
      node_a = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "dns-a",
          cluster_id: "scale-dns",
          gossip_interval: 40.milliseconds,
          dns_cache_ttl: 120.milliseconds
        )
      )

      _ip, port_a = Colonnade::Cluster.resolve_host_port(node_a.gossip_addr)
      hostname_seed = "localhost:#{port_a}"

      node_b = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "dns-b",
          cluster_id: "scale-dns",
          seeds: Colonnade::Cluster::SeedSource.static([hostname_seed]),
          gossip_interval: 40.milliseconds,
          dns_cache_ttl: 120.milliseconds
        )
      )

      begin
        converged = wait_until(2.seconds) do
          node_a.all_live_node_ids == ["dns-a", "dns-b"] &&
            node_b.all_live_node_ids == ["dns-a", "dns-b"]
        end
        converged.should be_true

        # Both hostname seed and numeric peer IP should be cached in `node_b`'s DNS cache
        cached_host = node_b.gossip_node.cached_address?(hostname_seed)
        cached_host.should_not be_nil
        node_b.gossip_node.dns_cache_size.should be >= 1

        # Wait past TTL (120ms) and verify stale-while-revalidate async refresh keeps gossip working smoothly
        sleep(160.milliseconds)
        node_b.gossip_node.gossip_now
        node_b.gossip_node.cached_address?(hostname_seed).should_not be_nil
      ensure
        node_b.shutdown
        node_a.shutdown
      end
    end
  end

  describe "Epoch-Cached O(1) Topology, ConsistentHashRing, and Routing Helpers" do
    it "reuses exact cached live_peers and ConsistentHashRing when topology is unchanged and invalidates immediately on join, drain, and leave" do
      node_a = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "ing-a",
          cluster_id: "scale-cache",
          query_addr: "127.0.0.1:4601",
          role: Colonnade::Cluster::NodeRole::Ingester,
          gossip_interval: 40.milliseconds
        )
      )

      node_b : Colonnade::Cluster::ClusterMembership? = nil
      node_c : Colonnade::Cluster::ClusterMembership? = nil

      begin
        # Warm cache on single node and verify exact object reuse across repeated calls (even across heartbeat ticks)
        peers_1 = node_a.live_peers
        ring_1 = node_a.hash_ring(role: Colonnade::Cluster::NodeRole::Ingester)
        epoch_1 = node_a.topology_epoch

        sleep(100.milliseconds) # multiple heartbeat ticks; topology unchanged!
        peers_2 = node_a.live_peers
        ring_2 = node_a.hash_ring(role: Colonnade::Cluster::NodeRole::Ingester)

        node_a.topology_epoch.should eq(epoch_1)
        peers_2.same?(peers_1).should be_true
        ring_2.same?(ring_1).should be_true

        # Join node_b -> topology_epoch bumps and cache invalidates immediately!
        node_b = Colonnade::Cluster::ClusterMembership.join(
          Colonnade::Cluster::ClusterConfig.new(
            node_id: "ing-b",
            cluster_id: "scale-cache",
            query_addr: "127.0.0.1:4602",
            role: Colonnade::Cluster::NodeRole::Ingester,
            seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
            gossip_interval: 40.milliseconds
          )
        )

        joined_b = wait_until(2.seconds) { node_a.live_peers.size == 1 }
        joined_b.should be_true

        epoch_2 = node_a.topology_epoch
        epoch_2.should be > epoch_1
        peers_3 = node_a.live_peers
        ring_3 = node_a.hash_ring(role: Colonnade::Cluster::NodeRole::Ingester)
        peers_3.same?(peers_1).should be_false
        ring_3.same?(ring_1).should be_false
        ring_3.nodes.should eq(["ing-a", "ing-b"])

        # Subsequent calls in steady state reuse the new cached ring/peers in O(1)
        node_a.live_peers.same?(peers_3).should be_true
        node_a.hash_ring(role: Colonnade::Cluster::NodeRole::Ingester).same?(ring_3).should be_true

        # Join node_c (QueryWorker)
        node_c = Colonnade::Cluster::ClusterMembership.join(
          Colonnade::Cluster::ClusterConfig.new(
            node_id: "qw-c",
            cluster_id: "scale-cache",
            query_addr: "127.0.0.1:4603",
            role: Colonnade::Cluster::NodeRole::QueryWorker,
            seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
            gossip_interval: 40.milliseconds
          )
        )

        joined_c = wait_until(2.seconds) { node_a.live_peers.size == 2 }
        joined_c.should be_true

        qw_ring_1 = node_a.hash_ring(role: Colonnade::Cluster::NodeRole::QueryWorker)
        qw_ring_1.nodes.should eq(["qw-c"])
        node_a.hash_ring(role: Colonnade::Cluster::NodeRole::QueryWorker).same?(qw_ring_1).should be_true

        # Peer drains -> cache invalidates immediately and ing-b disappears from ingester ring
        node_b.not_nil!.start_draining
        drained_b = wait_until(2.seconds) do
          node_a.ingester_peers.empty? &&
            node_a.hash_ring(role: Colonnade::Cluster::NodeRole::Ingester).nodes == ["ing-a"]
        end
        drained_b.should be_true

        ring_4 = node_a.hash_ring(role: Colonnade::Cluster::NodeRole::Ingester)
        ring_4.same?(ring_3).should be_false

        # Peer leaves -> cache invalidates immediately and qw-c disappears from query worker ring
        node_c.not_nil!.leave
        left_c = wait_until(2.seconds) do
          node_a.query_worker_peers.empty? &&
            node_a.hash_ring(role: Colonnade::Cluster::NodeRole::QueryWorker).empty?
        end
        left_c.should be_true

        qw_ring_2 = node_a.hash_ring(role: Colonnade::Cluster::NodeRole::QueryWorker)
        qw_ring_2.same?(qw_ring_1).should be_false
      ensure
        node_c.try(&.shutdown)
        node_b.try(&.shutdown)
        node_a.shutdown
      end
    end

    it "provides deterministic route_ingesters and query_worker_for_split across all cluster roles" do
      ing_1 = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "ing-1",
          cluster_id: "scale-routing",
          query_addr: "127.0.0.1:4701",
          role: Colonnade::Cluster::NodeRole::Ingester,
          gossip_interval: 40.milliseconds
        )
      )

      ing_2 = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "ing-2",
          cluster_id: "scale-routing",
          query_addr: "127.0.0.1:4702",
          role: Colonnade::Cluster::NodeRole::Ingester,
          seeds: Colonnade::Cluster::SeedSource.static([ing_1.gossip_addr]),
          gossip_interval: 40.milliseconds
        )
      )

      qw_1 = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "qw-1",
          cluster_id: "scale-routing",
          query_addr: "127.0.0.1:4703",
          role: Colonnade::Cluster::NodeRole::QueryWorker,
          seeds: Colonnade::Cluster::SeedSource.static([ing_1.gossip_addr]),
          gossip_interval: 40.milliseconds
        )
      )

      qw_2 = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "qw-2",
          cluster_id: "scale-routing",
          query_addr: "127.0.0.1:4704",
          role: Colonnade::Cluster::NodeRole::QueryWorker,
          seeds: Colonnade::Cluster::SeedSource.static([ing_1.gossip_addr]),
          gossip_interval: 40.milliseconds
        )
      )

      all_1 = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "all-1",
          cluster_id: "scale-routing",
          query_addr: "127.0.0.1:4705",
          role: Colonnade::Cluster::NodeRole::All,
          seeds: Colonnade::Cluster::SeedSource.static([ing_1.gossip_addr]),
          gossip_interval: 40.milliseconds
        )
      )

      begin
        converged = wait_until(3.seconds) do
          [ing_1, ing_2, qw_1, qw_2, all_1].all? { |m| m.live_peers.size == 4 }
        end
        converged.should be_true

        valid_ingesters = {"ing-1" => "127.0.0.1:4701", "ing-2" => "127.0.0.1:4702", "all-1" => "127.0.0.1:4705"}
        valid_qws = {"qw-1" => "127.0.0.1:4703", "qw-2" => "127.0.0.1:4704", "all-1" => "127.0.0.1:4705"}

        # route_ingesters agrees identically across Ingester, QueryWorker, and All nodes (including self!)
        50.times do |i|
          r_from_ing = ing_1.route_ingesters("tenant-#{i % 5}", "traces", "part-#{i}", replicas: 2)
          r_from_qw = qw_1.route_ingesters("tenant-#{i % 5}", "traces", "part-#{i}", replicas: 2)
          r_from_all = all_1.route_ingesters("tenant-#{i % 5}", "traces", "part-#{i}", replicas: 2)

          r_from_ing.size.should eq(2)
          r_from_ing.map(&.node_id).uniq.size.should eq(2)
          r_from_ing.map(&.node_id).should eq(r_from_qw.map(&.node_id))
          r_from_ing.map(&.node_id).should eq(r_from_all.map(&.node_id))

          r_from_ing.each do |peer|
            valid_ingesters.has_key?(peer.node_id).should be_true
            peer.query_addr.should eq(valid_ingesters[peer.node_id])
            peer.role.serves?(Colonnade::Cluster::NodeRole::Ingester).should be_true
          end
        end

        # Default replicas == 2, replicas <= 0 returns empty
        qw_1.route_ingesters("acme", "logs", "p0").size.should eq(2)
        qw_1.route_ingesters("acme", "logs", "p0", replicas: 0).should be_empty

        # query_worker_for_split agrees identically across all nodes and distributes splits across workers
        seen_workers = Set(String).new
        60.times do |i|
          split_key = "s3://bucket/tenant-a/logs/2026/01/seg-#{i}.parquet"
          w_from_ing = ing_1.query_worker_for_split(split_key).not_nil!
          w_from_qw = qw_1.query_worker_for_split(split_key).not_nil!
          w_from_all = all_1.query_worker_for_split(split_key).not_nil!

          w_from_ing.node_id.should eq(w_from_qw.node_id)
          w_from_ing.node_id.should eq(w_from_all.node_id)
          w_from_ing.query_addr.should eq(valid_qws[w_from_ing.node_id])
          w_from_ing.role.serves?(Colonnade::Cluster::NodeRole::QueryWorker).should be_true
          seen_workers << w_from_ing.node_id
        end
        seen_workers.size.should eq(3)

        # When ing_1 starts draining, it is excluded from its own route_ingesters results immediately!
        ing_1.start_draining
        20.times do |i|
          routed = ing_1.route_ingesters("tenant-d", "metrics", "p-#{i}", replicas: 3)
          routed.map(&.node_id).should_not contain("ing-1")
        end
      ensure
        all_1.shutdown
        qw_2.shutdown
        qw_1.shutdown
        ing_2.shutdown
        ing_1.shutdown
      end
    end

    it "serves 1,000+ routed lookups in O(1) against a 500-node cached topology without rebuilding rings" do
      coord = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "coord-main",
          cluster_id: "scale-500-ring",
          query_addr: "127.0.0.1:4800",
          role: Colonnade::Cluster::NodeRole::QueryWorker,
          gossip_interval: 5.seconds,
          dead_node_timeout: 30.seconds
        )
      )

      injector = UDPSocket.new(Socket::Family::INET)
      begin
        ip, port = Colonnade::Cluster.resolve_host_port(coord.gossip_addr)
        coord_addr = Socket::IPAddress.new(ip, port)

        peers = Array(Colonnade::Cluster::NodeDelta).new(500) do |i|
          role_str = i < 250 ? "ingester" : "query_worker"
          nid = Colonnade::Cluster::NodeId.new(
            "node-#{i.to_s.rjust(3, '0')}",
            5_000_i64 + i,
            "10.5.#{i // 250}.#{(i % 250) + 1}:7280"
          )
          kv = {
            Colonnade::Cluster::KEY_QUERY_ADDR => Colonnade::Cluster::VersionedValue.new("10.5.#{i // 250}.#{(i % 250) + 1}:4319", 1_i64),
            Colonnade::Cluster::KEY_ROLE       => Colonnade::Cluster::VersionedValue.new(role_str, 2_i64),
            Colonnade::Cluster::KEY_DRAINING   => Colonnade::Cluster::VersionedValue.new("false", 3_i64),
          }
          Colonnade::Cluster::NodeDelta.new(nid, 1_i64, 3_i64, kv)
        end
        send_peer_batch(injector, coord_addr, "scale-500-ring", peers.first.node_id, peers)

        loaded = wait_until(3.seconds) { coord.live_peers.size == 500 }
        loaded.should be_true
        coord.ingester_peers.size.should eq(250)
        coord.query_worker_peers.size.should eq(250)

        # Warm both rings once
        ing_ring = coord.hash_ring(role: Colonnade::Cluster::NodeRole::Ingester)
        qw_ring = coord.hash_ring(role: Colonnade::Cluster::NodeRole::QueryWorker)
        ing_ring.size.should eq(250)
        qw_ring.size.should eq(251) # 250 peers + self (coord-main)

        t0 = Time.instant
        1_000.times do |i|
          targets = coord.route_ingesters("tenant-#{i % 20}", "logs", "part-#{i}", replicas: 2)
          targets.size.should eq(2)
          worker = coord.query_worker_for_split("split-#{i}")
          worker.should_not be_nil
        end
        elapsed = Time.instant - t0

        # Cached rings must be identical instances and 1,000 dual-ring lookups must be blazing fast!
        coord.hash_ring(role: Colonnade::Cluster::NodeRole::Ingester).same?(ing_ring).should be_true
        coord.hash_ring(role: Colonnade::Cluster::NodeRole::QueryWorker).same?(qw_ring).should be_true
        elapsed.should be < 1.second
      ensure
        injector.close
        coord.shutdown
      end
    end
  end

  describe "Strict Single-Ethernet-MTU (< 1400B) Default Datagram Guard" do
    it "defaults SAFE_DATAGRAM_BYTES strictly under 1400B and trims Syn digests & events for long node IDs (plain and HMAC)" do
      Colonnade::Cluster::GossipNode::SAFE_DATAGRAM_BYTES.should be < 1400

      [nil, "mtu-1400-hmac-secret"].each do |secret|
        node = Colonnade::Cluster::GossipNode.new(
          node_id: "colonnade-coord-us-east-1a-prod-0000",
          cluster_id: "mtu-1400-test",
          gossip_interval: 10.seconds,
          dead_node_timeout: 60.seconds,
          cluster_secret: secret,
        )
        node.start
        injector = UDPSocket.new(Socket::Family::INET)
        client = UDPSocket.new(Socket::Family::INET)
        client.bind("127.0.0.1", 0)
        client.recv_buffer_size = 2 * 1024 * 1024
        client.read_timeout = 300.milliseconds

        begin
          ip, port = Colonnade::Cluster.resolve_host_port(node.bound_addr)
          target = Socket::IPAddress.new(ip, port)

          # Register 80 peers with long 45-char K8s pod names + leave events to trigger both digest & event trimming
          peers = Array(Colonnade::Cluster::NodeDelta).new(80) do |i|
            nid = Colonnade::Cluster::NodeId.new(
              "colonnade-ingester-us-east-1a-stateful-#{i.to_s.rjust(4, '0')}",
              5_000_i64 + i,
              "10.20.0.#{i + 1}:7280"
            )
            kv = {
              Colonnade::Cluster::KEY_QUERY_ADDR => Colonnade::Cluster::VersionedValue.new("10.20.0.#{i + 1}:4319", 1_i64),
              Colonnade::Cluster::KEY_ROLE       => Colonnade::Cluster::VersionedValue.new("ingester", 2_i64),
            }
            Colonnade::Cluster::NodeDelta.new(nid, 5_i64, 2_i64, kv)
          end
          send_peer_batch(injector, target, "mtu-1400-test", peers.first.node_id, peers, secret: secret)
          wait_until(3.seconds) { node.tracked_node_count == 81 }.should be_true

          # Trigger 5 leave events into dissemination queue
          5.times do |k|
            lv = Colonnade::Cluster::Leave.new("mtu-1400-test", peers[75 + k].node_id, 1_u64)
            wire = secret ? Colonnade::Cluster::SignedEnvelope.seal(lv.to_json, secret).to_json : lv.to_json
            injector.send(wire, to: target)
          end
          wait_until(2.seconds) { node.left_peer_ids.size == 5 }.should be_true

          10.times do
            syn = node.build_syn_message
            wire = secret ? Colonnade::Cluster::SignedEnvelope.seal(syn.to_json, secret).to_json : syn.to_json
            wire.bytesize.should be < 1400
            syn.digest.has_key?("colonnade-coord-us-east-1a-prod-0000").should be_true
          end

          # Fresh joiner Syn -> every SynAck / Ack response datagram must stay strictly < 1400 bytes!
          local = client.local_address
          joiner_id = Colonnade::Cluster::NodeId.new("joiner-mtu", 99_i64, Colonnade::Cluster.format_host_port(local.address, local.port))
          jsyn = Colonnade::Cluster::Syn.new("mtu-1400-test", joiner_id, {"joiner-mtu" => 1_i64})
          jwire = secret ? Colonnade::Cluster::SignedEnvelope.seal(jsyn.to_json, secret).to_json : jsyn.to_json
          client.send(jwire, to: target)

          received = 0
          buf = Bytes.new(4096)
          loop do
            begin
              n, _ = client.receive(buf)
            rescue IO::TimeoutError
              break
            end
            n.should be < 1400
            received += 1
          end
          received.should be > 5
        ensure
          client.close
          injector.close
          node.shutdown
        end
      end
    end
  end
end
