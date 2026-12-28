require "./spec_helper"

describe Colonnade::Cluster do
  describe ".resolve_host_port and .parse_host_port" do
    it "resolves numeric IPv4 addresses without DNS" do
      host, port = Colonnade::Cluster.resolve_host_port("127.0.0.1:7280")
      host.should eq("127.0.0.1")
      port.should eq(7280)
    end

    it "resolves bracketed numeric IPv6 addresses without DNS" do
      host, port = Colonnade::Cluster.resolve_host_port("[::1]:7280")
      host.should eq("::1")
      port.should eq(7280)
      Colonnade::Cluster.format_host_port(host, port).should eq("[::1]:7280")
    end

    it "resolves DNS hostnames such as localhost" do
      host, port = Colonnade::Cluster.resolve_host_port("localhost:4319")
      ["127.0.0.1", "::1"].should contain(host)
      port.should eq(4319)
    end

    it "raises ClusterError for malformed host:port strings" do
      expect_raises(Colonnade::Cluster::ClusterError) do
        Colonnade::Cluster.resolve_host_port("no-port-here")
      end
      expect_raises(Colonnade::Cluster::ClusterError) do
        Colonnade::Cluster.resolve_host_port("127.0.0.1:99999")
      end
      expect_raises(Colonnade::Cluster::ClusterError) do
        Colonnade::Cluster.resolve_host_port("::1:7280")
      end
    end
  end

  describe Colonnade::Cluster::SeedSource do
    it "resolves Static seeds while deduplicating and excluding self" do
      src = Colonnade::Cluster::SeedSource.static([
        " 10.0.0.1:7280 ",
        "10.0.0.2:7280",
        "10.0.0.1:7280",
        "",
      ])

      src.resolve.should eq(["10.0.0.1:7280", "10.0.0.2:7280"])
      src.resolve(self_advertise_addr: "10.0.0.1:7280").should eq(["10.0.0.2:7280"])
    end

    it "resolves Env seeds from an environment variable" do
      var = "COLONNADE_TEST_SEEDS_#{Random.rand(1_000_000)}"
      begin
        ENV.delete(var)
        Colonnade::Cluster::SeedSource.env(var).resolve.should eq([] of String)

        ENV[var] = "127.0.0.1:7001, 127.0.0.1:7002 , 127.0.0.1:7001"
        src = Colonnade::Cluster::SeedSource.env(var)
        src.resolve.should eq(["127.0.0.1:7001", "127.0.0.1:7002"])
        src.resolve(self_advertise_addr: "127.0.0.1:7001").should eq(["127.0.0.1:7002"])
      ensure
        ENV.delete(var)
      end
    end

    it "resolves Dns seeds for localhost and handles cold-start timeout cleanly" do
      dns = Colonnade::Cluster::SeedSource.dns("localhost:7280", timeout: 1.second, poll_interval: 20.milliseconds)
      addrs = dns.resolve
      addrs.should_not be_empty
      addrs.any? { |a| a == "127.0.0.1:7280" || a == "[::1]:7280" }.should be_true

      # If only self is present (simulated via numeric IP matching self), retries until timeout and returns empty.
      cold_start = Colonnade::Cluster::SeedSource.dns("127.0.0.1:7280", timeout: 60.milliseconds, poll_interval: 15.milliseconds)
      cold_start.resolve(self_advertise_addr: "127.0.0.1:7280").should eq([] of String)
    end

    it "auto-detects Kubernetes DNS vs Env in SeedSource.from_env" do
      seeds_env = "COLONNADE_TEST_ENV_SEEDS_#{Random.rand(1_000_000)}"
      k8s_svc_env = "COLONNADE_TEST_K8S_SVC_#{Random.rand(1_000_000)}"
      prev_k8s_host = ENV["KUBERNETES_SERVICE_HOST"]?

      begin
        ENV.delete("KUBERNETES_SERVICE_HOST")
        ENV.delete(k8s_svc_env)
        ENV[seeds_env] = "10.0.0.1:7280"

        src_env = Colonnade::Cluster::SeedSource.from_env(seeds_env: seeds_env, k8s_service_env: k8s_svc_env)
        src_env.should be_a(Colonnade::Cluster::SeedSource::Env)
        src_env.resolve.should eq(["10.0.0.1:7280"])

        ENV["KUBERNETES_SERVICE_HOST"] = "10.96.0.1"
        ENV[k8s_svc_env] = "localhost:7280"

        src_k8s = Colonnade::Cluster::SeedSource.from_env(
          seeds_env: seeds_env,
          k8s_service_env: k8s_svc_env,
          dns_timeout: 500.milliseconds
        )
        src_k8s.should be_a(Colonnade::Cluster::SeedSource::Dns)
        src_k8s.resolve.should_not be_empty
      ensure
        ENV.delete(seeds_env)
        ENV.delete(k8s_svc_env)
        if prev_k8s_host
          ENV["KUBERNETES_SERVICE_HOST"] = prev_k8s_host
        else
          ENV.delete("KUBERNETES_SERVICE_HOST")
        end
      end
    end
  end

  describe Colonnade::Cluster::ClusterMembership do
    it "discovers peers in a 2-node UDP gossip cluster with dynamic ports" do
      node_a = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "test-2node",
          gossip_listen_addr: "127.0.0.1:0",
          query_addr: "127.0.0.1:4311",
          gossip_interval: 50.milliseconds,
          dead_node_timeout: 5.seconds
        )
      )

      node_b = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-b",
          cluster_id: "test-2node",
          gossip_listen_addr: "127.0.0.1:0",
          query_addr: "127.0.0.1:4312",
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 50.milliseconds,
          dead_node_timeout: 5.seconds
        )
      )

      begin
        node_a.gossip_addr.ends_with?(":0").should be_false
        node_b.gossip_addr.ends_with?(":0").should be_false

        converged = wait_until(2.seconds) do
          node_a.live_peers.size == 1 && node_b.live_peers.size == 1
        end
        converged.should be_true

        peer_b_on_a = node_a.live_peers.first
        peer_b_on_a.node_id.should eq("node-b")
        peer_b_on_a.query_addr.should eq("127.0.0.1:4312")
        peer_b_on_a.gossip_addr.should eq(node_b.gossip_addr)

        peer_a_on_b = node_b.live_peers.first
        peer_a_on_b.node_id.should eq("node-a")
        peer_a_on_b.query_addr.should eq("127.0.0.1:4311")
        peer_a_on_b.gossip_addr.should eq(node_a.gossip_addr)

        node_a.all_live_node_ids.should eq(["node-a", "node-b"])
        node_b.all_live_node_ids.should eq(["node-a", "node-b"])
      ensure
        node_b.shutdown
        node_a.shutdown
      end
    end

    it "transitively discovers all peers in a 3-node cluster via a single seed" do
      node_a = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "test-3node",
          gossip_listen_addr: "127.0.0.1:0",
          query_addr: "127.0.0.1:4401",
          gossip_interval: 50.milliseconds,
          dead_node_timeout: 5.seconds
        )
      )

      node_b = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-b",
          cluster_id: "test-3node",
          gossip_listen_addr: "127.0.0.1:0",
          query_addr: "127.0.0.1:4402",
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 50.milliseconds,
          dead_node_timeout: 5.seconds
        )
      )

      node_c = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-c",
          cluster_id: "test-3node",
          gossip_listen_addr: "127.0.0.1:0",
          query_addr: "127.0.0.1:4403",
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 50.milliseconds,
          dead_node_timeout: 5.seconds
        )
      )

      begin
        expected = ["node-a", "node-b", "node-c"]
        converged = wait_until(2.seconds) do
          node_a.all_live_node_ids == expected &&
            node_b.all_live_node_ids == expected &&
            node_c.all_live_node_ids == expected
        end
        converged.should be_true

        # Node B and Node C never had each other as seeds; verify transitive discovery metadata.
        node_b.peer_key?("node-c", Colonnade::Cluster::KEY_QUERY_ADDR).should eq("127.0.0.1:4403")
        node_c.peer_key?("node-b", Colonnade::Cluster::KEY_QUERY_ADDR).should eq("127.0.0.1:4402")
      ensure
        node_c.shutdown
        node_b.shutdown
        node_a.shutdown
      end
    end

    it "isolates clusters with different cluster_id values" do
      node_a = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "cluster-alpha",
          gossip_interval: 40.milliseconds
        )
      )

      node_foreign = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-foreign",
          cluster_id: "cluster-beta",
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 40.milliseconds
        )
      )

      begin
        sleep(160.milliseconds)
        node_a.live_peers.should be_empty
        node_foreign.live_peers.should be_empty
      ensure
        node_foreign.shutdown
        node_a.shutdown
      end
    end

    it "propagates custom KV entries and versioned updates across peers" do
      node_a = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "test-kv",
          gossip_interval: 40.milliseconds,
          initial_kv: {"role" => "ingester", "zone" => "us-east-1a"}
        )
      )

      node_b = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-b",
          cluster_id: "test-kv",
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 40.milliseconds
        )
      )

      node_c = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-c",
          cluster_id: "test-kv",
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 40.milliseconds
        )
      )

      begin
        initial_synced = wait_until(2.seconds) do
          node_b.peer_key?("node-a", "role") == "ingester" &&
            node_c.peer_key?("node-a", "zone") == "us-east-1a"
        end
        initial_synced.should be_true

        # Update existing key and add a new key dynamically
        node_a.set_key("role", "compactor")
        node_c.set_key("watermark", "42")

        updated_synced = wait_until(2.seconds) do
          node_b.peer_key?("node-a", "role") == "compactor" &&
            node_c.peer_key?("node-a", "role") == "compactor" &&
            node_a.peer_key?("node-c", "watermark") == "42" &&
            node_b.peer_key?("node-c", "watermark") == "42"
        end
        updated_synced.should be_true
      ensure
        node_c.shutdown
        node_b.shutdown
        node_a.shutdown
      end
    end

    it "immediately drops draining nodes from peers' live_peers and hands over compaction ownership" do
      node_a = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "test-leader",
          gossip_interval: 50.milliseconds,
          dead_node_timeout: 5.seconds
        )
      )

      node_b = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-b",
          cluster_id: "test-leader",
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 50.milliseconds,
          dead_node_timeout: 5.seconds
        )
      )

      node_c = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-c",
          cluster_id: "test-leader",
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 50.milliseconds,
          dead_node_timeout: 5.seconds
        )
      )

      begin
        expected = ["node-a", "node-b", "node-c"]
        converged = wait_until(2.seconds) do
          node_a.all_live_node_ids == expected &&
            node_b.all_live_node_ids == expected &&
            node_c.all_live_node_ids == expected
        end
        converged.should be_true

        # Deterministic leaderless election: node-a is lexicographically smallest
        node_a.is_compaction_owner?.should be_true
        node_a.is_leader?.should be_true
        node_b.is_compaction_owner?.should be_false
        node_c.is_compaction_owner?.should be_false

        # node-a starts draining -> immediately steps down and pushes gossip to peers
        node_a.start_draining
        node_a.draining?.should be_true
        node_a.is_compaction_owner?.should be_false

        handed_over = wait_until(1.second) do
          !node_b.live_peers.any? { |p| p.node_id == "node-a" } &&
            !node_c.live_peers.any? { |p| p.node_id == "node-a" } &&
            node_b.is_compaction_owner? &&
            !node_c.is_compaction_owner?
        end
        handed_over.should be_true

        node_b.all_live_node_ids.should eq(["node-b", "node-c"])
        node_c.all_live_node_ids.should eq(["node-b", "node-c"])
      ensure
        node_c.shutdown
        node_b.shutdown
        node_a.shutdown
      end
    end

    it "detects dead peers after dead_node_timeout and fails over leadership" do
      node_a = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "test-failure",
          gossip_interval: 30.milliseconds,
          dead_node_timeout: 250.milliseconds
        )
      )

      node_b = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-b",
          cluster_id: "test-failure",
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 30.milliseconds,
          dead_node_timeout: 250.milliseconds
        )
      )

      node_c = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-c",
          cluster_id: "test-failure",
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 30.milliseconds,
          dead_node_timeout: 250.milliseconds
        )
      )

      begin
        converged = wait_until(2.seconds) do
          node_a.live_peers.size == 2 && node_b.live_peers.size == 2 && node_c.live_peers.size == 2
        end
        converged.should be_true
        node_a.is_compaction_owner?.should be_true
        node_b.is_compaction_owner?.should be_false

        # Abruptly shut down node-a without draining
        node_a.shutdown

        # Both node-b and node-c must detect node-a's failure even while still gossiping with each other!
        failed_over = wait_until(2.seconds) do
          node_b.all_live_node_ids == ["node-b", "node-c"] &&
            node_c.all_live_node_ids == ["node-b", "node-c"] &&
            node_b.gossip_node.dead_peer_ids.includes?("node-a") &&
            node_c.gossip_node.dead_peer_ids.includes?("node-a") &&
            node_b.is_compaction_owner? &&
            !node_c.is_compaction_owner?
        end
        failed_over.should be_true
      ensure
        node_c.shutdown
        node_b.shutdown
        node_a.shutdown
      end
    end

    it "replaces stale peer state when a node restarts with a higher generation_id" do
      node_a = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-a",
          cluster_id: "test-restart",
          gossip_interval: 40.milliseconds,
          dead_node_timeout: 5.seconds
        )
      )

      node_b1 = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "node-b",
          cluster_id: "test-restart",
          query_addr: "127.0.0.1:4501",
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 40.milliseconds,
          dead_node_timeout: 5.seconds,
          initial_kv: {"old_key" => "stale", "epoch" => "1"}
        )
      )

      node_b2 : Colonnade::Cluster::ClusterMembership? = nil

      begin
        seen_b1 = wait_until(2.seconds) do
          node_a.peer_key?("node-b", "epoch") == "1" &&
            node_a.peer_key?("node-b", "old_key") == "stale"
        end
        seen_b1.should be_true

        node_b1.shutdown
        # Ensure strictly newer nanosecond generation_id
        sleep(2.milliseconds)

        node_b2 = Colonnade::Cluster::ClusterMembership.join(
          Colonnade::Cluster::ClusterConfig.new(
            node_id: "node-b",
            cluster_id: "test-restart",
            query_addr: "127.0.0.1:4502",
            seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
            gossip_interval: 40.milliseconds,
            dead_node_timeout: 5.seconds,
            initial_kv: {"epoch" => "2"}
          )
        )

        seen_b2 = wait_until(2.seconds) do
          node_a.peer_key?("node-b", "epoch") == "2" &&
            node_a.peer_key?("node-b", Colonnade::Cluster::KEY_QUERY_ADDR) == "127.0.0.1:4502" &&
            node_a.peer_key?("node-b", "old_key").nil?
        end
        seen_b2.should be_true
      ensure
        node_b2.try(&.shutdown)
        node_b1.shutdown
        node_a.shutdown
      end
    end
  end

  describe Colonnade::Cluster::GossipMessage do
    it "round-trips Syn, SynAck, and Ack JSON wire messages" do
      sender = Colonnade::Cluster::NodeId.new("node-1", 100_i64, "127.0.0.1:7280")
      delta = [
        Colonnade::Cluster::NodeDelta.new(
          node_id: sender,
          heartbeat: 5_i64,
          max_version: 7_i64,
          kv: {"k" => Colonnade::Cluster::VersionedValue.new("v", 7_i64)}
        ),
      ]

      syn = Colonnade::Cluster::Syn.new("c1", sender, {"node-1" => 7_i64})
      parsed_syn = Colonnade::Cluster::GossipMessage.from_json(syn.to_json)
      parsed_syn.should be_a(Colonnade::Cluster::Syn)
      parsed_syn.as(Colonnade::Cluster::Syn).digest.should eq({"node-1" => 7_i64})

      syn_ack = Colonnade::Cluster::SynAck.new("c1", sender, {"node-1" => 7_i64}, delta)
      parsed_syn_ack = Colonnade::Cluster::GossipMessage.from_json(syn_ack.to_json)
      parsed_syn_ack.should be_a(Colonnade::Cluster::SynAck)
      parsed_syn_ack.as(Colonnade::Cluster::SynAck).delta.first.kv["k"].value.should eq("v")

      ack = Colonnade::Cluster::Ack.new("c1", sender, delta)
      parsed_ack = Colonnade::Cluster::GossipMessage.from_json(ack.to_json)
      parsed_ack.should be_a(Colonnade::Cluster::Ack)
      parsed_ack.as(Colonnade::Cluster::Ack).delta.first.heartbeat.should eq(5_i64)
    end
  end
end
