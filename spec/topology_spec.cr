require "./spec_helper"

describe "NodeRole & ConsistentHashRing Topology" do
  describe QueryFlow::Cluster::NodeRole do
    it "round-trips wire strings and enforces role capability matching" do
      QueryFlow::Cluster::NodeRole::All.to_wire_string.should eq("all")
      QueryFlow::Cluster::NodeRole::Ingester.to_wire_string.should eq("ingester")
      QueryFlow::Cluster::NodeRole::QueryWorker.to_wire_string.should eq("query_worker")
      QueryFlow::Cluster::NodeRole::Compactor.to_wire_string.should eq("compactor")

      QueryFlow::Cluster::NodeRole.from_wire_string("ingester").should eq(QueryFlow::Cluster::NodeRole::Ingester)
      QueryFlow::Cluster::NodeRole.from_wire_string("QUERY_WORKER").should eq(QueryFlow::Cluster::NodeRole::QueryWorker)
      QueryFlow::Cluster::NodeRole.from_wire_string("query-worker").should eq(QueryFlow::Cluster::NodeRole::QueryWorker)
      QueryFlow::Cluster::NodeRole.from_wire_string("compactor").should eq(QueryFlow::Cluster::NodeRole::Compactor)
      QueryFlow::Cluster::NodeRole.from_wire_string(nil).should eq(QueryFlow::Cluster::NodeRole::All)
      QueryFlow::Cluster::NodeRole.from_wire_string("unknown").should eq(QueryFlow::Cluster::NodeRole::All)

      QueryFlow::Cluster::NodeRole::All.serves?(QueryFlow::Cluster::NodeRole::Ingester).should be_true
      QueryFlow::Cluster::NodeRole::All.serves?(QueryFlow::Cluster::NodeRole::QueryWorker).should be_true
      QueryFlow::Cluster::NodeRole::All.serves?(QueryFlow::Cluster::NodeRole::Compactor).should be_true
      QueryFlow::Cluster::NodeRole::Ingester.serves?(QueryFlow::Cluster::NodeRole::Ingester).should be_true
      QueryFlow::Cluster::NodeRole::Ingester.serves?(QueryFlow::Cluster::NodeRole::QueryWorker).should be_false
      QueryFlow::Cluster::NodeRole::Ingester.serves?(QueryFlow::Cluster::NodeRole::All).should be_false
    end
  end

  describe QueryFlow::Cluster::ConsistentHashRing do
    it "is deterministic regardless of node insertion order" do
      ring_a = QueryFlow::Cluster::ConsistentHashRing.new(["node-1", "node-2", "node-3", "node-4"])
      ring_b = QueryFlow::Cluster::ConsistentHashRing.new(["node-4", "node-2", "node-1", "node-3"])

      ring_a.ring_size.should eq(4 * QueryFlow::Cluster::ConsistentHashRing::DEFAULT_VNODES)
      ring_b.ring_size.should eq(ring_a.ring_size)

      200.times do |i|
        a = ring_a.route("tenant-#{i % 7}", "traces", "partition-#{i}")
        b = ring_b.route("tenant-#{i % 7}", "traces", "partition-#{i}")
        a.should eq(b)
        a.should_not be_nil
      end
    end

    it "handles empty rings and returns distinct physical replicas" do
      empty = QueryFlow::Cluster::ConsistentHashRing.new
      empty.empty?.should be_true
      empty.node_for("k").should be_nil
      empty.route("t", "logs", "p").should be_nil
      empty.route_replicas("t", "logs", "p", 3).should be_empty

      ring = QueryFlow::Cluster::ConsistentHashRing.new(["ing-0", "ing-1", "ing-2"])
      replicas = ring.route_replicas("acme", "metrics", "cpu.usage", 2)
      replicas.size.should eq(2)
      replicas.uniq.size.should eq(2)
      replicas.first.should eq(ring.route("acme", "metrics", "cpu.usage"))

      # Clamps to physical node count when replicas > ring size
      all_replicas = ring.route_replicas("acme", "metrics", "cpu.usage", 10)
      all_replicas.size.should eq(3)
      all_replicas.uniq.size.should eq(3)
    end

    it "distributes keys uniformly across virtual nodes" do
      nodes = ["ingester-0", "ingester-1", "ingester-2", "ingester-3"]
      ring = QueryFlow::Cluster::ConsistentHashRing.new(nodes, vnodes: 64)

      counts = Hash(String, Int32).new(0)
      total = 2_000
      total.times do |i|
        target = ring.route("tenant-#{i % 20}", "logs", "shard-#{i}").not_nil!
        counts[target] += 1
      end

      nodes.each do |n|
        share = counts[n].to_f / total
        # Ideal share is 0.25; with 64 vnodes and SHA-256 each node should stay well balanced.
        share.should be > 0.15
        share.should be < 0.35
      end
    end

    it "minimizes key movement on scale-up and scale-down" do
      base_nodes = ["ingester-0", "ingester-1", "ingester-2", "ingester-3"]
      ring = QueryFlow::Cluster::ConsistentHashRing.new(base_nodes, vnodes: 64)

      total = 2_000
      before = Array(String).new(total) do |i|
        ring.route("tenant-#{i % 10}", "traces", "part-#{i}").not_nil!
      end

      # Scale up 4 -> 5 nodes (ideal movement: ~20%)
      ring.add_node("ingester-4").should be_true
      ring.add_node("ingester-4").should be_false # idempotent

      moved_up = 0
      total.times do |i|
        after = ring.route("tenant-#{i % 10}", "traces", "part-#{i}").not_nil!
        moved_up += 1 if after != before[i]
      end
      up_ratio = moved_up.to_f / total
      up_ratio.should be > 0.10
      up_ratio.should be < 0.32

      # Scale down 5 -> 4 nodes (back to original topology -> 100% identical to before)
      ring.remove_node("ingester-4").should be_true
      ring.remove_node("ingester-4").should be_false

      restored_mismatches = 0
      total.times do |i|
        after = ring.route("tenant-#{i % 10}", "traces", "part-#{i}").not_nil!
        restored_mismatches += 1 if after != before[i]
      end
      restored_mismatches.should eq(0)
    end

    it "prevents routing key delimiter collisions" do
      k1 = QueryFlow::Cluster::ConsistentHashRing.routing_key("a:b", "c", "d")
      k2 = QueryFlow::Cluster::ConsistentHashRing.routing_key("a", "b:c", "d")
      k1.should_not eq(k2)
    end
  end

  describe "ClusterMembership role discovery and sharding" do
    it "advertises NodeRole via KEY_ROLE and filters peers by role" do
      node_all = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "all-1",
          cluster_id: "test-roles",
          role: QueryFlow::Cluster::NodeRole::All,
          gossip_interval: 40.milliseconds
        )
      )

      node_ing = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "ing-1",
          cluster_id: "test-roles",
          role: QueryFlow::Cluster::NodeRole::Ingester,
          seeds: QueryFlow::Cluster::SeedSource.static([node_all.gossip_addr]),
          gossip_interval: 40.milliseconds
        )
      )

      node_qw = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "qw-1",
          cluster_id: "test-roles",
          role: QueryFlow::Cluster::NodeRole::QueryWorker,
          seeds: QueryFlow::Cluster::SeedSource.static([node_all.gossip_addr]),
          gossip_interval: 40.milliseconds
        )
      )

      node_comp = QueryFlow::Cluster::ClusterMembership.join(
        QueryFlow::Cluster::ClusterConfig.new(
          node_id: "comp-1",
          cluster_id: "test-roles",
          role: QueryFlow::Cluster::NodeRole::Compactor,
          seeds: QueryFlow::Cluster::SeedSource.static([node_all.gossip_addr]),
          gossip_interval: 40.milliseconds
        )
      )

      begin
        converged = wait_until(2.seconds) do
          node_all.live_peers.size == 3 &&
            node_ing.live_peers.size == 3 &&
            node_qw.live_peers.size == 3 &&
            node_comp.live_peers.size == 3
        end
        converged.should be_true

        node_ing.peer_key?("ing-1", QueryFlow::Cluster::KEY_ROLE).should eq("ingester")
        node_all.peer_key?("qw-1", QueryFlow::Cluster::KEY_ROLE).should eq("query_worker")
        node_all.peer_key?("comp-1", QueryFlow::Cluster::KEY_ROLE).should eq("compactor")

        # From qw-1's perspective:
        # ingester_peers includes all-1 (All) and ing-1 (Ingester)
        node_qw.ingester_peers.map(&.node_id).should eq(["all-1", "ing-1"])
        # compactor_peers includes all-1 (All) and comp-1 (Compactor)
        node_qw.compactor_peers.map(&.node_id).should eq(["all-1", "comp-1"])
        # query_worker_peers (non-self) includes all-1 (All)
        node_qw.query_worker_peers.map(&.node_id).should eq(["all-1"])
        # all_live_node_ids_with_role includes self (qw-1) + all-1
        node_qw.all_live_node_ids_with_role(QueryFlow::Cluster::NodeRole::QueryWorker).should eq(["all-1", "qw-1"])

        # Deterministic routing across all nodes agrees on the same ingester target!
        50.times do |i|
          t1 = node_all.route("tenant-x", "traces", "p-#{i}", role: QueryFlow::Cluster::NodeRole::Ingester)
          t2 = node_qw.route("tenant-x", "traces", "p-#{i}", role: QueryFlow::Cluster::NodeRole::Ingester)
          t1.should eq(t2)
          ["all-1", "ing-1"].should contain(t1)
        end

        # Dedicated ingester & query worker are never compaction owners; compactor/all are eligible.
        node_ing.is_compaction_owner?.should be_false
        node_qw.is_compaction_owner?.should be_false
        node_all.is_compaction_owner?.should be_true # "all-1" < "comp-1"
        node_comp.is_compaction_owner?.should be_false
      ensure
        node_comp.shutdown
        node_qw.shutdown
        node_ing.shutdown
        node_all.shutdown
      end
    end
  end
end
