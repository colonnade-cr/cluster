require "./spec_helper"

describe "Split-Brain-Safe Distributed Lease & Fencing" do
  describe Colonnade::Cluster::InMemoryLeaseStore do
    it "enforces atomic put_if_absent, put_if_match, and conditional delete" do
      store = Colonnade::Cluster::InMemoryLeaseStore.new

      etag1 = store.put_if_absent("k1", "v1".to_slice)
      etag1.should_not be_nil
      store.put_if_absent("k1", "v2".to_slice).should be_nil

      obj = store.get("k1").not_nil!
      String.new(obj.data).should eq("v1")
      obj.etag.should eq(etag1)

      # Wrong ETag fails CAS
      store.put_if_match("k1", "v2".to_slice, "wrong-etag").should be_nil

      # Matching ETag succeeds and rotates ETag
      etag2 = store.put_if_match("k1", "v2".to_slice, etag1.not_nil!)
      etag2.should_not be_nil
      etag2.should_not eq(etag1)

      # Delete with stale ETag fails; delete with current ETag succeeds
      store.delete("k1", expected_etag: etag1).should be_false
      store.delete("k1", expected_etag: etag2).should be_true
      store.get("k1").should be_nil
    end
  end

  describe Colonnade::Cluster::CasLeaseManager do
    it "acquires atomically with monotonic fencing tokens, enforces mutual exclusion, and handles stale takeover" do
      now_ms = 1_000_000_i64
      clock = -> { now_ms }
      store = Colonnade::Cluster::InMemoryLeaseStore.new
      mgr_a = Colonnade::Cluster::CasLeaseManager.new(store, clock: clock)
      mgr_b = Colonnade::Cluster::CasLeaseManager.new(store, clock: clock)

      # Node A acquires lease -> token 1
      lease_a = mgr_a.acquire("compaction", "node-a", ttl: 5.seconds).not_nil!
      lease_a.fencing_token.should eq(1_u64)
      lease_a.holder_id.should eq("node-a")
      lease_a.valid?.should be_true
      lease_a.verify_fencing_token(1_u64).should be_true
      mgr_b.verify_fencing_token("compaction", 1_u64, holder_id: "node-a").should be_true
      mgr_b.verify_fencing_token("compaction", 1_u64, holder_id: "node-b").should be_false

      # Node B cannot acquire while Node A's lease is active
      mgr_b.acquire("compaction", "node-b", ttl: 5.seconds).should be_nil

      # Node A renews before expiry -> keeps token 1, extends deadline
      now_ms += 3_000_i64
      lease_a.renew.should be_true
      mgr_a.current_lease("compaction").not_nil!.expires_at_ms.should eq(now_ms + 5_000_i64)
      lease_a.verify_fencing_token(1_u64).should be_true

      # Simulate Node A GC pause / network partition past TTL (advance clock by 6s)
      now_ms += 6_000_i64
      mgr_b.current_lease("compaction").should be_nil
      mgr_b.verify_fencing_token("compaction", 1_u64).should be_false

      # Node B takes over expired lease -> strictly higher fencing token 2!
      lease_b = mgr_b.acquire("compaction", "node-b", ttl: 5.seconds).not_nil!
      lease_b.fencing_token.should eq(2_u64)
      lease_b.holder_id.should eq("node-b")

      # Stale Node A fails both renewal and fencing token verification!
      lease_a.renew.should be_false
      lease_a.valid?.should be_false
      lease_a.verify_fencing_token(1_u64).should be_false
      mgr_a.verify_fencing_token("compaction", 1_u64).should be_false

      # Node B's token 2 verifies cleanly
      lease_b.verify_fencing_token(2_u64).should be_true
      mgr_a.verify_fencing_token("compaction", 2_u64).should be_true

      # Graceful release preserves strict monotonicity (next acquisition gets token 3!)
      lease_b.release.should be_true
      lease_b.valid?.should be_false
      mgr_b.verify_fencing_token("compaction", 2_u64).should be_false

      lease_a2 = mgr_a.acquire("compaction", "node-a", ttl: 5.seconds).not_nil!
      lease_a2.fencing_token.should eq(3_u64)
      lease_a2.verify_fencing_token(3_u64).should be_true
      lease_a2.verify_fencing_token(2_u64).should be_false
      lease_a2.verify_fencing_token(1_u64).should be_false
      lease_a2.release
    end

    it "guarantees single-winner mutual exclusion under concurrent acquisition and takeover races" do
      now_ms = 2_000_000_i64
      clock = -> { now_ms }
      store = Colonnade::Cluster::InMemoryLeaseStore.new

      # Race 10 contenders on initial acquisition
      ch = Channel(Colonnade::Cluster::DistributedLease?).new(10)
      10.times do |i|
        spawn do
          mgr = Colonnade::Cluster::CasLeaseManager.new(store, clock: clock)
          ch.send(mgr.acquire("singleton", "node-#{i}", ttl: 2.seconds))
        end
      end

      winners = [] of Colonnade::Cluster::DistributedLease
      10.times do
        if lease = ch.receive
          winners << lease
        end
      end
      winners.size.should eq(1)
      winners.first.fencing_token.should eq(1_u64)

      # Advance clock past TTL and race 10 contenders on stale takeover
      now_ms += 3_000_i64
      10.times do |i|
        spawn do
          mgr = Colonnade::Cluster::CasLeaseManager.new(store, clock: clock)
          ch.send(mgr.acquire("singleton", "node-#{i}", ttl: 2.seconds))
        end
      end

      takeover_winners = [] of Colonnade::Cluster::DistributedLease
      10.times do
        if lease = ch.receive
          takeover_winners << lease
        end
      end
      takeover_winners.size.should eq(1)
      takeover_winners.first.fencing_token.should eq(2_u64)
    end

    it "runs background heartbeat renewal and invokes on_lost if lease is taken over" do
      store = Colonnade::Cluster::InMemoryLeaseStore.new
      mgr = Colonnade::Cluster::CasLeaseManager.new(store)

      lost_fired = Atomic(Int32).new(0)
      lease = mgr.acquire(
        "bg-renew",
        "node-a",
        ttl: 120.milliseconds,
        auto_renew: true,
        renew_interval: 30.milliseconds,
        on_lost: ->(_l : Colonnade::Cluster::DistributedLease) { lost_fired.set(1); nil }
      ).not_nil!

      begin
        # Sleep well past initial 120ms TTL -> background renewal keeps lease alive!
        sleep(220.milliseconds)
        lease.valid?.should be_true
        lease.verify_fencing_token.should be_true

        # Simulate external takeover by overwriting the record with token 2
        forced = Colonnade::Cluster::LeaseRecord.new(
          lease_name: "bg-renew",
          holder_id: "node-b",
          fencing_token: 2_u64,
          acquired_at_ms: Time.utc.to_unix_ms,
          renewed_at_ms: Time.utc.to_unix_ms,
          expires_at_ms: Time.utc.to_unix_ms + 10_000_i64
        )
        store.put("leases/bg-renew", forced.to_json.to_slice)

        # Renewal fiber detects loss, invalidates lease, and fires on_lost!
        detected = wait_until(1.second) { lost_fired.get == 1 && !lease.valid? }
        detected.should be_true
        lease.verify_fencing_token(1_u64).should be_false
      ensure
        lease.release
      end
    end

    it "works split-brain-safely with a put_if_absent/get/put/delete CallbackLeaseBackend (no ETags)" do
      mutex = Mutex.new
      kv = {} of String => Bytes

      backend = Colonnade::Cluster::CallbackLeaseBackend.from_put_if_absent(
        get: ->(key : String) {
          mutex.synchronize { kv[key]?.try(&.dup) }
        },
        put_if_absent: ->(key : String, data : Bytes) {
          mutex.synchronize do
            if kv.has_key?(key)
              false
            else
              kv[key] = data.dup
              true
            end
          end
        },
        put: ->(key : String, data : Bytes) {
          mutex.synchronize { kv[key] = data.dup }
          nil
        },
        delete: ->(key : String) {
          mutex.synchronize { !kv.delete(key).nil? }
        }
      )
      backend.supports_etag_cas?.should be_false

      now_ms = 5_000_000_i64
      clock = -> { now_ms }
      mgr_a = Colonnade::Cluster::CasLeaseManager.new(backend, clock: clock)
      mgr_b = Colonnade::Cluster::CasLeaseManager.new(backend, clock: clock)

      lease_a = mgr_a.acquire("s3-compaction", "node-a", ttl: 3.seconds).not_nil!
      lease_a.fencing_token.should eq(1_u64)
      mgr_b.acquire("s3-compaction", "node-b", ttl: 3.seconds).should be_nil

      # Renew works while active
      now_ms += 1_000_i64
      lease_a.renew.should be_true

      # Expire and race 8 contenders -> epoch-claim put_if_absent guarantees single winner with token 2!
      now_ms += 4_000_i64
      ch = Channel(Colonnade::Cluster::DistributedLease?).new(8)
      8.times do |i|
        spawn do
          m = Colonnade::Cluster::CasLeaseManager.new(backend, clock: clock)
          ch.send(m.acquire("s3-compaction", "contender-#{i}", ttl: 3.seconds))
        end
      end

      winners = [] of Colonnade::Cluster::DistributedLease
      8.times do
        if w = ch.receive
          winners << w
        end
      end
      winners.size.should eq(1)
      winners.first.fencing_token.should eq(2_u64)

      # Stale node-a cannot renew or pass fencing verification
      lease_a.renew.should be_false
      mgr_a.verify_fencing_token("s3-compaction", 1_u64).should be_false
      mgr_b.verify_fencing_token("s3-compaction", 2_u64).should be_true

      # Graceful release -> next acquirer gets token 3
      winners.first.release.should be_true
      lease_3 = mgr_a.acquire("s3-compaction", "node-a", ttl: 3.seconds).not_nil!
      lease_3.fencing_token.should eq(3_u64)
      lease_3.release
    end
  end

  describe "ClusterMembership lease-backed is_compaction_owner?" do
    it "uses DistributedLease when configured and fails over cleanly with higher fencing token on drain/leave" do
      store = Colonnade::Cluster::InMemoryLeaseStore.new
      mgr_a = Colonnade::Cluster::CasLeaseManager.new(store)
      mgr_b = Colonnade::Cluster::CasLeaseManager.new(store)
      mgr_ing = Colonnade::Cluster::CasLeaseManager.new(store)

      node_a = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "comp-a",
          cluster_id: "lease-cluster",
          role: Colonnade::Cluster::NodeRole::Compactor,
          gossip_interval: 40.milliseconds,
          lease_manager: mgr_a,
          compaction_lease_ttl: 500.milliseconds
        )
      )

      node_b = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "comp-b",
          cluster_id: "lease-cluster",
          role: Colonnade::Cluster::NodeRole::Compactor,
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 40.milliseconds,
          lease_manager: mgr_b,
          compaction_lease_ttl: 500.milliseconds
        )
      )

      node_ing = Colonnade::Cluster::ClusterMembership.join(
        Colonnade::Cluster::ClusterConfig.new(
          node_id: "ing-a",
          cluster_id: "lease-cluster",
          role: Colonnade::Cluster::NodeRole::Ingester,
          seeds: Colonnade::Cluster::SeedSource.static([node_a.gossip_addr]),
          gossip_interval: 40.milliseconds,
          lease_manager: mgr_ing,
          compaction_lease_ttl: 500.milliseconds
        )
      )

      begin
        # Ingester can never claim compaction lease even if free
        node_ing.is_compaction_owner?.should be_false

        # comp-b asks first (even though "comp-b" > "comp-a" lexicographically!) -> wins lease token 1!
        node_b.is_compaction_owner?.should be_true
        token_b = node_b.compaction_fencing_token.not_nil!
        token_b.should eq(1_u64)
        node_b.verify_compaction_fencing_token(token_b).should be_true

        # comp-a cannot steal compaction ownership even though its node_id is lexicographically smaller!
        node_a.is_compaction_owner?.should be_false
        node_a.compaction_fencing_token.should be_nil

        # comp-b starts draining -> immediately releases compaction lease
        node_b.start_draining
        node_b.is_compaction_owner?.should be_false
        node_b.verify_compaction_fencing_token(token_b).should be_false

        # comp-a now immediately acquires compaction ownership with token 2 > token 1!
        node_a.is_compaction_owner?.should be_true
        token_a = node_a.compaction_fencing_token.not_nil!
        token_a.should eq(2_u64)
        node_a.verify_compaction_fencing_token(token_a).should be_true
        mgr_a.verify_fencing_token("compaction", token_b).should be_false
      ensure
        node_ing.shutdown
        node_b.shutdown
        node_a.shutdown
      end
    end
  end
end
