require "json"
require "../src/queryflow-cluster"

module ClusterBench
  struct BenchResult
    include JSON::Serializable

    getter name : String
    getter iterations : Int32
    getter min_ms : Float64
    getter median_ms : Float64
    getter p95_ms : Float64
    getter ops_per_sec : Float64
    getter items_per_sec : Float64
    getter unit : String

    def initialize(
      @name : String,
      @iterations : Int32,
      @min_ms : Float64,
      @median_ms : Float64,
      @p95_ms : Float64,
      @ops_per_sec : Float64,
      @items_per_sec : Float64,
      @unit : String,
    )
    end
  end

  struct BenchReport
    include JSON::Serializable

    getter shard : String
    getter benchmarks : Array(BenchResult)

    def initialize(@shard : String, @benchmarks : Array(BenchResult))
    end
  end

  def self.measure(
    name : String,
    items_per_iter : Int64,
    unit : String,
    warmup : Int32 = 2,
    iterations : Int32 = 10,
    &block : -> Nil
  ) : BenchResult
    warmup.times { block.call }

    times = Array(Float64).new(iterations)
    iterations.times do
      t0 = Time.instant
      block.call
      times << (Time.instant - t0).total_milliseconds
    end

    times.sort!
    min_ms = times.first
    mid = times.size // 2
    median_ms = times.size.odd? ? times[mid] : (times[mid - 1] + times[mid]) / 2.0
    p95_idx = ((times.size * 0.95).ceil.to_i - 1).clamp(0, times.size - 1)
    p95_ms = times[p95_idx]

    ops_per_sec = median_ms > 0.0 ? 1000.0 / median_ms : 0.0
    items_per_sec = items_per_iter.to_f64 * ops_per_sec

    BenchResult.new(
      name: name,
      iterations: iterations,
      min_ms: min_ms.round(3),
      median_ms: median_ms.round(3),
      p95_ms: p95_ms.round(3),
      ops_per_sec: ops_per_sec.round(1),
      items_per_sec: items_per_sec.round(1),
      unit: unit,
    )
  end

  def self.print_table(report : BenchReport) : Nil
    puts "Benchmark: #{report.shard}"
    puts "-" * 96
    printf("%-34s %5s %9s %9s %9s %14s %s\n", "Name", "Iters", "Min(ms)", "Med(ms)", "P95(ms)", "Throughput", "Unit")
    puts "-" * 96
    report.benchmarks.each do |b|
      printf(
        "%-34s %5d %9.3f %9.3f %9.3f %14.1f %s\n",
        b.name, b.iterations, b.min_ms, b.median_ms, b.p95_ms, b.items_per_sec, b.unit
      )
    end
    puts "-" * 96
  end

  def self.run : Nil
    json_mode = ARGV.includes?("--json")
    results = [] of BenchResult

    # 1. ConsistentHashRing: 100k lookups across a 500-node ring
    nodes = Array(String).new(500) { |i| "ingester-#{i}" }
    ring = QueryFlow::Cluster::ConsistentHashRing.new(nodes, vnodes: 64)
    routing_keys = Array(String).new(1024) do |i|
      QueryFlow::Cluster::ConsistentHashRing.routing_key(
        "tenant-#{i % 16}",
        i.even? ? "traces" : "metrics",
        "partition-#{i}"
      )
    end

    sink = 0_u64
    results << measure("consistent_hash_100k_lookups", 100_000_i64, "ops/s", warmup: 2, iterations: 10) do
      local_acc = 0_u64
      100_000.times do |i|
        node = ring.node_for(routing_keys[i & 1023])
        local_acc &+= node.not_nil!.bytesize.to_u64
      end
      sink &+= local_acc
    end

    # 2. SWIM SignedEnvelope: HMAC-SHA256 sign + JSON wire + constant-time verify 10k datagrams
    secret = "queryflow-cluster-hmac-sha256-benchmark-secret"
    sender = QueryFlow::Cluster::NodeId.new("node-0", 1_i64, "10.0.0.1:7280")
    digest = {} of String => Int64
    16.times { |i| digest["node-#{i}"] = (1000 + i).to_i64 }
    syn_payload = QueryFlow::Cluster::Syn.new("prod-cluster", sender, digest).to_json
    nonces = Array(String).new(1024) { |i| sprintf("%032x", i) }
    base_ts = Time.utc.to_unix_ms

    results << measure("swim_signed_envelope_10k", 10_000_i64, "msgs/s", warmup: 2, iterations: 8) do
      verified = 0_u64
      10_000.times do |i|
        env = QueryFlow::Cluster::SignedEnvelope.seal(
          syn_payload,
          secret,
          timestamp_ms: base_ts + i,
          nonce: nonces[i & 1023],
        )
        wire = env.to_json
        decoded = QueryFlow::Cluster::SignedEnvelope.from_json(wire)
        verified &+= 1_u64 if decoded.verify_mac(secret)
      end
      raise "SWIM verification mismatch: #{verified}" unless verified == 10_000_u64
      sink &+= verified
    end

    raise "unreachable" if sink == 0_u64

    report = BenchReport.new("queryflow-cluster", results)
    if json_mode
      puts report.to_json
    else
      print_table(report)
    end
  end
end

ClusterBench.run
