require "json"
require "atomic"
require "sync"
require "./gossip"

module QueryFlow
  module Cluster
    # Serialized lease state persisted in the backing CAS / object store.
    struct LeaseRecord
      include JSON::Serializable

      # Logical name of the distributed lease.
      getter lease_name : String

      # Identifier of the node holding the lease (empty string when released).
      getter holder_id : String

      # Strictly monotonic epoch counter incremented on every acquisition or takeover.
      getter fencing_token : UInt64

      # UTC Unix epoch timestamp in milliseconds when the lease was originally acquired.
      getter acquired_at_ms : Int64

      # UTC Unix epoch timestamp in milliseconds of the most recent renewal.
      getter renewed_at_ms : Int64

      # UTC Unix epoch timestamp in milliseconds when the lease expires.
      getter expires_at_ms : Int64

      # Creates a new `LeaseRecord` with explicit fencing token and millisecond timestamps.
      def initialize(
        @lease_name : String,
        @holder_id : String,
        @fencing_token : UInt64,
        @acquired_at_ms : Int64,
        @renewed_at_ms : Int64,
        @expires_at_ms : Int64,
      )
      end

      # Returns `true` if the lease has been released (empty `holder_id`) or `now_ms`
      # has reached or passed `expires_at_ms`.
      def expired?(now_ms : Int64 = Time.utc.to_unix_ms) : Bool
        @holder_id.empty? || now_ms >= @expires_at_ms
      end

      # Returns the remaining time until `expires_at_ms` relative to `now_ms`,
      # clamped at `Time::Span::ZERO`.
      def remaining(now_ms : Int64 = Time.utc.to_unix_ms) : Time::Span
        diff = @expires_at_ms - now_ms
        diff > 0 ? diff.milliseconds : Time::Span::ZERO
      end
    end

    # Raw object bytes paired with its optimistic-concurrency version tag (ETag).
    struct LeaseObject
      # Raw serialized lease payload bytes.
      getter data : Bytes

      # Backend-assigned optimistic concurrency version tag (ETag).
      getter etag : String

      # Creates a `LeaseObject` from raw payload bytes and its ETag.
      def initialize(@data : Bytes, @etag : String)
      end
    end

    # Minimal storage backend interface for split-brain-safe CAS leases.
    #
    # Keeps `queryflow-cluster` decoupled from specific object-store implementations
    # (S3, GCS, Azure, `queryflow-object-store`, etcd, etc.).
    module LeaseBackend
      # Fetches the object and its current ETag for `key`, or `nil` if absent.
      abstract def get(key : String) : LeaseObject?

      # Atomically creates `key` with `data` only if it does not already exist.
      # Returns the assigned ETag on success, or `nil` if `key` already exists.
      abstract def put_if_absent(key : String, data : Bytes) : String?

      # Atomically overwrites `key` with `data` only if its current ETag matches
      # `expected_etag`. Returns the new ETag on success, or `nil` on mismatch.
      abstract def put_if_match(key : String, data : Bytes, expected_etag : String) : String?

      # Unconditionally writes `data` to `key` and returns the new ETag.
      abstract def put(key : String, data : Bytes) : String

      # Deletes `key`, optionally guarded by `expected_etag`.
      # Returns `true` if the object was deleted, `false` otherwise.
      abstract def delete(key : String, expected_etag : String? = nil) : Bool

      # When `true`, `CasLeaseManager` uses single-key `put_if_match` ETag CAS for
      # renewals and takeovers. When `false` (for backends that only provide atomic
      # `put_if_absent` + `get` + `put` + `delete`), `CasLeaseManager` uses atomic
      # per-epoch `put_if_absent` claim keys to guarantee single-winner takeovers.
      def supports_etag_cas? : Bool
        true
      end
    end

    # Thread-safe in-memory CAS store implementing `LeaseBackend` with monotonic ETags.
    # Ideal for testing, embedded single-process clusters, and local development.
    #
    # ```
    # store = QueryFlow::Cluster::InMemoryLeaseStore.new
    # etag = store.put_if_absent("leases/compaction", "v1".to_slice)
    # store.get("leases/compaction").try(&.etag) # => etag
    # ```
    class InMemoryLeaseStore
      include LeaseBackend

      @mutex : Sync::RWLock
      @objects : Hash(String, LeaseObject)
      @version : UInt64

      # Creates an empty thread-safe in-memory CAS lease store.
      def initialize
        @mutex = Sync::RWLock.new
        @objects = {} of String => LeaseObject
        @version = 0_u64
      end

      # Returns a defensive copy of the stored `LeaseObject` for `key`, or `nil` if absent.
      def get(key : String) : LeaseObject?
        @mutex.read do
          if obj = @objects[key]?
            LeaseObject.new(obj.data.dup, obj.etag)
          end
        end
      end

      # Atomically inserts `data` at `key` if absent and returns its generated ETag,
      # or `nil` if `key` already exists.
      def put_if_absent(key : String, data : Bytes) : String?
        @mutex.write do
          return nil if @objects.has_key?(key)
          etag = next_etag_locked
          @objects[key] = LeaseObject.new(data.dup, etag)
          etag
        end
      end

      # Atomically replaces `key` with `data` only if its current ETag matches
      # `expected_etag`, returning the new ETag or `nil` on conflict.
      def put_if_match(key : String, data : Bytes, expected_etag : String) : String?
        @mutex.write do
          existing = @objects[key]?
          return nil unless existing && existing.etag == expected_etag
          etag = next_etag_locked
          @objects[key] = LeaseObject.new(data.dup, etag)
          etag
        end
      end

      # Unconditionally stores `data` at `key` and returns the new ETag.
      def put(key : String, data : Bytes) : String
        @mutex.write do
          etag = next_etag_locked
          @objects[key] = LeaseObject.new(data.dup, etag)
          etag
        end
      end

      # Removes `key` if present (and if `expected_etag` matches when provided).
      # Returns `true` if an entry was deleted.
      def delete(key : String, expected_etag : String? = nil) : Bool
        @mutex.write do
          existing = @objects[key]?
          return false unless existing
          if expected_etag && existing.etag != expected_etag
            return false
          end
          @objects.delete(key)
          true
        end
      end

      # Returns the number of objects currently stored in memory.
      def size : Int32
        @mutex.read { @objects.size }
      end

      private def next_etag_locked : String
        @version += 1
        "etag-#{@version}"
      end
    end

    # Adapter wrapping user-supplied callbacks (e.g. from `queryflow-object-store` or
    # an S3/GCS client) as a `LeaseBackend`.
    #
    # ```
    # mem = {} of String => Bytes
    # backend = QueryFlow::Cluster::CallbackLeaseBackend.from_put_if_absent(
    #   get: ->(k : String) { mem[k]? },
    #   put_if_absent: ->(k : String, d : Bytes) { mem.has_key?(k) ? false : (mem[k] = d.dup; true) },
    #   put: ->(k : String, d : Bytes) { mem[k] = d.dup; nil },
    # )
    # manager = QueryFlow::Cluster::CasLeaseManager.new(backend)
    # ```
    class CallbackLeaseBackend
      include LeaseBackend

      @get_cb : Proc(String, LeaseObject?)
      @put_if_absent_cb : Proc(String, Bytes, String?)
      @put_if_match_cb : Proc(String, Bytes, String, String?)?
      @put_cb : Proc(String, Bytes, String)
      @delete_cb : Proc(String, String?, Bool)
      @supports_etag_cas : Bool

      # Creates a `CallbackLeaseBackend` backed by explicit `get`, `put_if_absent`,
      # optional `put_if_match`, `put`, and `delete` procs.
      #
      # When `put_if_match` is omitted, `#supports_etag_cas?` returns `false` and
      # `CasLeaseManager` falls back to epoch-claim `put_if_absent` coordination.
      def initialize(
        get : Proc(String, LeaseObject?),
        put_if_absent : Proc(String, Bytes, String?),
        put_if_match : Proc(String, Bytes, String, String?)? = nil,
        put : Proc(String, Bytes, String)? = nil,
        delete : Proc(String, String?, Bool) = ->(_k : String, _e : String?) { false },
      )
        @get_cb = get
        @put_if_absent_cb = put_if_absent
        @put_if_match_cb = put_if_match
        @put_cb = put || ->(_k : String, _d : Bytes) { raise ClusterError.new("Unconditional put not configured on CallbackLeaseBackend") }
        @delete_cb = delete
        @supports_etag_cas = !put_if_match.nil?
      end

      # Convenience constructor for object stores that only expose `put_if_absent`,
      # `get`, `put`, and `delete` without `If-Match` ETags.
      def self.from_put_if_absent(
        get : Proc(String, Bytes?),
        put_if_absent : Proc(String, Bytes, Bool),
        put : Proc(String, Bytes, Nil),
        delete : Proc(String, Bool) = ->(_k : String) { false },
      ) : CallbackLeaseBackend
        new(
          get: ->(key : String) {
            if bytes = get.call(key)
              LeaseObject.new(bytes, "")
            end
          },
          put_if_absent: ->(key : String, data : Bytes) {
            put_if_absent.call(key, data) ? "created" : nil
          },
          put_if_match: nil,
          put: ->(key : String, data : Bytes) {
            put.call(key, data)
            "put"
          },
          delete: ->(key : String, _etag : String?) {
            delete.call(key)
          }
        )
      end

      # Returns `true` if a `put_if_match` callback was configured.
      def supports_etag_cas? : Bool
        @supports_etag_cas
      end

      # Delegates to the configured `get` callback.
      def get(key : String) : LeaseObject?
        @get_cb.call(key)
      end

      # Delegates to the configured `put_if_absent` callback.
      def put_if_absent(key : String, data : Bytes) : String?
        @put_if_absent_cb.call(key, data)
      end

      # Delegates to the configured `put_if_match` callback, or returns `nil` if unconfigured.
      def put_if_match(key : String, data : Bytes, expected_etag : String) : String?
        if cb = @put_if_match_cb
          cb.call(key, data, expected_etag)
        else
          nil
        end
      end

      # Delegates to the configured unconditional `put` callback.
      def put(key : String, data : Bytes) : String
        @put_cb.call(key, data)
      end

      # Delegates to the configured `delete` callback.
      def delete(key : String, expected_etag : String? = nil) : Bool
        @delete_cb.call(key, expected_etag)
      end
    end

    # Active distributed lease handle backed by a monotonically increasing fencing token.
    #
    # Supports background heartbeat renewal, graceful release, local monotonic expiry
    # guards, and authoritative `verify_fencing_token` checks against the lease store.
    #
    # ```
    # store = QueryFlow::Cluster::InMemoryLeaseStore.new
    # manager = QueryFlow::Cluster::CasLeaseManager.new(store)
    # if lease = manager.acquire("compaction", "node-1", ttl: 10.seconds, auto_renew: true)
    #   begin
    #     if lease.valid? && lease.verify_fencing_token
    #       # perform fenced work with lease.fencing_token
    #     end
    #   ensure
    #     lease.release
    #   end
    # end
    # ```
    class DistributedLease
      # Logical name of this lease.
      getter lease_name : String

      # Identifier of the node holding this lease.
      getter holder_id : String

      # Strictly monotonic fencing token assigned when this lease was acquired.
      getter fencing_token : UInt64

      # Configured time-to-live duration for each lease acquisition and renewal.
      getter ttl : Time::Span

      @manager : LeaseManager
      @mutex : Sync::Mutex
      @etag : String?
      @acquired_at_ms : Int64
      @local_expires_mono_ns : Atomic(Int64)
      @active : Atomic(Int32)
      @renewing : Atomic(Int32)
      @stop_channel : Channel(Nil)?
      @done_channel : Channel(Nil)?

      # :nodoc:
      protected def initialize(
        @manager : LeaseManager,
        @lease_name : String,
        @holder_id : String,
        @fencing_token : UInt64,
        @ttl : Time::Span,
        @acquired_at_ms : Int64,
        @etag : String? = nil,
        local_expires_mono : Time::Span? = nil,
      )
        @mutex = Sync::Mutex.new
        expires_mono = local_expires_mono || (Cluster.monotonic_now + @ttl)
        @local_expires_mono_ns = Atomic(Int64).new(span_to_ns(expires_mono))
        @active = Atomic(Int32).new(1)
        @renewing = Atomic(Int32).new(0)
      end

      # Fast lock-free local check: true iff the lease has not been released/lost and its
      # local monotonic expiry deadline has not elapsed.
      def valid? : Bool
        return false unless @active.get == 1
        span_to_ns(Cluster.monotonic_now) < @local_expires_mono_ns.get
      end

      private def span_to_ns(span : Time::Span) : Int64
        span.to_i * 1_000_000_000_i64 + span.nanoseconds
      end

      # Authoritatively verifies with the backing lease store that `token` is the
      # current, non-expired fencing token for this lease (and optionally matches `holder_id`).
      def verify_fencing_token(token : UInt64 = @fencing_token, holder_id : String? = nil) : Bool
        @manager.verify_fencing_token(@lease_name, token, holder_id: holder_id)
      end

      # Extends this lease's TTL in the backing store. Returns `false` if the lease
      # has already expired, been released, or been taken over by another node.
      def renew : Bool
        return false unless @active.get == 1
        if @manager.renew(self)
          true
        else
          mark_lost
          false
        end
      end

      # Gracefully releases this lease so another contender can acquire it immediately
      # with a strictly higher fencing token. Idempotent.
      def release : Bool
        stop_renewal
        was_active = @active.swap(0) == 1
        return false unless was_active
        @manager.release(self)
      end

      # Starts a background heartbeat fiber that renews the lease every `renew_interval`
      # (defaults to `ttl / 3`, minimum 10ms). If renewal fails, marks the lease invalid
      # and invokes `on_lost` (if provided).
      def start_renewal(
        renew_interval : Time::Span? = nil,
        on_lost : Proc(DistributedLease, Nil)? = nil,
      ) : Nil
        return unless @active.get == 1
        return unless @renewing.compare_and_set(0, 1)[1]

        interval = renew_interval || (@ttl / 3)
        interval = 10.milliseconds if interval < 10.milliseconds

        stop_ch = Channel(Nil).new(1)
        done_ch = Channel(Nil).new(1)
        @mutex.synchronize do
          @stop_channel = stop_ch
          @done_channel = done_ch
        end

        spawn(name: "lease-renew-#{@lease_name}-#{@holder_id}") do
          begin
            while @active.get == 1 && @renewing.get == 1
              select
              when stop_ch.receive?
                break
              when timeout(interval)
                break unless @active.get == 1 && @renewing.get == 1
                unless renew
                  on_lost.try(&.call(self))
                  break
                end
              end
            end
          ensure
            @renewing.set(0)
            done_ch.send(nil) rescue nil
          end
        end
      end

      # Stops the background heartbeat renewal fiber if running.
      def stop_renewal : Nil
        was_renewing = @renewing.swap(0) == 1
        stop_ch, done_ch = @mutex.synchronize do
          sc = @stop_channel
          dc = @done_channel
          @stop_channel = nil
          @done_channel = nil
          {sc, dc}
        end

        stop_ch.try { |ch| ch.close unless ch.closed? }
        if was_renewing && done_ch
          select
          when done_ch.receive?
          when timeout(500.milliseconds)
          end
        end
      end

      # :nodoc:
      protected def etag : String?
        @mutex.synchronize { @etag }
      end

      # :nodoc:
      protected def acquired_at_ms : Int64
        @acquired_at_ms
      end

      # :nodoc:
      protected def update_renewal(new_etag : String?, new_local_expires_mono : Time::Span) : Nil
        @mutex.synchronize do
          @etag = new_etag
          @local_expires_mono_ns.set(span_to_ns(new_local_expires_mono))
        end
      end

      # :nodoc:
      protected def mark_lost : Nil
        @active.set(0)
      end
    end

    # Abstract interface for split-brain-safe distributed lease managers.
    abstract class LeaseManager
      # Attempts to acquire `lease_name` for `holder_id` with the given `ttl`.
      # When `auto_renew` is `true`, starts background renewal at `renew_interval`
      # and invokes `on_lost` if renewal fails. Returns `nil` if the lease is held.
      abstract def acquire(
        lease_name : String,
        holder_id : String,
        ttl : Time::Span = 15.seconds,
        auto_renew : Bool = false,
        renew_interval : Time::Span? = nil,
        on_lost : Proc(DistributedLease, Nil)? = nil,
      ) : DistributedLease?

      # Extends an active `lease` in the backing store. Returns `false` if lost or expired.
      abstract def renew(lease : DistributedLease) : Bool

      # Gracefully releases `lease` in the backing store. Returns `true` if released.
      abstract def release(lease : DistributedLease) : Bool

      # Returns the currently active (non-expired) `LeaseRecord` for `lease_name`, or `nil`.
      abstract def current_lease(lease_name : String) : LeaseRecord?

      # Verifies that `token` is the active, non-expired fencing token for `lease_name`
      # (and optionally held by `holder_id`).
      abstract def verify_fencing_token(lease_name : String, token : UInt64, holder_id : String? = nil) : Bool
    end

    # Object-store / CAS-backed split-brain-safe `LeaseManager`.
    #
    # Guarantees:
    # - **Mutual exclusion**: at most one node acquires a lease for any epoch via atomic
    #   `put_if_absent` / `put_if_match` (or epoch-claim `put_if_absent` when ETags are unavailable).
    # - **Strictly monotonic fencing tokens**: every acquisition or stale-lease takeover
    #   increments `fencing_token` (`UInt64`), even across graceful releases (via expired
    #   tombstone records that preserve the token counter).
    # - **Fencing verification**: `verify_fencing_token` checks both local high-water marks
    #   and the authoritative backing store so partitioned/paused leaders cannot corrupt state.
    #
    # ```
    # store = QueryFlow::Cluster::InMemoryLeaseStore.new
    # manager = QueryFlow::Cluster::CasLeaseManager.new(store)
    #
    # if lease = manager.acquire("compaction", "node-1", ttl: 15.seconds)
    #   begin
    #     puts "Acquired lease with fencing token #{lease.fencing_token}"
    #   ensure
    #     lease.release
    #   end
    # end
    # ```
    class CasLeaseManager < LeaseManager
      # Backing CAS storage implementation used for atomic lease coordination.
      getter backend : LeaseBackend

      # Key prefix prepended to every lease object key in `backend`.
      getter key_prefix : String

      @clock : Proc(Int64)
      @mutex : Sync::RWLock
      @max_seen_tokens : Hash(String, UInt64)

      # Creates a `CasLeaseManager` backed by `backend` under `key_prefix`.
      #
      # An optional `clock` returning UTC epoch milliseconds can be injected for
      # deterministic testing.
      def initialize(
        @backend : LeaseBackend,
        @key_prefix : String = "leases/",
        @clock : Proc(Int64) = -> { Time.utc.to_unix_ms },
      )
        @mutex = Sync::RWLock.new
        @max_seen_tokens = {} of String => UInt64
      end

      # Attempts to atomically acquire (or take over if expired) `lease_name` for `holder_id`.
      # Returns a `DistributedLease` on success, or `nil` if validly held by another node
      # or if a concurrent contender won the CAS race.
      def acquire(
        lease_name : String,
        holder_id : String,
        ttl : Time::Span = 15.seconds,
        auto_renew : Bool = false,
        renew_interval : Time::Span? = nil,
        on_lost : Proc(DistributedLease, Nil)? = nil,
      ) : DistributedLease?
        raise ArgumentError.new("lease_name cannot be empty") if lease_name.empty?
        raise ArgumentError.new("holder_id cannot be empty") if holder_id.empty?
        raise ArgumentError.new("ttl must be positive") if ttl <= Time::Span::ZERO

        key = lease_key(lease_name)
        now_ms = @clock.call
        mono_before = Cluster.monotonic_now
        ttl_ms = ttl.total_milliseconds.to_i64
        ttl_ms = 1_i64 if ttl_ms < 1_i64

        existing_obj = @backend.get(key)

        if existing_obj.nil?
          # First-ever acquisition for this lease key.
          token = next_token_from(lease_name, 0_u64)
          record = LeaseRecord.new(
            lease_name: lease_name,
            holder_id: holder_id,
            fencing_token: token,
            acquired_at_ms: now_ms,
            renewed_at_ms: now_ms,
            expires_at_ms: now_ms + ttl_ms
          )
          new_etag = @backend.put_if_absent(key, record.to_json.to_slice)
          return nil unless new_etag

          record_seen_token(lease_name, token)
          return build_lease(record, ttl, new_etag, mono_before + ttl, auto_renew, renew_interval, on_lost)
        end

        current = parse_record(existing_obj.data)
        return nil unless current
        record_seen_token(lease_name, current.fencing_token)

        # Still validly held by another node -> cannot acquire.
        if !current.expired?(now_ms) && current.holder_id != holder_id
          return nil
        end

        if !current.expired?(now_ms) && current.holder_id == holder_id
          # Same holder re-acquiring its own active lease: extend TTL preserving token.
          renewed = LeaseRecord.new(
            lease_name: lease_name,
            holder_id: holder_id,
            fencing_token: current.fencing_token,
            acquired_at_ms: current.acquired_at_ms,
            renewed_at_ms: now_ms,
            expires_at_ms: now_ms + ttl_ms
          )
          new_etag = cas_write_same_epoch(key, renewed, existing_obj.etag)
          return nil unless new_etag
          return build_lease(renewed, ttl, new_etag, mono_before + ttl, auto_renew, renew_interval, on_lost)
        end

        # Stale/expired or released lease -> atomic takeover with strictly higher fencing token!
        next_token = next_token_from(lease_name, current.fencing_token)
        takeover = LeaseRecord.new(
          lease_name: lease_name,
          holder_id: holder_id,
          fencing_token: next_token,
          acquired_at_ms: now_ms,
          renewed_at_ms: now_ms,
          expires_at_ms: now_ms + ttl_ms
        )

        new_etag = if @backend.supports_etag_cas?
                     @backend.put_if_match(key, takeover.to_json.to_slice, existing_obj.etag)
                   else
                     claim_epoch_and_write(key, takeover)
                   end
        return nil unless new_etag

        record_seen_token(lease_name, next_token)
        build_lease(takeover, ttl, new_etag, mono_before + ttl, auto_renew, renew_interval, on_lost)
      end

      # Extends an active `DistributedLease` if we still hold the authoritative fencing token.
      def renew(lease : DistributedLease) : Bool
        key = lease_key(lease.lease_name)
        now_ms = @clock.call
        mono_before = Cluster.monotonic_now
        ttl_ms = lease.ttl.total_milliseconds.to_i64
        ttl_ms = 1_i64 if ttl_ms < 1_i64

        existing_obj = @backend.get(key)
        return false unless existing_obj

        current = parse_record(existing_obj.data)
        return false unless current
        record_seen_token(lease.lease_name, current.fencing_token)

        # Verify we are still the exact holder and epoch, and haven't expired.
        return false unless current.holder_id == lease.holder_id
        return false unless current.fencing_token == lease.fencing_token
        return false if current.expired?(now_ms)

        if !@backend.supports_etag_cas?
          # Ensure no contender has already claimed the next epoch via put_if_absent.
          return false unless @backend.get(epoch_key(key, lease.fencing_token + 1)).nil?
        end

        renewed = LeaseRecord.new(
          lease_name: lease.lease_name,
          holder_id: lease.holder_id,
          fencing_token: lease.fencing_token,
          acquired_at_ms: lease.acquired_at_ms,
          renewed_at_ms: now_ms,
          expires_at_ms: now_ms + ttl_ms
        )

        new_etag = if @backend.supports_etag_cas?
                     expected = lease.etag || existing_obj.etag
                     @backend.put_if_match(key, renewed.to_json.to_slice, expected)
                   else
                     @backend.put(key, renewed.to_json.to_slice)
                   end
        return false unless new_etag

        lease.update_renewal(new_etag, mono_before + lease.ttl)
        true
      end

      # Gracefully releases a held lease by writing an immediately-expired tombstone
      # preserving `fencing_token` so the next acquirer gets `fencing_token + 1`.
      def release(lease : DistributedLease) : Bool
        key = lease_key(lease.lease_name)
        existing_obj = @backend.get(key)
        return false unless existing_obj

        current = parse_record(existing_obj.data)
        return false unless current
        return false unless current.holder_id == lease.holder_id
        return false unless current.fencing_token == lease.fencing_token

        now_ms = @clock.call
        tombstone = LeaseRecord.new(
          lease_name: lease.lease_name,
          holder_id: "",
          fencing_token: current.fencing_token,
          acquired_at_ms: current.acquired_at_ms,
          renewed_at_ms: now_ms,
          expires_at_ms: 0_i64
        )

        if @backend.supports_etag_cas?
          expected = lease.etag || existing_obj.etag
          !@backend.put_if_match(key, tombstone.to_json.to_slice, expected).nil?
        else
          return false unless @backend.get(epoch_key(key, lease.fencing_token + 1)).nil?
          @backend.put(key, tombstone.to_json.to_slice)
          true
        end
      end

      # Returns the currently active (non-expired) `LeaseRecord` for `lease_name`, or `nil`.
      def current_lease(lease_name : String) : LeaseRecord?
        record = read_record(lease_name)
        return nil unless record
        record_seen_token(lease_name, record.fencing_token)
        return nil if record.expired?(@clock.call)
        record
      end

      # Reads the raw `LeaseRecord` (even if expired/released) for inspection.
      def read_record(lease_name : String) : LeaseRecord?
        obj = @backend.get(lease_key(lease_name))
        return nil unless obj
        parse_record(obj.data)
      end

      # Authoritatively checks whether `token` is the active, non-expired fencing token
      # for `lease_name` (and optionally held by `holder_id`).
      #
      # Stale tokens from paused or partitioned nodes are rejected both by the local
      # monotonic high-water mark and by the authoritative backing store record.
      def verify_fencing_token(lease_name : String, token : UInt64, holder_id : String? = nil) : Bool
        return false if token == 0_u64

        max_seen = @mutex.read { @max_seen_tokens[lease_name]? || 0_u64 }
        return false if token < max_seen

        record = read_record(lease_name)
        return false unless record

        record_seen_token(lease_name, record.fencing_token)
        return false if record.expired?(@clock.call)
        return false unless record.fencing_token == token
        if holder_id && record.holder_id != holder_id
          return false
        end
        true
      end

      # Returns the highest fencing token observed by this manager for `lease_name`.
      def highest_seen_token(lease_name : String) : UInt64
        @mutex.read { @max_seen_tokens[lease_name]? || 0_u64 }
      end

      private def lease_key(lease_name : String) : String
        "#{@key_prefix}#{lease_name}"
      end

      private def epoch_key(key : String, token : UInt64) : String
        "#{key}.epoch.#{token}"
      end

      private def parse_record(data : Bytes) : LeaseRecord?
        LeaseRecord.from_json(String.new(data))
      rescue JSON::ParseException | JSON::SerializableError
        nil
      end

      private def next_token_from(lease_name : String, observed : UInt64) : UInt64
        @mutex.read do
          prev = @max_seen_tokens[lease_name]? || 0_u64
          base = observed > prev ? observed : prev
          base + 1_u64
        end
      end

      private def record_seen_token(lease_name : String, token : UInt64) : Nil
        return if @mutex.read { (@max_seen_tokens[lease_name]? || 0_u64) >= token }
        @mutex.write do
          prev = @max_seen_tokens[lease_name]? || 0_u64
          @max_seen_tokens[lease_name] = token if token > prev
        end
      end

      private def cas_write_same_epoch(key : String, record : LeaseRecord, expected_etag : String) : String?
        if @backend.supports_etag_cas?
          @backend.put_if_match(key, record.to_json.to_slice, expected_etag)
        else
          return nil unless @backend.get(epoch_key(key, record.fencing_token + 1)).nil?
          @backend.put(key, record.to_json.to_slice)
        end
      end

      private def claim_epoch_and_write(key : String, record : LeaseRecord) : String?
        payload = record.to_json.to_slice
        claim_key = epoch_key(key, record.fencing_token)
        return nil unless @backend.put_if_absent(claim_key, payload)

        etag = @backend.put(key, payload)
        # Best-effort cleanup of older epoch markers (> 1 generation old) to prevent buildup.
        if record.fencing_token > 2_u64
          @backend.delete(epoch_key(key, record.fencing_token - 2_u64)) rescue nil
        end
        etag
      end

      private def build_lease(
        record : LeaseRecord,
        ttl : Time::Span,
        etag : String,
        local_expires_mono : Time::Span,
        auto_renew : Bool,
        renew_interval : Time::Span?,
        on_lost : Proc(DistributedLease, Nil)?,
      ) : DistributedLease
        lease = DistributedLease.new(
          manager: self,
          lease_name: record.lease_name,
          holder_id: record.holder_id,
          fencing_token: record.fencing_token,
          ttl: ttl,
          acquired_at_ms: record.acquired_at_ms,
          etag: etag,
          local_expires_mono: local_expires_mono
        )
        lease.start_renewal(renew_interval: renew_interval, on_lost: on_lost) if auto_renew
        lease
      end
    end
  end
end
