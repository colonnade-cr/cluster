require "json"
require "socket"
require "atomic"
require "openssl/hmac"
require "openssl/lib_crypto"
require "crypto/subtle"
require "random/secure"
require "./seed_source"

lib LibCrypto
  struct ClusterSHA256Ctx
    h : UInt32[8]
    nl : UInt32
    nh : UInt32
    data : UInt32[16]
    num : UInt32
    md_len : UInt32
  end

  fun cluster_sha256_init = SHA256_Init(c : Void*) : Int32
  fun cluster_sha256_update = SHA256_Update(c : Void*, data : Void*, len : LibC::SizeT) : Int32
  fun cluster_sha256_final = SHA256_Final(md : UInt8*, c : Void*) : Int32
  fun cluster_sha256 = SHA256(d : UInt8*, n : LibC::SizeT, md : UInt8*) : UInt8*
end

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

      private HEX_LOWER = "0123456789abcdef".to_slice

      # Immutable precomputed HMAC-SHA256 ipad/opad SHA-256 midstate for a given secret.
      # Eliminates EVP/HMAC_CTX heap allocations and half the SHA-256 block compressions
      # on every seal and verify_mac call.
      private class HmacKeyState
        getter secret : String
        getter inner_ctx : LibCrypto::ClusterSHA256Ctx
        getter outer_ctx : LibCrypto::ClusterSHA256Ctx

        def initialize(@secret : String)
          key_block = StaticArray(UInt8, 64).new(0_u8)
          if @secret.bytesize > 64
            LibCrypto.cluster_sha256(@secret.to_unsafe, @secret.bytesize, key_block.to_unsafe)
          elsif @secret.bytesize > 0
            key_block.to_unsafe.copy_from(@secret.to_unsafe, @secret.bytesize)
          end

          ipad = uninitialized UInt8[64]
          opad = uninitialized UInt8[64]
          64.times do |i|
            b = key_block.to_unsafe[i]
            ipad.to_unsafe[i] = b ^ 0x36_u8
            opad.to_unsafe[i] = b ^ 0x5c_u8
          end

          inner = uninitialized LibCrypto::ClusterSHA256Ctx
          LibCrypto.cluster_sha256_init(pointerof(inner))
          LibCrypto.cluster_sha256_update(pointerof(inner), ipad.to_unsafe, 64)
          @inner_ctx = inner

          outer = uninitialized LibCrypto::ClusterSHA256Ctx
          LibCrypto.cluster_sha256_init(pointerof(outer))
          LibCrypto.cluster_sha256_update(pointerof(outer), opad.to_unsafe, 64)
          @outer_ctx = outer
        end
      end

      @@hmac_cache = Atomic(HmacKeyState?).new(nil)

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

      private def self.hmac_state_for(secret : String) : HmacKeyState
        if cached = @@hmac_cache.get(:acquire)
          if cached.secret.same?(secret) || cached.secret == secret
            return cached
          end
        end
        state = HmacKeyState.new(secret)
        @@hmac_cache.set(state, :release)
        state
      end

      @[AlwaysInline]
      protected def self.write_int64_ascii(buf : Pointer(UInt8), pos : Int32, value : Int64) : Int32
        if value == 0_i64
          buf[pos] = '0'.ord.to_u8
          return pos + 1
        end

        u : UInt64
        if value < 0_i64
          buf[pos] = '-'.ord.to_u8
          pos += 1
          u = (0_u64 &- value.to_u64!)
        else
          u = value.to_u64!
        end

        tmp = uninitialized UInt8[20]
        n = 0
        while u > 0_u64
          tmp.to_unsafe[n] = ('0'.ord.to_u8 + (u % 10_u64).to_u8)
          u //= 10_u64
          n += 1
        end
        while n > 0
          n -= 1
          buf[pos] = tmp.to_unsafe[n]
          pos += 1
        end
        pos
      end

      protected def self.compute_mac_digest(
        secret : String,
        version : Int32,
        timestamp_ms : Int64,
        nonce : String,
        payload : String,
      ) : StaticArray(UInt8, 32)
        state = hmac_state_for(secret)
        inner_ctx = state.inner_ctx

        # Stream "v#{version}\0#{timestamp_ms}\0" directly from a stack buffer
        hdr = uninitialized UInt8[48]
        hdr_ptr = hdr.to_unsafe
        pos = 0
        hdr_ptr[pos] = 'v'.ord.to_u8
        pos += 1
        pos = write_int64_ascii(hdr_ptr, pos, version.to_i64)
        hdr_ptr[pos] = 0_u8
        pos += 1
        pos = write_int64_ascii(hdr_ptr, pos, timestamp_ms)
        hdr_ptr[pos] = 0_u8
        pos += 1

        LibCrypto.cluster_sha256_update(pointerof(inner_ctx), hdr_ptr, pos)
        if nonce.bytesize > 0
          LibCrypto.cluster_sha256_update(pointerof(inner_ctx), nonce.to_unsafe, nonce.bytesize)
        end
        nul = 0_u8
        LibCrypto.cluster_sha256_update(pointerof(inner_ctx), pointerof(nul), 1)
        if payload.bytesize > 0
          LibCrypto.cluster_sha256_update(pointerof(inner_ctx), payload.to_unsafe, payload.bytesize)
        end

        inner_hash = uninitialized UInt8[32]
        LibCrypto.cluster_sha256_final(inner_hash.to_unsafe, pointerof(inner_ctx))

        outer_ctx = state.outer_ctx
        LibCrypto.cluster_sha256_update(pointerof(outer_ctx), inner_hash.to_unsafe, 32)
        out_digest = uninitialized UInt8[32]
        LibCrypto.cluster_sha256_final(out_digest.to_unsafe, pointerof(outer_ctx))
        out_digest
      end

      @[AlwaysInline]
      protected def self.encode_hex_64(digest : StaticArray(UInt8, 32), dest : Pointer(UInt8)) : Nil
        hex_ptr = HEX_LOWER.to_unsafe
        d_ptr = digest.to_unsafe
        i = 0
        while i < 32
          b = d_ptr[i]
          dest[i << 1] = hex_ptr[b >> 4]
          dest[(i << 1) | 1] = hex_ptr[b & 0x0f_u8]
          i += 1
        end
      end

      def self.compute_mac(
        secret : String,
        version : Int32,
        timestamp_ms : Int64,
        nonce : String,
        payload : String,
      ) : String
        digest = compute_mac_digest(secret, version, timestamp_ms, nonce, payload)
        String.new(64) do |buf|
          encode_hex_64(digest, buf)
          {64, 64}
        end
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
        return false unless @mac.bytesize == 64

        digest = SignedEnvelope.compute_mac_digest(secret, @version, @timestamp_ms, @nonce, @payload)
        expected_hex = uninitialized UInt8[64]
        SignedEnvelope.encode_hex_64(digest, expected_hex.to_unsafe)

        # Constant-time 64-byte comparison without heap allocation
        diff = 0_u8
        exp_ptr = expected_hex.to_unsafe
        mac_ptr = @mac.to_unsafe
        i = 0
        while i < 64
          diff |= exp_ptr[i] ^ mac_ptr[i]
          i += 1
        end
        diff == 0_u8
      end

      # Fast direct JSON serialization matching `JSON::Serializable` output byte-for-byte.
      # Uses a single-pass stack buffer for typical UDP envelopes (<= 2048B) to avoid
      # two-pass scanning and String::Builder overhead.
      def to_json : String
        # Upper bound for stack fast path: 61 fixed + 11 ver + 20 ts + 6*(nonce+payload+mac)
        # Most UDP datagrams are < 1400 bytes, so check conservative bound <= 4096 bytes.
        max_possible = 96 + (@nonce.bytesize + @payload.bytesize + @mac.bytesize) * 6
        if max_possible <= 4096
          stack = uninitialized UInt8[4096]
          buf = stack.to_unsafe
          w = 0
          w = SignedEnvelope.copy_literal(buf, w, %({"version":))
          w = SignedEnvelope.write_int64_ascii(buf, w, @version.to_i64)
          w = SignedEnvelope.copy_literal(buf, w, %(,"timestamp_ms":))
          w = SignedEnvelope.write_int64_ascii(buf, w, @timestamp_ms)
          w = SignedEnvelope.copy_literal(buf, w, %(,"nonce":"))
          w, a1 = SignedEnvelope.write_json_escaped_single_pass(buf, w, @nonce)
          w = SignedEnvelope.copy_literal(buf, w, %(","payload":"))
          w, a2 = SignedEnvelope.write_json_escaped_single_pass(buf, w, @payload)
          w = SignedEnvelope.copy_literal(buf, w, %(","mac":"))
          w, a3 = SignedEnvelope.write_json_escaped_single_pass(buf, w, @mac)
          buf[w] = '"'.ord.to_u8
          buf[w + 1] = '}'.ord.to_u8
          w += 2
          all_ascii = a1 && a2 && a3
          return String.new(w) do |out_buf|
            out_buf.copy_from(buf, w)
            {w, all_ascii ? w : 0}
          end
        end

        ver_buf = uninitialized UInt8[16]
        ver_len = SignedEnvelope.write_int64_ascii(ver_buf.to_unsafe, 0, @version.to_i64)
        ts_buf = uninitialized UInt8[24]
        ts_len = SignedEnvelope.write_int64_ascii(ts_buf.to_unsafe, 0, @timestamp_ms)

        nonce_extra, nonce_ascii = SignedEnvelope.json_escape_extra(@nonce)
        payload_extra, payload_ascii = SignedEnvelope.json_escape_extra(@payload)
        mac_extra, mac_ascii = SignedEnvelope.json_escape_extra(@mac)

        total_bytes = 61 + ver_len + ts_len +
                      @nonce.bytesize + nonce_extra +
                      @payload.bytesize + payload_extra +
                      @mac.bytesize + mac_extra
        all_ascii = nonce_ascii && payload_ascii && mac_ascii

        String.new(total_bytes) do |buf|
          w = 0
          w = SignedEnvelope.copy_literal(buf, w, %({"version":))
          (buf + w).copy_from(ver_buf.to_unsafe, ver_len)
          w += ver_len
          w = SignedEnvelope.copy_literal(buf, w, %(,"timestamp_ms":))
          (buf + w).copy_from(ts_buf.to_unsafe, ts_len)
          w += ts_len
          w = SignedEnvelope.copy_literal(buf, w, %(,"nonce":"))
          w = SignedEnvelope.write_json_escaped_buf(buf, w, @nonce, nonce_extra)
          w = SignedEnvelope.copy_literal(buf, w, %(","payload":"))
          w = SignedEnvelope.write_json_escaped_buf(buf, w, @payload, payload_extra)
          w = SignedEnvelope.copy_literal(buf, w, %(","mac":"))
          w = SignedEnvelope.write_json_escaped_buf(buf, w, @mac, mac_extra)
          buf[w] = '"'.ord.to_u8
          buf[w + 1] = '}'.ord.to_u8
          w += 2
          {w, all_ascii ? w : 0}
        end
      end

      protected def self.write_json_escaped_single_pass(dest : Pointer(UInt8), pos : Int32, str : String) : {Int32, Bool}
        ptr = str.to_unsafe
        len = str.bytesize
        hex_ptr = HEX_LOWER.to_unsafe
        w = pos
        all_ascii = true
        i = 0
        while i < len
          b = ptr[i]
          if b == '"'.ord.to_u8
            dest[w] = '\\'.ord.to_u8
            dest[w + 1] = '"'.ord.to_u8
            w += 2
          elsif b == '\\'.ord.to_u8
            dest[w] = '\\'.ord.to_u8
            dest[w + 1] = '\\'.ord.to_u8
            w += 2
          elsif b < 0x20_u8
            case b
            when '\b'.ord.to_u8
              dest[w] = '\\'.ord.to_u8
              dest[w + 1] = 'b'.ord.to_u8
              w += 2
            when '\f'.ord.to_u8
              dest[w] = '\\'.ord.to_u8
              dest[w + 1] = 'f'.ord.to_u8
              w += 2
            when '\n'.ord.to_u8
              dest[w] = '\\'.ord.to_u8
              dest[w + 1] = 'n'.ord.to_u8
              w += 2
            when '\r'.ord.to_u8
              dest[w] = '\\'.ord.to_u8
              dest[w + 1] = 'r'.ord.to_u8
              w += 2
            when '\t'.ord.to_u8
              dest[w] = '\\'.ord.to_u8
              dest[w + 1] = 't'.ord.to_u8
              w += 2
            else
              dest[w] = '\\'.ord.to_u8
              dest[w + 1] = 'u'.ord.to_u8
              dest[w + 2] = '0'.ord.to_u8
              dest[w + 3] = '0'.ord.to_u8
              dest[w + 4] = hex_ptr[b >> 4]
              dest[w + 5] = hex_ptr[b & 0x0f_u8]
              w += 6
            end
          else
            all_ascii = false if b >= 0x80_u8
            dest[w] = b
            w += 1
          end
          i += 1
        end
        {w, all_ascii}
      end

      # Fast byte-level JSON parser for standard `SignedEnvelope` wire frames,
      # falling back to `JSON::PullParser` on unicode escapes or unexpected input.
      def self.from_json(string_or_io : String | IO) : self
        if string_or_io.is_a?(String)
          if parsed = parse_json_fast(string_or_io)
            return parsed
          end
        end
        super(string_or_io)
      end

      @[AlwaysInline]
      protected def self.copy_literal(dest : Pointer(UInt8), pos : Int32, lit : String) : Int32
        len = lit.bytesize
        (dest + pos).copy_from(lit.to_unsafe, len)
        pos + len
      end

      @[AlwaysInline]
      protected def self.json_escape_extra(str : String) : {Int32, Bool}
        ptr = str.to_unsafe
        len = str.bytesize
        extra = 0
        all_ascii = true
        i = 0
        while i < len
          b = ptr[i]
          if b == '"'.ord.to_u8 || b == '\\'.ord.to_u8
            extra += 1
          elsif b < 0x20_u8
            if b == '\b'.ord.to_u8 || b == '\f'.ord.to_u8 || b == '\n'.ord.to_u8 || b == '\r'.ord.to_u8 || b == '\t'.ord.to_u8
              extra += 1
            else
              extra += 5
            end
          elsif b >= 0x80_u8
            all_ascii = false
          end
          i += 1
        end
        {extra, all_ascii}
      end

      protected def self.write_json_escaped_buf(dest : Pointer(UInt8), pos : Int32, str : String, extra : Int32) : Int32
        ptr = str.to_unsafe
        len = str.bytesize
        if extra == 0
          (dest + pos).copy_from(ptr, len) if len > 0
          return pos + len
        end

        hex_ptr = HEX_LOWER.to_unsafe
        w = pos
        i = 0
        while i < len
          b = ptr[i]
          if b == '"'.ord.to_u8
            dest[w] = '\\'.ord.to_u8
            dest[w + 1] = '"'.ord.to_u8
            w += 2
          elsif b == '\\'.ord.to_u8
            dest[w] = '\\'.ord.to_u8
            dest[w + 1] = '\\'.ord.to_u8
            w += 2
          elsif b < 0x20_u8
            case b
            when '\b'.ord.to_u8
              dest[w] = '\\'.ord.to_u8
              dest[w + 1] = 'b'.ord.to_u8
              w += 2
            when '\f'.ord.to_u8
              dest[w] = '\\'.ord.to_u8
              dest[w + 1] = 'f'.ord.to_u8
              w += 2
            when '\n'.ord.to_u8
              dest[w] = '\\'.ord.to_u8
              dest[w + 1] = 'n'.ord.to_u8
              w += 2
            when '\r'.ord.to_u8
              dest[w] = '\\'.ord.to_u8
              dest[w + 1] = 'r'.ord.to_u8
              w += 2
            when '\t'.ord.to_u8
              dest[w] = '\\'.ord.to_u8
              dest[w + 1] = 't'.ord.to_u8
              w += 2
            else
              dest[w] = '\\'.ord.to_u8
              dest[w + 1] = 'u'.ord.to_u8
              dest[w + 2] = '0'.ord.to_u8
              dest[w + 3] = '0'.ord.to_u8
              dest[w + 4] = hex_ptr[b >> 4]
              dest[w + 5] = hex_ptr[b & 0x0f_u8]
              w += 6
            end
          else
            dest[w] = b
            w += 1
          end
          i += 1
        end
        w
      end

      @[AlwaysInline]
      private def self.skip_ws(ptr : Pointer(UInt8), pos : Int32, len : Int32) : Int32
        while pos < len
          b = ptr[pos]
          break unless b == ' '.ord.to_u8 || b == '\t'.ord.to_u8 || b == '\n'.ord.to_u8 || b == '\r'.ord.to_u8
          pos += 1
        end
        pos
      end

      private def self.parse_json_string_fast(ptr : Pointer(UInt8), pos : Int32, len : Int32) : {String, Int32}?
        return nil unless pos < len && ptr[pos] == '"'.ord.to_u8
        pos += 1
        start = pos
        non_ascii = false

        # Fast scan until closing quote or first backslash
        while pos < len
          b = ptr[pos]
          if b == '"'.ord.to_u8
            raw_len = pos - start
            str = String.new(raw_len) do |out_buf|
              out_buf.copy_from(ptr + start, raw_len) if raw_len > 0
              {raw_len, non_ascii ? 0 : raw_len}
            end
            return {str, pos + 1}
          elsif b == '\\'.ord.to_u8
            # Single-pass unescape into stack buffer for strings <= 2048 bytes
            if len - start <= 2048
              stack = uninitialized UInt8[2048]
              sbuf = stack.to_unsafe
              prefix_len = pos - start
              sbuf.copy_from(ptr + start, prefix_len) if prefix_len > 0
              w = prefix_len
              while pos < len
                c = ptr[pos]
                if c == '"'.ord.to_u8
                  str = String.new(w) do |out_buf|
                    out_buf.copy_from(sbuf, w) if w > 0
                    {w, non_ascii ? 0 : w}
                  end
                  return {str, pos + 1}
                elsif c == '\\'.ord.to_u8
                  pos += 1
                  return nil unless pos < len
                  esc = ptr[pos]
                  case esc
                  when '"'.ord.to_u8  then sbuf[w] = '"'.ord.to_u8
                  when '\\'.ord.to_u8 then sbuf[w] = '\\'.ord.to_u8
                  when '/'.ord.to_u8  then sbuf[w] = '/'.ord.to_u8
                  when 'b'.ord.to_u8  then sbuf[w] = '\b'.ord.to_u8
                  when 'f'.ord.to_u8  then sbuf[w] = '\f'.ord.to_u8
                  when 'n'.ord.to_u8  then sbuf[w] = '\n'.ord.to_u8
                  when 'r'.ord.to_u8  then sbuf[w] = '\r'.ord.to_u8
                  when 't'.ord.to_u8  then sbuf[w] = '\t'.ord.to_u8
                  else
                    return nil
                  end
                  w += 1
                  pos += 1
                elsif c < 0x20_u8
                  return nil
                else
                  non_ascii = true if c >= 0x80_u8
                  sbuf[w] = c
                  w += 1
                  pos += 1
                end
              end
              return nil
            end

            # Large escaped string fallback (> 2048 bytes): count exact length then unescape
            escape_count = 0
            while pos < len
              c = ptr[pos]
              if c == '"'.ord.to_u8
                out_len = (pos - start) - escape_count
                str = String.new(out_len) do |out_buf|
                  r = start
                  w = 0
                  end_pos = pos
                  while r < end_pos
                    ch = ptr[r]
                    if ch == '\\'.ord.to_u8
                      r += 1
                      esc = ptr[r]
                      case esc
                      when '"'.ord.to_u8  then out_buf[w] = '"'.ord.to_u8
                      when '\\'.ord.to_u8 then out_buf[w] = '\\'.ord.to_u8
                      when '/'.ord.to_u8  then out_buf[w] = '/'.ord.to_u8
                      when 'b'.ord.to_u8  then out_buf[w] = '\b'.ord.to_u8
                      when 'f'.ord.to_u8  then out_buf[w] = '\f'.ord.to_u8
                      when 'n'.ord.to_u8  then out_buf[w] = '\n'.ord.to_u8
                      when 'r'.ord.to_u8  then out_buf[w] = '\r'.ord.to_u8
                      when 't'.ord.to_u8  then out_buf[w] = '\t'.ord.to_u8
                      else
                        return nil
                      end
                      w += 1
                      r += 1
                    else
                      out_buf[w] = ch
                      w += 1
                      r += 1
                    end
                  end
                  {w, non_ascii ? 0 : w}
                end
                return {str, pos + 1}
              elsif c == '\\'.ord.to_u8
                escape_count += 1
                pos += 1
                return nil unless pos < len
                esc = ptr[pos]
                return nil if esc == 'u'.ord.to_u8
                return nil unless esc == '"'.ord.to_u8 || esc == '\\'.ord.to_u8 || esc == '/'.ord.to_u8 ||
                                  esc == 'b'.ord.to_u8 || esc == 'f'.ord.to_u8 || esc == 'n'.ord.to_u8 ||
                                  esc == 'r'.ord.to_u8 || esc == 't'.ord.to_u8
                pos += 1
              elsif c < 0x20_u8
                return nil
              else
                non_ascii = true if c >= 0x80_u8
                pos += 1
              end
            end
            return nil
          elsif b < 0x20_u8
            return nil
          else
            non_ascii = true if b >= 0x80_u8
            pos += 1
          end
        end
        nil
      end

      private def self.parse_json_int64_fast(ptr : Pointer(UInt8), pos : Int32, len : Int32) : {Int64, Int32}?
        return nil unless pos < len
        neg = false
        if ptr[pos] == '-'.ord.to_u8
          neg = true
          pos += 1
          return nil unless pos < len
        end
        d = ptr[pos]
        return nil unless d >= '0'.ord.to_u8 && d <= '9'.ord.to_u8
        # Reject leading zeros (e.g. 01) per RFC 8259
        if d == '0'.ord.to_u8 && pos + 1 < len && ptr[pos + 1] >= '0'.ord.to_u8 && ptr[pos + 1] <= '9'.ord.to_u8
          return nil
        end

        val = 0_u64
        digits = 0
        while pos < len
          c = ptr[pos]
          break unless c >= '0'.ord.to_u8 && c <= '9'.ord.to_u8
          return nil if digits >= 18 # fallback for near-Int64::MAX/MIN overflow checks
          val = val * 10_u64 + (c - '0'.ord.to_u8).to_u64
          pos += 1
          digits += 1
        end
        # Fallback if fractional/exponent part follows
        if pos < len && (ptr[pos] == '.'.ord.to_u8 || ptr[pos] == 'e'.ord.to_u8 || ptr[pos] == 'E'.ord.to_u8)
          return nil
        end
        signed = neg ? -val.to_i64 : val.to_i64
        {signed, pos}
      end

      private def self.key_eq?(ptr : Pointer(UInt8), start : Int32, len : Int32, expected : String) : Bool
        return false unless len == expected.bytesize
        Slice.new(ptr + start, len) == expected.to_slice
      end

      private def self.parse_json_fast(raw : String) : SignedEnvelope?
        ptr = raw.to_unsafe
        len = raw.bytesize
        pos = skip_ws(ptr, 0, len)
        return nil unless pos < len && ptr[pos] == '{'.ord.to_u8
        pos = skip_ws(ptr, pos + 1, len)
        return nil unless pos < len && ptr[pos] == '"'.ord.to_u8

        version = CURRENT_VERSION
        timestamp_ms = 0_i64
        has_timestamp = false
        nonce : String? = nil
        payload : String? = nil
        mac : String? = nil

        loop do
          return nil unless pos < len && ptr[pos] == '"'.ord.to_u8
          key_start = pos + 1
          pos = key_start
          while pos < len && ptr[pos] != '"'.ord.to_u8
            return nil if ptr[pos] == '\\'.ord.to_u8
            pos += 1
          end
          return nil unless pos < len
          key_len = pos - key_start
          pos = skip_ws(ptr, pos + 1, len)
          return nil unless pos < len && ptr[pos] == ':'.ord.to_u8
          pos = skip_ws(ptr, pos + 1, len)

          if key_eq?(ptr, key_start, key_len, "version")
            parsed_int = parse_json_int64_fast(ptr, pos, len) || return nil
            v64, pos = parsed_int
            return nil if v64 < Int32::MIN || v64 > Int32::MAX
            version = v64.to_i32
          elsif key_eq?(ptr, key_start, key_len, "timestamp_ms")
            parsed_int = parse_json_int64_fast(ptr, pos, len) || return nil
            timestamp_ms, pos = parsed_int
            has_timestamp = true
          elsif key_eq?(ptr, key_start, key_len, "nonce")
            parsed_str = parse_json_string_fast(ptr, pos, len) || return nil
            nonce, pos = parsed_str
          elsif key_eq?(ptr, key_start, key_len, "payload")
            parsed_str = parse_json_string_fast(ptr, pos, len) || return nil
            payload, pos = parsed_str
          elsif key_eq?(ptr, key_start, key_len, "mac")
            parsed_str = parse_json_string_fast(ptr, pos, len) || return nil
            mac, pos = parsed_str
          else
            return nil
          end

          pos = skip_ws(ptr, pos, len)
          return nil unless pos < len
          if ptr[pos] == ','.ord.to_u8
            pos = skip_ws(ptr, pos + 1, len)
            next
          elsif ptr[pos] == '}'.ord.to_u8
            pos = skip_ws(ptr, pos + 1, len)
            break
          else
            return nil
          end
        end

        return nil unless pos == len
        return nil unless has_timestamp && nonce && payload && mac

        new(
          timestamp_ms: timestamp_ms,
          nonce: nonce,
          payload: payload,
          mac: mac,
          version: version
        )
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
    # - Automatic datagram chunking under `SAFE_DATAGRAM_BYTES` (1,380 bytes, single Ethernet MTU)
    # - Graceful `Leave` broadcast and epidemic dissemination
    class GossipNode
      MAX_DATAGRAM_BYTES         = 65_535
      SAFE_DATAGRAM_BYTES        =  1_380
      MIN_DATAGRAM_BYTES         =    512
      DEFAULT_FANOUT             =      3
      INDIRECT_PROBE_FANOUT      =      2
      DEFAULT_DEAD_EVICT_TIMEOUT = 5.minutes
      DEFAULT_REPLAY_WINDOW      = 30.seconds
      DISSEMINATION_RETRANSMITS  =  4
      DEFAULT_MAX_DIGEST_ENTRIES = 32
      DEFAULT_DNS_CACHE_TTL      = 30.seconds
      MAX_SYN_EVENTS             =    8
      MAX_PARTIAL_ABSENT_DELTAS  =    8
      MAX_DNS_CACHE_ENTRIES      = 4096

      private ENVELOPE_OVERHEAD_BYTES = SignedEnvelope.new(
        timestamp_ms: 9_999_999_999_999_i64,
        nonce: "00000000000000000000000000000000",
        payload: "",
        mac: "0000000000000000000000000000000000000000000000000000000000000000"
      ).to_json.bytesize

      private struct CachedIpAddress
        getter address : Socket::IPAddress
        getter expires_mono : Time::Span

        def initialize(@address : Socket::IPAddress, @expires_mono : Time::Span)
        end
      end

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
      getter max_digest_entries : Int32
      getter dns_cache_ttl : Time::Span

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
      @state_version : Atomic(UInt64)
      @stop_channel : Channel(Nil)
      @done_channel : Channel(Nil)
      @rng : Random
      @tick_count : Int64
      @digest_cursor : Int32
      @absent_delta_cursor : Int32
      @dns_cache_mutex : Mutex
      @dns_cache : Hash(String, CachedIpAddress)
      @dns_resolving : Set(String)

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
        max_digest_entries : Int32 = DEFAULT_MAX_DIGEST_ENTRIES,
        @dns_cache_ttl : Time::Span = DEFAULT_DNS_CACHE_TTL,
      )
        if cluster_secret && cluster_secret.empty?
          raise ClusterError.new("cluster_secret cannot be an empty string (pass nil to disable authentication)")
        end
        if max_datagram_bytes < MIN_DATAGRAM_BYTES || max_datagram_bytes > MAX_DATAGRAM_BYTES
          raise ClusterError.new("max_datagram_bytes must be between #{MIN_DATAGRAM_BYTES} and #{MAX_DATAGRAM_BYTES}")
        end
        if max_digest_entries < 1
          raise ClusterError.new("max_digest_entries must be at least 1")
        end
        if @dns_cache_ttl < Time::Span::ZERO
          raise ClusterError.new("dns_cache_ttl cannot be negative")
        end

        @cluster_secret = cluster_secret
        @max_datagram_bytes = max_datagram_bytes
        @max_digest_entries = max_digest_entries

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
        @state_version = Atomic(UInt64).new(1_u64)
        @stop_channel = Channel(Nil).new(2)
        @done_channel = Channel(Nil).new(2)
        @rng = Random.new
        @tick_count = 0_i64
        @digest_cursor = 0
        @absent_delta_cursor = 0
        @dns_cache_mutex = Mutex.new
        @dns_cache = {} of String => CachedIpAddress
        @dns_resolving = Set(String).new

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

      # Monotonically increasing topology/metadata state version counter.
      # Incremented whenever membership, SWIM states, roles, draining, or KV values change
      # (not on steady-state heartbeat ticks), enabling O(1) epoch-cached topology views.
      def state_version : UInt64
        @state_version.get
      end

      # Dynamically computes the SWIM epidemic dissemination retransmit budget for `node_count` nodes:
      # `max(4, ceil(log2(max(2, node_count)) * 2))`.
      def self.dissemination_retransmits(node_count : Int32) : Int32
        Math.max(DISSEMINATION_RETRANSMITS, (Math.log2(Math.max(2, node_count)) * 2).ceil.to_i32)
      end

      # Returns the current dynamic dissemination retransmit count based on tracked cluster size.
      def dissemination_retransmits : Int32
        @mutex.synchronize { dissemination_retransmits_locked }
      end

      # Returns the number of entries currently cached in the non-blocking DNS resolver cache.
      def dns_cache_size : Int32
        @dns_cache_mutex.synchronize { @dns_cache.size }
      end

      # Returns the cached `Socket::IPAddress` for `target` if present, or `nil`.
      def cached_address?(target : String) : Socket::IPAddress?
        @dns_cache_mutex.synchronize { @dns_cache[target]?.try(&.address) }
      end

      # Builds a bounded `Syn` message snapshot using the current rotating partial digest
      # and queued dissemination events (without decrementing retransmit counts).
      def build_syn_message : Syn
        @mutex.synchronize do
          now = Cluster.monotonic_now
          events = collect_dissemination_events_locked(decrement: false)
          build_sized_syn(compute_digest_locked(now), events)
        end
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
        filtered.each { |addr| resolve_target_nonblocking(addr) }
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
          @state_version.add(1_u64)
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

      # Atomically captures live non-self peer states, local KV metadata, and the matching
      # `state_version` in a single lock acquisition for epoch-cached topology views.
      protected def live_topology_snapshot : {Array(NodeState), Hash(String, String), UInt64}
        now = Cluster.monotonic_now
        @mutex.synchronize do
          peers = [] of NodeState
          @nodes.each_value do |state|
            next if state.node_id.id == @node_id.id
            next unless node_live_locked?(state, now)
            peers << state.clone
          end
          self_state = @nodes[@node_id.id]
          self_kv = Hash(String, String).new(initial_capacity: self_state.kv.size)
          self_state.kv.each do |k, v|
            self_kv[k] = v.value
          end
          {peers, self_kv, @state_version.get}
        end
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
          if self_state.state != MemberState::Left
            self_state.state = MemberState::Left
            self_state.state_changed_mono = now
            @state_version.add(1_u64)
          end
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
            digest = compute_digest_locked(now, priority_peer_id: msg.sender.id)
            chunked = build_chunked_syn_ack(digest, delta, priority_peer_id: msg.sender.id)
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
        @state_version.add(1_u64) unless evicted.empty?
      end

      private def run_failure_detection_locked(
        now : Time::Span,
        direct_pings : Array({String, Ping}),
        indirect_reqs : Array({String, PingReq}),
      ) : Nil
        state_changed = false
        @nodes.each_value do |state|
          next if state.node_id.id == @node_id.id

          case state.state
          when MemberState::Alive
            if (now - state.last_seen_mono) >= @suspect_threshold
              state.state = MemberState::Suspect
              state.state_changed_mono = now
              state_changed = true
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
              state_changed = true
              enqueue_state_event_locked(state)
            end
          else
            # Dead / Left handled by TTL eviction
          end
        end
        @state_version.add(1_u64) if state_changed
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

      private def dissemination_retransmits_locked : Int32
        GossipNode.dissemination_retransmits(@nodes.size)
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
        @dissemination_queue[state.node_id.id] = DisseminationEntry.new(delta, dissemination_retransmits_locked)
      end

      private def collect_dissemination_events_locked(decrement : Bool) : Array(NodeDelta)
        return [] of NodeDelta if @dissemination_queue.empty?

        selected_ids = if @dissemination_queue.size <= MAX_SYN_EVENTS
                         @dissemination_queue.keys
                       else
                         @dissemination_queue.to_a
                           .sort_by { |(_id, entry)| -entry.remaining }
                           .first(MAX_SYN_EVENTS)
                           .map(&.[0])
                       end

        events = Array(NodeDelta).new(selected_ids.size)
        selected_ids.each do |id|
          if entry = @dissemination_queue[id]?
            events << entry.delta
            if decrement
              entry.remaining -= 1
              @dissemination_queue.delete(id) if entry.remaining <= 0
            end
          end
        end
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
          @state_version.add(1_u64)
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
            @state_version.add(1_u64)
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
            @state_version.add(1_u64)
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
          @state_version.add(1_u64)
        elsif sender.generation_id == existing.node_id.generation_id
          if existing.state != MemberState::Left || inc > existing.incarnation
            was_left = existing.state == MemberState::Left
            existing.state = MemberState::Left
            existing.incarnation = inc if inc > existing.incarnation
            existing.state_changed_mono = now
            enqueue_state_event_locked(existing)
            @state_version.add(1_u64) unless was_left
          end
        end
      end

      private def compute_digest_locked(now : Time::Span, priority_peer_id : String? = nil) : Hash(String, Int64)
        digest = {} of String => Int64
        self_state = @nodes[@node_id.id]
        if node_live_locked?(self_state, now)
          digest[self_state.node_id.id] = self_state.max_version
        end

        eligible = [] of NodeState
        @nodes.each_value do |state|
          next if state.node_id.id == @node_id.id
          next unless node_live_locked?(state, now)
          # Omit nodes at max_version == 0 (e.g., newly registered Syn sender before Ack)
          # so the remote peer always sends its full initial state in the delta.
          next if state.max_version == 0_i64
          eligible << state
        end

        if eligible.size <= @max_digest_entries
          eligible.each do |state|
            digest[state.node_id.id] = state.max_version
          end
          return digest
        end

        budget = @max_digest_entries
        if prio = priority_peer_id
          if prio != @node_id.id
            if prio_state = @nodes[prio]?
              if prio_state.max_version != 0_i64 && node_live_locked?(prio_state, now)
                digest[prio] = prio_state.max_version
                budget -= 1
              end
            end
          end
        end

        if budget > 0
          total = eligible.size
          start = @digest_cursor % total
          added = 0
          offset = 0
          while added < budget && offset < total
            candidate = eligible[(start + offset) % total]
            offset += 1
            next if digest.has_key?(candidate.node_id.id)
            digest[candidate.node_id.id] = candidate.max_version
            added += 1
          end
          @digest_cursor = (start + offset) % total
        end

        digest
      end

      private def compute_delta_locked(
        remote_digest : Hash(String, Int64),
        exclude_node_id : String,
        now : Time::Span,
      ) : Array(NodeDelta)
        deltas = [] of NodeDelta
        absent_candidates = [] of NodeState
        partial_digest = remote_digest.size > @max_digest_entries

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
            if partial_digest
              absent_candidates << state
            else
              deltas << NodeDelta.new(
                node_id: state.node_id,
                heartbeat: state.heartbeat,
                max_version: state.max_version,
                kv: state.kv.dup,
                state: state.state,
                incarnation: state.incarnation
              )
            end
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

        if partial_digest && !absent_candidates.empty?
          cap = Math.min(MAX_PARTIAL_ABSENT_DELTAS, @max_digest_entries)
          total = absent_candidates.size
          if total <= cap
            absent_candidates.each do |state|
              deltas << NodeDelta.new(
                node_id: state.node_id,
                heartbeat: state.heartbeat,
                max_version: state.max_version,
                kv: state.kv.dup,
                state: state.state,
                incarnation: state.incarnation
              )
            end
          else
            start = @absent_delta_cursor % total
            cap.times do |i|
              state = absent_candidates[(start + i) % total]
              deltas << NodeDelta.new(
                node_id: state.node_id,
                heartbeat: state.heartbeat,
                max_version: state.max_version,
                kv: state.kv.dup,
                state: state.state,
                incarnation: state.incarnation
              )
            end
            @absent_delta_cursor = (start + cap) % total
          end
        end

        deltas
      end

      # Applies incoming `NodeDelta`s. Returns `true` if this node had to refute a
      # `Suspect` or `Dead` report about itself by incrementing its `incarnation`.
      private def apply_delta_locked(deltas : Array(NodeDelta), now : Time::Span) : Bool
        refuted = false
        topology_changed = false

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
                topology_changed = true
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
            topology_changed = true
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
            topology_changed = true
            next
          end

          next if delta.node_id.generation_id < existing.node_id.generation_id

          # SWIM state/incarnation precedence merge
          supersedes = (delta.incarnation > existing.incarnation) ||
                       (delta.incarnation == existing.incarnation && delta.state.precedence > existing.state.precedence)
          if supersedes
            prev_state = existing.state
            existing.state = delta.state
            existing.incarnation = delta.incarnation
            existing.state_changed_mono = now
            existing.last_seen_mono = now if delta.state == MemberState::Alive
            enqueue_state_event_locked(existing)
            topology_changed = true if prev_state != delta.state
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
              topology_changed = true
              existing.max_version = vv.version if vv.version > existing.max_version
            end
          end

          if advanced && existing.state == MemberState::Alive && delta.state == MemberState::Alive
            existing.last_seen_mono = now
          end
        end

        @state_version.add(1_u64) if topology_changed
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

      # --- O(K) Datagram size guard & chunking helpers ---

      private def json_escaped_bytesize(str : String) : Int32
        extra = 0
        str.to_slice.each do |b|
          case b
          when 0x22_u8, 0x5c_u8, 0x08_u8, 0x09_u8, 0x0a_u8, 0x0c_u8, 0x0d_u8
            extra += 1
          when 0x00_u8..0x1f_u8
            extra += 5
          end
        end
        str.bytesize + extra
      end

      private def fragment_wire_bytes(json_fragment : String) : Int32
        @cluster_secret ? json_escaped_bytesize(json_fragment) : json_fragment.bytesize
      end

      private def wire_size(msg : GossipMessage) : Int32
        json = msg.to_json
        if @cluster_secret
          ENVELOPE_OVERHEAD_BYTES + json_escaped_bytesize(json)
        else
          json.bytesize
        end
      end

      private def trim_digest_to_budget(
        digest : Hash(String, Int64),
        base_empty_digest_size : Int32,
        priority_peer_id : String? = nil,
      ) : {Hash(String, Int64), Int32}
        running = base_empty_digest_size
        trimmed = Hash(String, Int64).new(initial_capacity: digest.size)

        # Always prioritize self and priority_peer_id first so liveness & direct peer sync never starve.
        self_id = @node_id.id
        if v = digest[self_id]?
          entry_sz = fragment_wire_bytes("#{self_id.to_json}:#{v}")
          trimmed[self_id] = v
          running += entry_sz
        end
        if prio = priority_peer_id
          if prio != self_id
            if v = digest[prio]?
              entry_sz = fragment_wire_bytes("#{prio.to_json}:#{v}") + (trimmed.empty? ? 0 : 1)
              if running + entry_sz <= @max_datagram_bytes
                trimmed[prio] = v
                running += entry_sz
              end
            end
          end
        end

        digest.each do |id, ver|
          next if trimmed.has_key?(id)
          entry_sz = fragment_wire_bytes("#{id.to_json}:#{ver}") + (trimmed.empty? ? 0 : 1)
          if running + entry_sz <= @max_datagram_bytes
            trimmed[id] = ver
            running += entry_sz
          else
            @datagrams_chunked.add(1_i64)
            break
          end
        end

        {trimmed, running}
      end

      private def build_sized_syn(digest : Hash(String, Int64), events : Array(NodeDelta)) : Syn
        base_size = wire_size(Syn.new(@cluster_id, @node_id, digest, [] of NodeDelta))
        sized_digest = digest
        if base_size > @max_datagram_bytes
          empty_sz = wire_size(Syn.new(@cluster_id, @node_id, {} of String => Int64, [] of NodeDelta))
          sized_digest, base_size = trim_digest_to_budget(digest, empty_sz)
        end

        return Syn.new(@cluster_id, @node_id, sized_digest, events) if events.empty?

        running_size = base_size
        kept = Array(NodeDelta).new(events.size)

        events.each do |ev|
          ev_size = fragment_wire_bytes(ev.to_json)
          added = ev_size + (kept.empty? ? 0 : 1)
          if running_size + added <= @max_datagram_bytes
            kept << ev
            running_size += added
          else
            break
          end
        end

        @datagrams_chunked.add(1_i64) if kept.size < events.size
        Syn.new(@cluster_id, @node_id, sized_digest, kept)
      end

      private def build_chunked_syn_ack(
        digest : Hash(String, Int64),
        deltas : Array(NodeDelta),
        priority_peer_id : String? = nil,
      ) : Array(GossipMessage)
        syn_ack_base = wire_size(SynAck.new(@cluster_id, @node_id, digest, [] of NodeDelta))
        sized_digest = digest
        if syn_ack_base > @max_datagram_bytes
          empty_sz = wire_size(SynAck.new(@cluster_id, @node_id, {} of String => Int64, [] of NodeDelta))
          sized_digest, syn_ack_base = trim_digest_to_budget(digest, empty_sz, priority_peer_id: priority_peer_id)
        end

        if deltas.empty?
          return [SynAck.new(@cluster_id, @node_id, sized_digest, deltas).as(GossipMessage)]
        end

        delta_sizes = Array(Int32).new(deltas.size)
        total_size = syn_ack_base
        deltas.each_with_index do |delta, i|
          sz = fragment_wire_bytes(delta.to_json)
          delta_sizes << sz
          total_size += sz + (i == 0 ? 0 : 1)
        end

        if total_size <= @max_datagram_bytes
          return [SynAck.new(@cluster_id, @node_id, sized_digest, deltas).as(GossipMessage)]
        end

        @datagrams_chunked.add(1_i64)
        ack_base = wire_size(Ack.new(@cluster_id, @node_id, [] of NodeDelta))
        pieces = split_oversized_deltas_with_sizes(deltas, delta_sizes, ack_base)

        messages = [] of GossipMessage
        first_chunk = [] of NodeDelta
        running_size = syn_ack_base
        idx = 0
        while idx < pieces.size
          piece, piece_size = pieces[idx]
          added = piece_size + (first_chunk.empty? ? 0 : 1)
          if running_size + added <= @max_datagram_bytes
            first_chunk << piece
            running_size += added
            idx += 1
          else
            break
          end
        end

        messages << SynAck.new(@cluster_id, @node_id, sized_digest, first_chunk).as(GossipMessage)

        if idx < pieces.size
          pack_acks_with_sizes(pieces[idx..], ack_base, messages)
        end
        messages
      end

      private def build_chunked_acks(deltas : Array(NodeDelta)) : Array(GossipMessage)
        if deltas.empty?
          return [Ack.new(@cluster_id, @node_id, deltas).as(GossipMessage)]
        end

        ack_base = wire_size(Ack.new(@cluster_id, @node_id, [] of NodeDelta))
        delta_sizes = Array(Int32).new(deltas.size)
        total_size = ack_base
        deltas.each_with_index do |delta, i|
          sz = fragment_wire_bytes(delta.to_json)
          delta_sizes << sz
          total_size += sz + (i == 0 ? 0 : 1)
        end

        if total_size <= @max_datagram_bytes
          return [Ack.new(@cluster_id, @node_id, deltas).as(GossipMessage)]
        end

        @datagrams_chunked.add(1_i64)
        pieces = split_oversized_deltas_with_sizes(deltas, delta_sizes, ack_base)
        messages = [] of GossipMessage
        pack_acks_with_sizes(pieces, ack_base, messages)
        messages
      end

      private def pack_acks_with_sizes(
        pieces : Array({NodeDelta, Int32}),
        ack_base : Int32,
        out_messages : Array(GossipMessage),
      ) : Nil
        current = [] of NodeDelta
        running_size = ack_base

        pieces.each do |(piece, piece_size)|
          added = piece_size + (current.empty? ? 0 : 1)
          if running_size + added <= @max_datagram_bytes
            current << piece
            running_size += added
          else
            unless current.empty?
              out_messages << Ack.new(@cluster_id, @node_id, current).as(GossipMessage)
              current = [] of NodeDelta
              running_size = ack_base
            end
            if ack_base + piece_size <= @max_datagram_bytes
              current << piece
              running_size = ack_base + piece_size
            end
          end
        end

        unless current.empty?
          out_messages << Ack.new(@cluster_id, @node_id, current).as(GossipMessage)
        end
      end

      private def split_oversized_deltas_with_sizes(
        deltas : Array(NodeDelta),
        delta_sizes : Array(Int32),
        ack_base : Int32,
      ) : Array({NodeDelta, Int32})
        result = Array({NodeDelta, Int32}).new(deltas.size)
        deltas.each_with_index do |delta, d_idx|
          delta_size = delta_sizes[d_idx]
          if delta.kv.size <= 1 || ack_base + delta_size <= @max_datagram_bytes
            result << {delta, delta_size}
            next
          end

          # Compute empty delta skeleton size once so per-KV sizing is strictly O(M).
          empty_delta = NodeDelta.new(
            node_id: delta.node_id,
            heartbeat: delta.heartbeat,
            max_version: delta.max_version,
            kv: {} of String => VersionedValue,
            state: delta.state,
            incarnation: delta.incarnation
          )
          empty_delta_size = fragment_wire_bytes(empty_delta.to_json)

          # Split a large KV map in ascending version order so intermediate chunks
          # carry accurate per-chunk max_version values and remain resilient to UDP loss.
          sorted_entries = delta.kv.to_a.sort_by { |(_k, v)| v.version }
          chunks = [] of {Hash(String, VersionedValue), Int32}
          chunk_kv = {} of String => VersionedValue
          chunk_size = empty_delta_size

          sorted_entries.each do |(k, v)|
            entry_size = fragment_wire_bytes("#{k.to_json}:#{v.to_json}")
            added = entry_size + (chunk_kv.empty? ? 0 : 1)
            if !chunk_kv.empty? && ack_base + chunk_size + added > @max_datagram_bytes
              chunks << {chunk_kv, chunk_size}
              chunk_kv = {k => v}
              chunk_size = empty_delta_size + entry_size
            else
              chunk_kv[k] = v
              chunk_size += added
            end
          end
          chunks << {chunk_kv, chunk_size} unless chunk_kv.empty?

          chunks.each_with_index do |(kv_part, part_size), idx|
            is_last = idx == chunks.size - 1
            chunk_max_ver = is_last ? delta.max_version : kv_part.values.max_of(&.version)
            result << {
              NodeDelta.new(
                node_id: delta.node_id,
                heartbeat: delta.heartbeat,
                max_version: chunk_max_ver,
                kv: kv_part,
                state: delta.state,
                incarnation: delta.incarnation
              ),
              part_size,
            }
          end
        end
        result
      end

      # --- Non-blocking TTL-cached DNS resolution & UDP send helpers ---

      private def resolve_target_nonblocking(target : String, pending_payload : String? = nil) : Socket::IPAddress?
        now = Cluster.monotonic_now
        cached, expired = @dns_cache_mutex.synchronize do
          if entry = @dns_cache[target]?
            {entry.address, now >= entry.expires_mono}
          else
            {nil, false}
          end
        end

        if cached
          spawn_dns_refresh(target, pending_payload: nil) if expired
          return cached
        end

        # Fast path for numeric IPv4/IPv6 addresses (no blocking syscall).
        begin
          host, port = Cluster.parse_host_port(target)
          if Socket::IPAddress.valid?(host)
            ip_addr = Socket::IPAddress.new(host, port)
            store_dns_cache(target, ip_addr, now)
            return ip_addr
          end
        rescue ClusterError
          return nil
        end

        # Hostname cache miss: resolve asynchronously outside `@mutex` so gossip ticks never stall.
        spawn_dns_refresh(target, pending_payload: pending_payload)
        nil
      end

      private def store_dns_cache(target : String, addr : Socket::IPAddress, now : Time::Span) : Nil
        @dns_cache_mutex.synchronize do
          if @dns_cache.size >= MAX_DNS_CACHE_ENTRIES
            @dns_cache.reject! { |_k, v| now >= v.expires_mono }
          end
          if @dns_cache.size >= MAX_DNS_CACHE_ENTRIES
            if first_key = @dns_cache.first_key?
              @dns_cache.delete(first_key)
            end
          end
          @dns_cache[target] = CachedIpAddress.new(addr, now + @dns_cache_ttl)
        end
      end

      private def spawn_dns_refresh(target : String, pending_payload : String?) : Nil
        should_spawn = @dns_cache_mutex.synchronize do
          if @dns_resolving.includes?(target)
            false
          else
            @dns_resolving << target
            true
          end
        end
        return unless should_spawn

        spawn(name: "gossip-dns-resolve") do
          begin
            ip, port = Cluster.resolve_host_port(target)
            ip_addr = Socket::IPAddress.new(ip, port)
            store_dns_cache(target, ip_addr, Cluster.monotonic_now)
            if payload = pending_payload
              if running? && ip_addr.family == @socket_family
                @socket.send(payload, to: ip_addr) rescue nil
              end
            end
          rescue ClusterError | Socket::Error | IO::Error
            # Ignore transient DNS failures; next tick will retry.
          ensure
            @dns_cache_mutex.synchronize { @dns_resolving.delete(target) }
          end
        end
      end

      private def send_message_to_targets(targets : Array(String), msg : GossipMessage) : Nil
        return if targets.empty? || !running?
        payload = encode_wire(msg)
        return if payload.bytesize > MAX_DATAGRAM_BYTES

        targets.each do |target|
          break unless running?
          begin
            ip_addr = resolve_target_nonblocking(target, pending_payload: payload)
            next unless ip_addr
            next unless ip_addr.family == @socket_family
            @socket.send(payload, to: ip_addr)
          rescue ClusterError | Socket::Error | IO::Error
            # Ignore transient send errors for unreachable peers or during shutdown.
          end
        end
      end

      private def send_message_to_addr(msg : GossipMessage, target : String) : Nil
        return unless running?
        payload = encode_wire(msg)
        return if payload.bytesize > MAX_DATAGRAM_BYTES

        ip_addr = resolve_target_nonblocking(target, pending_payload: payload)
        return unless ip_addr
        return unless ip_addr.family == @socket_family
        @socket.send(payload, to: ip_addr)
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
