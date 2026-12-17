require "socket"

module Querious
  module Cluster
    class ClusterError < Querious::Error
    end

    # Parses a `host:port` or `[ipv6]:port` string without performing DNS lookup.
    def self.parse_host_port(addr : String) : {String, Int32}
      trimmed = addr.strip
      raise ClusterError.new("Invalid host:port address: empty string") if trimmed.empty?

      if trimmed.starts_with?('[')
        close_idx = trimmed.index(']')
        raise ClusterError.new("Invalid IPv6 host:port address (missing ']'): #{addr}") unless close_idx
        host = trimmed[1...close_idx]
        rest = trimmed[(close_idx + 1)..]
        unless rest.starts_with?(':')
          raise ClusterError.new("Invalid IPv6 host:port address (missing ':port'): #{addr}")
        end
        port_str = rest[1..]
      else
        colon_idx = trimmed.rindex(':')
        raise ClusterError.new("Invalid host:port address (missing ':port'): #{addr}") unless colon_idx
        host = trimmed[0...colon_idx]
        if host.includes?(':')
          raise ClusterError.new("IPv6 addresses must be enclosed in brackets: #{addr}")
        end
        port_str = trimmed[(colon_idx + 1)..]
      end

      raise ClusterError.new("Invalid host:port address (empty host): #{addr}") if host.empty?
      raise ClusterError.new("Invalid host:port address (empty port): #{addr}") if port_str.empty?

      port = port_str.to_i?
      unless port && port >= 0 && port <= 65_535
        raise ClusterError.new("Invalid port in address '#{addr}': #{port_str}")
      end

      {host, port}
    end

    # Formats a host and port into `host:port` (or `[ipv6]:port` for IPv6 addresses).
    def self.format_host_port(host : String, port : Int32) : String
      if host.includes?(':') && !host.starts_with?('[')
        "[#{host}]:#{port}"
      else
        "#{host}:#{port}"
      end
    end

    # Resolves a `host:port`, `[ipv6]:port`, or `hostname:port` string to `{ip_address, port}`.
    # Numeric IPv4/IPv6 addresses are returned directly without DNS lookup.
    def self.resolve_host_port(addr : String) : {String, Int32}
      host, port = parse_host_port(addr)
      return {host, port} if Socket::IPAddress.valid?(host)

      begin
        infos = Socket::Addrinfo.resolve(
          host,
          port,
          type: Socket::Type::DGRAM,
          protocol: Socket::Protocol::UDP
        )
      rescue ex : Socket::Error
        raise ClusterError.new("Failed to resolve '#{addr}': #{ex.message}")
      end

      if infos.empty?
        raise ClusterError.new("DNS lookup returned no addresses for '#{addr}'")
      end

      chosen = infos.find { |info| info.family == Socket::Family::INET } || infos.first
      {chosen.ip_address.address, port}
    end

    # Pluggable seed discovery source for bootstrapping cluster membership.
    abstract class SeedSource
      abstract def resolve(self_advertise_addr : String? = nil) : Array(String)

      # Performs a single non-blocking seed resolution pass without cold-start polling.
      # Used by periodic background seed re-resolution to discover newly scaled pods.
      def resolve_once(self_advertise_addr : String? = nil) : Array(String)
        resolve(self_advertise_addr: self_advertise_addr)
      end

      # Returns true if this seed source may yield different addresses over time
      # (e.g. Kubernetes headless DNS or dynamic env/custom sources) and should be
      # periodically re-resolved in the background.
      def dynamic? : Bool
        true
      end

      def self.static(addrs : Array(String)) : SeedSource
        Static.new(addrs)
      end

      def self.env(env_var : String = "SEQUINS_SEEDS") : SeedSource
        Env.new(env_var)
      end

      def self.dns(
        host_port : String,
        timeout : Time::Span = 30.seconds,
        poll_interval : Time::Span = 200.milliseconds,
      ) : SeedSource
        Dns.new(host_port, timeout: timeout, poll_interval: poll_interval)
      end

      # Auto-detects Kubernetes headless service discovery when `KUBERNETES_SERVICE_HOST`
      # and `k8s_service_env` are set; otherwise falls back to comma-separated `seeds_env`.
      def self.from_env(
        seeds_env : String = "SEQUINS_SEEDS",
        k8s_service_env : String = "SEQUINS_K8S_SERVICE",
        dns_timeout : Time::Span = 30.seconds,
      ) : SeedSource
        k8s_host = ENV["KUBERNETES_SERVICE_HOST"]?
        k8s_svc = ENV[k8s_service_env]?
        if k8s_host && !k8s_host.strip.empty? && k8s_svc && !k8s_svc.strip.empty?
          Dns.new(k8s_svc.strip, timeout: dns_timeout)
        else
          Env.new(seeds_env)
        end
      end

      protected def self.filter_seeds(candidates : Array(String), self_advertise_addr : String?) : Array(String)
        self_forms = Set(String).new
        if self_addr = self_advertise_addr
          trimmed_self = self_addr.strip
          unless trimmed_self.empty?
            self_forms << trimmed_self
            begin
              host, port = Cluster.parse_host_port(trimmed_self)
              self_forms << Cluster.format_host_port(host, port)
              if !Socket::IPAddress.valid?(host)
                resolved_ip, resolved_port = Cluster.resolve_host_port(trimmed_self)
                self_forms << Cluster.format_host_port(resolved_ip, resolved_port)
              end
            rescue ClusterError
              # Keep raw form only if self_advertise_addr is not parseable
            end
          end
        end

        seen = Set(String).new
        result = [] of String
        candidates.each do |raw|
          entry = raw.strip
          next if entry.empty?
          next if self_forms.includes?(entry)
          if !self_forms.empty?
            begin
              host, port = Cluster.parse_host_port(entry)
              normalized = Cluster.format_host_port(host, port)
              next if self_forms.includes?(normalized)
            rescue ClusterError
            end
          end
          next if seen.includes?(entry)
          seen << entry
          result << entry
        end
        result
      end

      # Static list of seed addresses.
      class Static < SeedSource
        getter addrs : Array(String)

        def initialize(@addrs : Array(String))
        end

        def resolve(self_advertise_addr : String? = nil) : Array(String)
          SeedSource.filter_seeds(@addrs, self_advertise_addr)
        end

        def dynamic? : Bool
          false
        end
      end

      # Reads comma-separated seed addresses from an environment variable.
      class Env < SeedSource
        getter env_var : String

        def initialize(@env_var : String = "SEQUINS_SEEDS")
        end

        def resolve(self_advertise_addr : String? = nil) : Array(String)
          raw = ENV[@env_var]?
          return [] of String unless raw && !raw.strip.empty?
          entries = raw.split(',').map(&.strip).reject(&.empty?)
          SeedSource.filter_seeds(entries, self_advertise_addr)
        end
      end

      # Resolves DNS A/AAAA records for `host:port`, retrying up to `timeout` until
      # at least one non-self peer appears (handling Kubernetes StatefulSet cold-start).
      class Dns < SeedSource
        getter host_port : String
        getter timeout : Time::Span
        getter poll_interval : Time::Span

        def initialize(
          @host_port : String,
          @timeout : Time::Span = 30.seconds,
          @poll_interval : Time::Span = 200.milliseconds,
        )
        end

        def resolve(self_advertise_addr : String? = nil) : Array(String)
          host, port = Cluster.parse_host_port(@host_port)
          deadline = Time.instant + @timeout

          loop do
            candidates = lookup_once(host, port)
            filtered = SeedSource.filter_seeds(candidates, self_advertise_addr)
            return filtered unless filtered.empty?

            remaining = deadline - Time.instant
            break if remaining <= Time::Span::ZERO

            sleep_dur = remaining < @poll_interval ? remaining : @poll_interval
            sleep(sleep_dur)
          end

          [] of String
        end

        # Performs a single non-blocking DNS A/AAAA lookup without waiting for cold-start retries.
        def resolve_once(self_advertise_addr : String? = nil) : Array(String)
          host, port = Cluster.parse_host_port(@host_port)
          candidates = lookup_once(host, port)
          SeedSource.filter_seeds(candidates, self_advertise_addr)
        end

        private def lookup_once(host : String, port : Int32) : Array(String)
          if Socket::IPAddress.valid?(host)
            return [Cluster.format_host_port(host, port)]
          end

          infos = Socket::Addrinfo.resolve(
            host,
            port,
            type: Socket::Type::DGRAM,
            protocol: Socket::Protocol::UDP
          )
          infos.map { |info| Cluster.format_host_port(info.ip_address.address, port) }
        rescue Socket::Error
          [] of String
        end
      end
    end
  end
end
