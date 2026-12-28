require "swim"

module Colonnade
  module Cluster
    # Error raised for cluster configuration, bind, seed resolution, or lease failures.
    class ClusterError < Colonnade::Error
    end

    # Parses a `host:port` or `[ipv6]:port` string without performing DNS lookup.
    def self.parse_host_port(addr : String) : {String, Int32}
      Swim.parse_host_port(addr)
    rescue ex : Swim::Error
      raise ClusterError.new(ex.message, cause: ex)
    end

    # Formats a host and port into `host:port` (or `[ipv6]:port` for IPv6 addresses).
    def self.format_host_port(host : String, port : Int32) : String
      Swim.format_host_port(host, port)
    end

    # Resolves a `host:port`, `[ipv6]:port`, or `hostname:port` string to `{ip_address, port}`.
    # Numeric IPv4/IPv6 addresses are returned directly without DNS lookup.
    def self.resolve_host_port(addr : String) : {String, Int32}
      Swim.resolve_host_port(addr)
    rescue ex : Swim::Error
      raise ClusterError.new(ex.message, cause: ex)
    end

    # Pluggable seed discovery source for bootstrapping cluster membership.
    # Backed by `Swim::SeedSource` (`Qard/swim.cr`) with Colonnade default
    # environment variable names (`SEQUINS_SEEDS`, `SEQUINS_K8S_SERVICE`).
    #
    # ```
    # static_seeds = Colonnade::Cluster::SeedSource.static(["10.0.0.1:7946", "10.0.0.2:7946"])
    # auto_seeds = Colonnade::Cluster::SeedSource.from_env
    # ```
    abstract class SeedSource < Swim::SeedSource
      # Default environment variable containing comma-separated static seed addresses.
      DEFAULT_SEEDS_ENV = "SEQUINS_SEEDS"

      # Default environment variable containing a Kubernetes headless service `host:port`.
      DEFAULT_K8S_SERVICE_ENV = "SEQUINS_K8S_SERVICE"

      # Creates a static `SeedSource` from an explicit array of `host:port` addresses.
      def self.static(addrs : Array(String)) : SeedSource
        Static.new(addrs)
      end

      # Creates an environment-variable `SeedSource` reading comma-separated addresses from `env_var`.
      def self.env(env_var : String = DEFAULT_SEEDS_ENV) : SeedSource
        Env.new(env_var)
      end

      # Creates a DNS-backed `SeedSource` that resolves A/AAAA records for `host_port`.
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
        seeds_env : String = DEFAULT_SEEDS_ENV,
        k8s_service_env : String = DEFAULT_K8S_SERVICE_ENV,
        dns_timeout : Time::Span = 30.seconds,
      ) : SeedSource
        case resolved = Swim::SeedSource.from_env(
          seeds_env: seeds_env,
          k8s_service_env: k8s_service_env,
          dns_timeout: dns_timeout
        )
        when Swim::SeedSource::Dns
          Dns.new(resolved.host_port, timeout: resolved.timeout, poll_interval: resolved.poll_interval)
        when Swim::SeedSource::Env
          Env.new(resolved.env_var)
        else
          Env.new(seeds_env)
        end
      end

      # Static list of seed addresses.
      class Static < SeedSource
        @inner : Swim::SeedSource::Static

        # Creates a static seed source from `addrs`.
        def initialize(addrs : Array(String))
          @inner = Swim::SeedSource::Static.new(addrs)
        end

        # Returns the configured list of seed `host:port` addresses.
        def addrs : Array(String)
          @inner.addrs
        end

        # Returns the static seed list, excluding `self_advertise_addr` if present.
        def resolve(self_advertise_addr : String? = nil) : Array(String)
          @inner.resolve(self_advertise_addr: self_advertise_addr)
        end

        # Performs a single non-blocking resolution of the static seed list.
        def resolve_once(self_advertise_addr : String? = nil) : Array(String)
          @inner.resolve_once(self_advertise_addr: self_advertise_addr)
        end

        # Returns `false` because static seed lists do not change dynamically.
        def dynamic? : Bool
          @inner.dynamic?
        end
      end

      # Reads comma-separated seed addresses from an environment variable.
      class Env < SeedSource
        @inner : Swim::SeedSource::Env

        # Creates an environment-variable seed source reading from `env_var`.
        def initialize(env_var : String = DEFAULT_SEEDS_ENV)
          @inner = Swim::SeedSource::Env.new(env_var)
        end

        # Returns the name of the environment variable inspected for seeds.
        def env_var : String
          @inner.env_var
        end

        # Reads and parses seed addresses from `env_var`, excluding `self_advertise_addr`.
        def resolve(self_advertise_addr : String? = nil) : Array(String)
          @inner.resolve(self_advertise_addr: self_advertise_addr)
        end

        # Performs a single non-blocking read of `env_var`.
        def resolve_once(self_advertise_addr : String? = nil) : Array(String)
          @inner.resolve_once(self_advertise_addr: self_advertise_addr)
        end

        # Returns `false` because environment variables are resolved once on join.
        def dynamic? : Bool
          @inner.dynamic?
        end
      end

      # Resolves DNS A/AAAA records for `host:port`, retrying up to `timeout` until
      # at least one non-self peer appears (handling Kubernetes StatefulSet cold-start).
      class Dns < SeedSource
        @inner : Swim::SeedSource::Dns

        # Creates a DNS seed source targeting `host_port`, polling every `poll_interval`
        # for up to `timeout` during initial join.
        def initialize(
          host_port : String,
          timeout : Time::Span = 30.seconds,
          poll_interval : Time::Span = 200.milliseconds,
        )
          @inner = Swim::SeedSource::Dns.new(host_port, timeout: timeout, poll_interval: poll_interval)
        end

        # Returns the target `hostname:port` queried via DNS.
        def host_port : String
          @inner.host_port
        end

        # Returns the maximum wait duration for initial peer discovery.
        def timeout : Time::Span
          @inner.timeout
        end

        # Returns the delay between consecutive DNS polling attempts.
        def poll_interval : Time::Span
          @inner.poll_interval
        end

        # Resolves `host_port` via DNS, retrying until at least one non-self peer is found
        # or `timeout` elapses. Raises `ClusterError` on invalid `host_port` or DNS failure.
        def resolve(self_advertise_addr : String? = nil) : Array(String)
          @inner.resolve(self_advertise_addr: self_advertise_addr)
        rescue ex : Swim::Error
          raise ClusterError.new(ex.message, cause: ex)
        end

        # Performs a single non-blocking DNS lookup for `host_port`.
        # Raises `ClusterError` on invalid `host_port` or DNS failure.
        def resolve_once(self_advertise_addr : String? = nil) : Array(String)
          @inner.resolve_once(self_advertise_addr: self_advertise_addr)
        rescue ex : Swim::Error
          raise ClusterError.new(ex.message, cause: ex)
        end

        # Returns `true` because DNS records may change over time and warrant periodic refresh.
        def dynamic? : Bool
          @inner.dynamic?
        end
      end
    end
  end
end
