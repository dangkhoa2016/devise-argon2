# frozen_string_literal: true

require 'base64'
require 'logger'

module Devise
  module Models
    module Argon2
      ARGON2_2_3_PLUS = Gem::Version.new(::Argon2::VERSION) >= Gem::Version.new('2.3.0')

      # Values <= M_COST_LOG2_MAXIMUM are interpreted as log2(KiB);
      # values above it are treated as absolute byte counts and converted.
      M_COST_LOG2_MAXIMUM = 30

      def self.normalize_m_cost(m_cost, log2: nil)
        return m_cost if m_cost.nil?
        unless m_cost.is_a?(Numeric)
          raise ArgumentError, "argon2_options[:m_cost] must be numeric, got #{m_cost.class}: #{m_cost.inspect}"
        end
        unless m_cost > 0
          raise ArgumentError, "argon2_options[:m_cost] must be positive, got #{m_cost.inspect}"
        end

        treat_as_log2 = log2.nil? ? (m_cost <= M_COST_LOG2_MAXIMUM) : log2
        value = treat_as_log2 ? m_cost.round : Math.log2(m_cost).ceil

        if value > 31
          raise ArgumentError,
            "argon2_options[:m_cost] too large (#{m_cost}), max supported: 31 (log2) or #{1 << 31} (absolute)"
        end

        value
      end

      CONFIG_MUTEX = Mutex.new

      def self.logger
        return @logger if @logger

        CONFIG_MUTEX.synchronize do
          @logger ||= if defined?(Rails) && Rails.respond_to?(:logger)
                        Rails.logger
                      else
                        ::Logger.new($stdout)
                      end
        end
      end

      def self.logger=(logger)
        CONFIG_MUTEX.synchronize { @logger = logger }
      end

      def self.default_work_factors
        return @default_work_factors if @default_work_factors

        CONFIG_MUTEX.synchronize do
          @default_work_factors ||= if ARGON2_2_3_PLUS
                                      {
                                        t_cost: ::Argon2::Password::DEFAULT_T_COST,
                                        m_cost: ::Argon2::Password::DEFAULT_M_COST,
                                        p_cost: ::Argon2::Password::DEFAULT_P_COST
                                      }
                                    else
                                      # Legacy defaults for argon2 < 2.3. m_cost is log2(KiB):
                                      # 1 << 16 = 65536 KiB = 64 MiB. normalize_m_cost converts to absolute.
                                      { t_cost: 2, m_cost: 16, p_cost: 1 }
                                    end
        end
      end

      # @api private
      # Resets all module-level caches. Intended for testing only.
      def self.reset_caches!
        CONFIG_MUTEX.synchronize do
          @default_work_factors = nil
          @logger = nil
        end
      end

      DUMMY_SALT_B64 = Base64.strict_encode64("dummy_salt").freeze
      DUMMY_SECRET = "dummy".freeze
    end
  end
end
