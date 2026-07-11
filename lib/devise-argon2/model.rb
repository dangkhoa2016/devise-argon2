require 'argon2'
require 'logger'

module Devise
  module Models
    module Argon2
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

      LOGGER_MUTEX = Mutex.new

      def self.logger
        return @logger if @logger

        LOGGER_MUTEX.synchronize do
          @logger ||= if defined?(Rails) && Rails.respond_to?(:logger)
                        Rails.logger
                      else
                        ::Logger.new($stdout)
                      end
        end
      end

      def self.logger=(logger)
        LOGGER_MUTEX.synchronize { @logger = logger }
      end

      def self.included(base)
        unless base.ancestors.include?(Devise::Models::DatabaseAuthenticatable)
          raise LoadError, "Devise::Models::Argon2 must be included after Devise::Models::DatabaseAuthenticatable"
        end
      end

      def valid_password?(password)
        return false if !password || password.bytesize > MAX_PASSWORD_BYTES
        invalidate_all_caches!

        # Run dummy Argon2 verify unconditionally so that every call path
        # through this method pays at least one Argon2 verification. This
        # narrows the timing gap between the Argon2 branch (dummy + real
        # Argon2) and the legacy BCrypt branch (dummy + BCrypt), making it
        # harder for an attacker to infer the hash format of a specific
        # account from response time. The result is discarded; this is a
        # mitigation, not a full constant-time guarantee.
        dummy_argon2_verify(password)

        if ::Argon2::Password.valid_hash?(encrypted_password)
          return false unless verify_argon2(password)
          update_hash(password) if migrate_hash_from_devise_argon2_v1? || outdated_work_factors?
          return true
        end

        return false unless legacy_verify(password)
        update_hash(password)
        true
      end

      def password=(new_password)
        invalidate_all_caches!
        set_password_with_v1_migration { super }
      end

      def reset_password(new_password, new_password_confirmation)
        invalidate_all_caches!
        set_password_with_v1_migration(new_password, new_password_confirmation) { super }
      end

      protected

      MAX_PASSWORD_BYTES = 4096

      def password_digest(password)
        raise ArgumentError, "password cannot be nil or falsy" unless password
        if password.bytesize > MAX_PASSWORD_BYTES
          raise ArgumentError, "password exceeds maximum length of #{MAX_PASSWORD_BYTES} bytes"
        end
        self.class.argon2_hasher.create(password)
      end

      private

      def update_hash(password)
        attributes = { encrypted_password: password_digest(password) }
        attributes[:password_salt] = nil if migrate_hash_from_devise_argon2_v1?

        persisted? ? update_without_callbacks(attributes) : assign_attributes(attributes)
        @stored_work_factors = nil
        @configured_work_factors = nil
        @migrate_v1 = nil
      end

      def update_without_callbacks(attributes)
        if respond_to?(:update_columns)
          update_columns(attributes)
        elsif respond_to?(:set)
          set(attributes)
        else
          raise NotImplementedError,
            "#{self.class.name} does not implement update_columns or set; " \
            "cannot persist encrypted_password without triggering callbacks."
        end
      end

      def outdated_work_factors?
        configured_work_factors != stored_work_factors
      end

      def stored_work_factors
        @stored_work_factors ||= parse_stored_work_factors
      end

      def parse_stored_work_factors
        hash_format = ::Argon2::HashFormat.new(encrypted_password)
        {
          t_cost: hash_format.t_cost,
          m_cost: hash_format.m_cost,
          p_cost: hash_format.p_cost
        }
      rescue ::Argon2::ArgonHashFail
        nil
      end

      def invalidate_instance_caches!
        @stored_work_factors = nil
        @migrate_v1 = nil
      end

      def invalidate_all_caches!
        invalidate_instance_caches!
        @configured_work_factors = nil
      end

      def configured_work_factors
        @configured_work_factors ||= compute_work_factors
      end

      def compute_work_factors
        use_defaults = ::Argon2::VERSION >= '2.3.0'
        opts = self.class.argon2_options
        explicit = opts.slice(:t_cost, :m_cost, :p_cost)
        factors = default_work_factors(use_defaults).merge(explicit)

        if opts[:profile] && use_defaults
          profile_factors = ::Argon2::Profiles[opts[:profile]]
          conflicting = explicit.keys & profile_factors.keys
          if conflicting.any?
            Devise::Models::Argon2.logger.warn(
              "[devise-argon2] Profile overrides explicit #{conflicting.join(', ')} " \
              "in argon2_options"
            )
          end
          factors.merge!(profile_factors)
        end

        factors[:m_cost] = 1 << Devise::Models::Argon2.normalize_m_cost(factors[:m_cost])
        factors
      end

      def default_work_factors(use_defaults)
        {
          t_cost: use_defaults ? ::Argon2::Password::DEFAULT_T_COST : 2,
          m_cost: use_defaults ? ::Argon2::Password::DEFAULT_M_COST : 16,
          p_cost: use_defaults ? ::Argon2::Password::DEFAULT_P_COST : 1
        }
      end

      def migrate_hash_from_devise_argon2_v1?
        return @migrate_v1 unless @migrate_v1.nil?
        @migrate_v1 = self.class.argon2_options[:migrate_from_devise_argon2_v1] &&
          respond_to?(:password_salt) &&
          password_salt.present?
      end

      def set_password_with_v1_migration(*args, &block)
        @migrate_v1 = nil
        if migrate_hash_from_devise_argon2_v1? && persisted?
          with_argon2_transaction do
            self.password_salt = nil
            block.call(*args)
          end
        else
          self.password_salt = nil if migrate_hash_from_devise_argon2_v1?
          block.call(*args)
        end
      ensure
        @migrate_v1 = nil
      end

      def with_argon2_transaction(&block)
        if self.class.respond_to?(:transaction)
          if respond_to?(:update_columns)
            self.class.transaction(requires_new: true, &block)
          else
            self.class.transaction(&block)
          end
        else
          yield
        end
      rescue => e
        if defined?(::Mongoid::Errors::TransactionsNotSupported) && e.is_a?(::Mongoid::Errors::TransactionsNotSupported)
          logger.warn("#{self.class.name} — database does not support transactions, " \
                      "falling back to non-atomic password update")
          yield
        else
          raise
        end
      end

      def verify_argon2(password)
        if migrate_hash_from_devise_argon2_v1?
          verify_argon2_v1(password)
        else
          verify_argon2_v2(password)
        end
      end

      def verify_argon2_v1(password)
        ::Argon2::Password.verify_password(
          "#{password}#{password_salt}#{self.class.pepper}",
          encrypted_password
        )
      end

      def verify_argon2_v2(password)
        opts = self.class.argon2_options
        argon2_secret = opts.key?(:secret) ? opts[:secret] : self.class.pepper
        argon2_secret = self.class.pepper if argon2_secret.nil?
        ::Argon2::Password.verify_password(password, encrypted_password, argon2_secret)
      end

      def legacy_verify(password)
        if bcrypt_fallback_disabled?
          Devise::Models::Argon2.logger.warn(
            "[devise-argon2] BCrypt fallback attempted but disabled for #{self.class.name}. " \
            "If this is unexpected, check your argon2_options configuration."
          )
          return false
        end

        @bcrypt_super ||= method(:valid_password?).super_method
        return false unless @bcrypt_super
        @bcrypt_super.call(password)
      rescue ::BCrypt::Errors::InvalidHash, ::ArgumentError => e
        Devise::Models::Argon2.logger.debug(
          "[devise-argon2] Ignoring expected BCrypt fallback error for #{self.class.name}: " \
          "#{e.class}: #{e.message}"
        )
        false
      rescue => e
        Devise::Models::Argon2.logger.error(
          "[devise-argon2] Unexpected BCrypt fallback error for #{self.class.name}: " \
          "#{e.class}: #{e.message}\n#{e.backtrace&.first(5)&.join("\n")}"
        )
        false
      end

      def bcrypt_fallback_disabled?
        self.class.argon2_options.fetch(:allow_bcrypt_fallback, true) == false
      end

      DUMMY_HASH = "$argon2id$v=19$m=65536,t=2,p=1$dummy$dummy".freeze
      DUMMY_SECRET = "dummy".freeze

      def dummy_argon2_verify(password)
        factors = configured_work_factors
        dummy_hash = "$argon2id$v=19$m=#{factors[:m_cost]},t=#{factors[:t_cost]},p=#{factors[:p_cost]}$dummy$dummy"
        ::Argon2::Password.verify_password(password, dummy_hash, DUMMY_SECRET)
      rescue ::Argon2::ArgonHashFail, ::ArgumentError
        false
      end

      module ClassMethods
        Devise::Models.config(self, :argon2_options)

        HASHER_RELEVANT_OPTIONS = %i[m_cost t_cost p_cost secret profile].freeze
        HASHER_MUTEX = Mutex.new

        def argon2_hasher
          validate_argon2_options!

          cache_key = argon2_options.slice(*HASHER_RELEVANT_OPTIONS)
          cache_key[:pepper] = pepper
          cache_key.freeze

          HASHER_MUTEX.synchronize do
            return @argon2_hasher if @argon2_hasher && @argon2_hasher_cache_key == cache_key

            opts = argon2_options.slice(*HASHER_RELEVANT_OPTIONS)
            opts[:m_cost] = Devise::Models::Argon2.normalize_m_cost(opts[:m_cost]) if opts.key?(:m_cost)
            opts[:secret] ||= pepper
            @argon2_hasher = ::Argon2::Password.new(opts)
            @argon2_hasher_cache_key = cache_key
            @argon2_hasher
          end
        end

        def validate_argon2_options!
          opts = argon2_options

          %i[t_cost m_cost p_cost].each do |key|
            next unless opts.key?(key)
            unless opts[key].is_a?(Integer) && opts[key] > 0
              raise ArgumentError,
                "argon2_options[:#{key}] must be a positive integer, got #{opts[key].inspect}"
            end
          end

          if opts[:t_cost] && opts[:t_cost] > 100
            raise ArgumentError, "argon2_options[:t_cost] too large (#{opts[:t_cost]}), max recommended: 100"
          end

          if opts.key?(:secret) && !opts[:secret].nil? && !opts[:secret].is_a?(String)
            raise ArgumentError,
              "argon2_options[:secret] must be a String, got #{opts[:secret].class}"
          end

          if opts[:secret].is_a?(String) && opts[:secret].bytesize > 32
            Devise::Models::Argon2.logger.warn(
              "[devise-argon2] argon2_options[:secret] is #{opts[:secret].bytesize} bytes, " \
              "max recommended: 32. Longer secrets are hashed internally by Argon2, " \
              "which does not increase security."
            )
          end

          if opts[:profile]
            if ::Argon2::VERSION >= '2.3.0'
              begin
                ::Argon2::Profiles[opts[:profile]]
              rescue ::NotImplementedError
                raise ArgumentError,
                  "argon2_options[:profile] #{opts[:profile].inspect} is not valid. " \
                  "Available profiles: #{::Argon2::Profiles.to_a.map(&:downcase).join(', ')}"
              end
            end
          end
        end
      end
    end
  end
end