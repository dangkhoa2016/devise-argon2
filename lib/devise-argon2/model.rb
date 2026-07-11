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

      def valid_password?(password)
        return false if !password || password.bytesize > 4096
        @migrate_v1 = nil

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
        set_password_with_v1_migration { super }
      end

      def reset_password(new_password, new_password_confirmation)
        set_password_with_v1_migration(new_password, new_password_confirmation) { super }
      end

      protected

      def password_digest(password)
        hasher_options = self.class.argon2_options.except(:migrate_from_devise_argon2_v1)
        hasher_options[:m_cost] = Devise::Models::Argon2.normalize_m_cost(hasher_options[:m_cost]) if hasher_options.key?(:m_cost)
        hasher_options[:secret] ||= self.class.pepper
        hasher = ::Argon2::Password.new(hasher_options)
        hasher.create(password)
      end

      private

      def update_hash(password)
        attributes = { encrypted_password: password_digest(password) }
        attributes[:password_salt] = nil if migrate_hash_from_devise_argon2_v1?

        if self.persisted?
          update_without_callbacks(attributes)
        else
          self.assign_attributes(attributes)
        end
        @migrate_v1 = nil
      end

      def update_without_callbacks(attributes)
        if respond_to?(:set)
          self.set(attributes)
        else
          self.update_columns(attributes)
        end
      end

      def outdated_work_factors?
        hash_format = ::Argon2::HashFormat.new(encrypted_password)
        current_work_factors = {
          t_cost: hash_format.t_cost,
          m_cost: hash_format.m_cost,
          p_cost: hash_format.p_cost
        }
        current_work_factors != configured_work_factors
      end

      def configured_work_factors
        use_defaults = ::Argon2::VERSION >= '2.3.0'
        opts = self.class.argon2_options
        work_factors = {
          t_cost: use_defaults ? ::Argon2::Password::DEFAULT_T_COST : 2,
          m_cost: use_defaults ? ::Argon2::Password::DEFAULT_M_COST : 16,
          p_cost: use_defaults ? ::Argon2::Password::DEFAULT_P_COST : 1
        }.merge(opts.slice(:t_cost, :m_cost, :p_cost))

        if opts[:profile] && use_defaults
          work_factors.merge!(::Argon2::Profiles[opts[:profile]])
        end

        work_factors[:m_cost] = Devise::Models::Argon2.normalize_m_cost(work_factors[:m_cost])
        work_factors[:m_cost] = (1 << work_factors[:m_cost])

        work_factors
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
        ::Argon2::Password.verify_password(password, DUMMY_HASH, DUMMY_SECRET)
      rescue ::Argon2::ArgonHashFail, ::ArgumentError
        false
      end

      module ClassMethods
        Devise::Models.config(self, :argon2_options)
      end
    end
  end
end