# frozen_string_literal: true

require 'argon2'
require_relative 'model/configuration'
require_relative 'model/class_methods'

module Devise
  module Models
    module Argon2
      def valid_password?(password)
        return false unless password.respond_to?(:bytesize)
        return false if password.bytesize > max_password_bytes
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

      # Default ceiling for password length. Can be overridden per-application
      # via `Devise.argon2_options[:max_password_bytes]`. 4096 bytes aligns with
      # the Argon2 reference implementation's practical limit; OWASP recommends
      # a much lower value (64–128) for user-chosen passwords.
      MAX_PASSWORD_BYTES = 4096

      protected

      def password_digest(password)
        raise ArgumentError, "password cannot be nil or falsy" unless password
        ceiling = max_password_bytes
        unless password.respond_to?(:bytesize)
          raise ArgumentError, "password must respond to #bytesize, got #{password.class}"
        end
        if password.bytesize > ceiling
          raise ArgumentError, "password exceeds maximum length of #{ceiling} bytes"
        end
        self.class.argon2_hasher.create(password)
      end

      private

      def max_password_bytes
        self.class.argon2_options.fetch(:max_password_bytes, MAX_PASSWORD_BYTES)
      end

      def update_hash(password)
        attributes = { encrypted_password: password_digest(password) }
        attributes[:password_salt] = nil if migrate_hash_from_devise_argon2_v1?

        persisted? ? update_without_callbacks(attributes) : assign_attributes(attributes)
        @stored_work_factors = nil
        @configured_work_factors = nil
        @migrate_v1 = nil
        @dummy_hash = nil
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

      def invalidate_all_caches!
        @stored_work_factors = nil
        @configured_work_factors = nil
        @migrate_v1 = nil
        @dummy_hash = nil
      end

      def configured_work_factors
        @configured_work_factors ||= compute_work_factors
      end

      def compute_work_factors
        opts = self.class.argon2_options
        explicit = opts.slice(:t_cost, :m_cost, :p_cost)
        factors = Devise::Models::Argon2.default_work_factors.merge(explicit)

        if opts[:profile]
          unless ARGON2_2_3_PLUS
            raise ArgumentError, "argon2_options[:profile] requires argon2 >= 2.3 (current: #{::Argon2::VERSION})"
          end
          profile_factors = ::Argon2::Profiles[opts[:profile]]
          factors.merge!(profile_factors)
        end

        normalized = Devise::Models::Argon2.normalize_m_cost(factors[:m_cost])
        factors[:m_cost] = 1 << normalized
        factors
      end

      def migrate_hash_from_devise_argon2_v1?
        return @migrate_v1 unless @migrate_v1.nil?
        @migrate_v1 = self.class.argon2_options[:migrate_from_devise_argon2_v1] &&
          respond_to?(:password_salt) &&
          password_salt.present?
      end

      def set_password_with_v1_migration(*args, &block)
        if migrate_hash_from_devise_argon2_v1? && persisted?
          # Clear salt BEFORE the block so both the salt-nil assignment and
          # the encrypted_password update land inside the same transaction,
          # keeping the v1-to-v2 migration atomic.
          with_argon2_transaction do
            self.password_salt = nil
            block.call(*args)
          end
        else
          # Non-persisted (or non-v1) objects have nothing to write yet, so
          # atomicity is irrelevant. Run the block first; clear salt after.
          # If the block raises, the in-memory object is undefined but never
          # persisted.
          block.call(*args)
          self.password_salt = nil if migrate_hash_from_devise_argon2_v1?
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

        # Use super_method to bypass Argon2#valid_password? and call
        # DatabaseAuthenticatable#valid_password? (BCrypt). Cannot use `super`
        # as it would call Argon2#valid_password? again (infinite loop).
        unless defined?(@bcrypt_super)
          @bcrypt_super = method(:valid_password?).super_method
        end
        return false unless @bcrypt_super
        @bcrypt_super.call(password)
      rescue ::BCrypt::Errors::InvalidHash, ::ArgumentError => e
        Devise::Models::Argon2.logger.debug(
          "[devise-argon2] Ignoring expected BCrypt fallback error for #{self.class.name}: " \
          "#{e.class}: #{e.message}"
        )
        false
      rescue ::BCrypt::Errors::InvalidSalt, ::BCrypt::Errors::InvalidCost => e
        Devise::Models::Argon2.logger.warn(
          "[devise-argon2] BCrypt fallback salt/cost error for #{self.class.name}: " \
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

      def dummy_argon2_verify(password)
        ::Argon2::Password.verify_password(password, dummy_hash, DUMMY_SECRET)
      rescue ::Argon2::ArgonHashFail, ::ArgumentError
        false
      end

      def dummy_hash
        @dummy_hash ||= begin
          factors = configured_work_factors
          "$argon2id$v=19$m=#{factors[:m_cost]},t=#{factors[:t_cost]},p=#{factors[:p_cost]}$#{DUMMY_SALT_B64}$dummy"
        rescue StandardError
          fallback = Devise::Models::Argon2.default_work_factors
          m_log2 = Devise::Models::Argon2.normalize_m_cost(fallback[:m_cost])
          "$argon2id$v=19$m=#{1 << m_log2},t=#{fallback[:t_cost]},p=#{fallback[:p_cost]}$#{DUMMY_SALT_B64}$dummy"
        end
      end
    end
  end
end
