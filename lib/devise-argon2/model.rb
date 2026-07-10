require 'argon2'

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

      def valid_password?(password)
        is_valid = hash_needs_update = false
        
        if ::Argon2::Password.valid_hash?(encrypted_password)
          if migrate_hash_from_devise_argon2_v1?
            is_valid = ::Argon2::Password.verify_password(
              "#{password}#{password_salt}#{self.class.pepper}",
              encrypted_password
            )
            hash_needs_update = true
          else
            argon2_secret = (self.class.argon2_options[:secret] || self.class.pepper)
            is_valid = ::Argon2::Password.verify_password(
              password,
              encrypted_password,
              argon2_secret
            )
            hash_needs_update = outdated_work_factors?
          end
        else
          # Devise models are included in a fixed order, see
          # https://github.com/heartcombo/devise/blob/f6e73e5b5c8f519f4be29ac9069c6ed8a2343ce4/lib/devise/models.rb#L79.
          # Since we don't specify where this model should be inserted when we call add_module,
          # it will be inserted at the end, i.e. after DatabaseAuthenticatable (see
          # https://github.com/heartcombo/devise/blob/f6e73e5b5c8f519f4be29ac9069c6ed8a2343ce4/lib/devise.rb#L393). 
          # So we can call DatabaseAuthenticable's valid_password? with super.
          is_valid = super
          hash_needs_update = true
        end

        update_hash(password) if is_valid && hash_needs_update

        is_valid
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
      end

      def update_without_callbacks(attributes)
        if defined?(Mongoid) && Mongoid.models.include?(self.class)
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
        # Since version 2.3.0 the argon2 gem exposes the default work factors via constants, see
        # https://github.com/technion/ruby-argon2/commit/d62ecf8b4ec6b8c1651fade5a5ebdc856e8aef42
        work_factors = {
          t_cost: defined?(::Argon2::Password::DEFAULT_T_COST) ? ::Argon2::Password::DEFAULT_T_COST : 2,
          m_cost: defined?(::Argon2::Password::DEFAULT_M_COST) ? ::Argon2::Password::DEFAULT_M_COST : 16,
          p_cost: defined?(::Argon2::Password::DEFAULT_P_COST) ? ::Argon2::Password::DEFAULT_P_COST : 1
        }.merge(self.class.argon2_options.slice(:t_cost, :m_cost, :p_cost))

        # Since version 2.3.0 the argon2 gem supports defining work factors with named profiles, see
        # https://github.com/technion/ruby-argon2/commit/6312a8fb3a6c6c5e771a736572e63d47485e8613
        if self.class.argon2_options[:profile] && defined?(::Argon2::Profiles)
          work_factors.merge!(::Argon2::Profiles[self.class.argon2_options[:profile]])
        end

        work_factors[:m_cost] = Devise::Models::Argon2.normalize_m_cost(work_factors[:m_cost])
        work_factors[:m_cost] = (1 << work_factors[:m_cost])

        work_factors
      end

      def migrate_hash_from_devise_argon2_v1?
        self.class.argon2_options[:migrate_from_devise_argon2_v1] &&
          defined?(password_salt) &&
          password_salt
      end

      def set_password_with_v1_migration(*args, &block)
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

      module ClassMethods
        Devise::Models.config(self, :argon2_options)
      end
    end
  end
end