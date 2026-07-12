# frozen_string_literal: true

module Devise
  module Models
    module Argon2
      def self.included(base)
        unless base.ancestors.include?(Devise::Models::DatabaseAuthenticatable)
          raise LoadError, "Devise::Models::Argon2 must be included after Devise::Models::DatabaseAuthenticatable"
        end
      end

      module ClassMethods
        Devise::Models.config(self, :argon2_options)

        HASHER_RELEVANT_OPTIONS = %i[m_cost t_cost p_cost secret profile].freeze
        HASHER_MUTEX = Mutex.new

        def argon2_hasher
          HASHER_MUTEX.synchronize do
            cache_key = argon2_options.slice(*HASHER_RELEVANT_OPTIONS)
            cache_key[:pepper] = pepper
            cache_key.freeze

            return @argon2_hasher if @argon2_hasher && @argon2_hasher_cache_key == cache_key

            validate_argon2_options!
            opts = argon2_options.slice(*HASHER_RELEVANT_OPTIONS)
            if opts[:profile]
              opts.delete(:m_cost)
              opts.delete(:t_cost)
              opts.delete(:p_cost)
            else
              opts[:m_cost] = Devise::Models::Argon2.normalize_m_cost(opts[:m_cost]) if opts.key?(:m_cost)
            end
            opts[:secret] ||= pepper
            @argon2_hasher = ::Argon2::Password.new(opts)
            @argon2_hasher_cache_key = cache_key
            @argon2_hasher
          end
        end

        def validate_argon2_options!
          validate_work_factor_types!
          validate_work_factor_ranges!
          validate_secret!
          validate_profile!
        end

        private

        def validate_work_factor_types!
          opts = argon2_options
          %i[t_cost m_cost p_cost].each do |key|
            next unless opts.key?(key)
            unless opts[key].is_a?(Integer) && opts[key] > 0
              raise ArgumentError,
                "argon2_options[:#{key}] must be a positive integer, got #{opts[key].inspect}"
            end
          end
        end

        def validate_work_factor_ranges!
          opts = argon2_options
          if opts[:t_cost] && opts[:t_cost] > 100
            raise ArgumentError, "argon2_options[:t_cost] too large (#{opts[:t_cost]}), max recommended: 100"
          end

          if opts[:p_cost] && opts[:p_cost] > 16
            Devise::Models::Argon2.logger.debug(
              "[devise-argon2] argon2_options[:p_cost] is #{opts[:p_cost]}, " \
              "max recommended: 16. Higher values provide diminishing security returns."
            )
          end
        end

        def validate_secret!
          opts = argon2_options
          return unless opts.key?(:secret) && !opts[:secret].nil?

          unless opts[:secret].is_a?(String)
            raise ArgumentError,
              "argon2_options[:secret] must be a String, got #{opts[:secret].class}"
          end

          if opts[:secret].bytesize > 32
            Devise::Models::Argon2.logger.warn(
              "[devise-argon2] argon2_options[:secret] is #{opts[:secret].bytesize} bytes, " \
              "max recommended: 32. Longer secrets are hashed internally by Argon2, " \
              "which does not increase security."
            )
          end
        end

        def validate_profile!
          opts = argon2_options
          return unless opts[:profile]

          conflicting = %i[t_cost m_cost p_cost].select { |k| opts.key?(k) }
          if conflicting.any?
            Devise::Models::Argon2.logger.debug(
              "[devise-argon2] Profile overrides explicit #{conflicting.join(', ')} in argon2_options"
            )
          end

          unless ARGON2_2_3_PLUS
            raise ArgumentError,
              "argon2_options[:profile] requires argon2 >= 2.3 (current: #{::Argon2::VERSION})"
          end

          begin
            ::Argon2::Profiles[opts[:profile]]
          rescue ::KeyError, ::NotImplementedError
            raise ArgumentError,
              "argon2_options[:profile] #{opts[:profile].inspect} is not valid. " \
              "Available profiles: #{::Argon2::Profiles.to_a.map(&:downcase).join(', ')}"
          end
        end
      end
    end
  end
end
