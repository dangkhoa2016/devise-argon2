# frozen_string_literal: true

module Devise
  module Argon2
    VERSION = '2.1.0'
    # @deprecated Use Devise::Argon2::VERSION instead.
    #   Will be removed in version 3.0.
    ARGON2_VERSION = VERSION
    deprecate_constant :ARGON2_VERSION
  end
end
