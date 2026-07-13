require 'spec_helper'
require 'bcrypt'

describe Devise::Models::Argon2 do
  CORRECT_PASSWORD = 'Tr0ub4dor&3'
  INCORRECT_PASSWORD = 'wrong'
  DEFAULT_M_COST = 3
  DEFAULT_T_COST = 1
  DEFAULT_P_COST = 1

  let(:user) { User.new(password: CORRECT_PASSWORD) }

  before do
    Devise.pepper = nil
    Devise.argon2_options = {
      m_cost: DEFAULT_M_COST,
      t_cost: DEFAULT_T_COST,
      p_cost: DEFAULT_P_COST
    }
    User.destroy_all
    OldUser.destroy_all
  end

  def work_factors(hash)
    hash_format = Argon2::HashFormat.new(hash)
    {
      m_cost: hash_format.m_cost,
      t_cost: hash_format.t_cost,
      p_cost: hash_format.p_cost
    }
  end

  describe 'Devise route setup' do
    it 'registers User mapping alongside OldUser' do
      expect(Devise.mappings).to have_key(:user)
      expect(Devise.mappings).to have_key(:old_user)
      expect(Devise.mappings[:user].class_name).to eq('User')
    end

    it 'provides User route helpers' do
      helpers = Rails.application.routes.url_helpers
      expect(helpers.method_defined?(:new_user_session_path)).to be true
    end
  end

  describe 'valid_password?' do
    shared_examples 'a password is validated if and only if it is correct' do
      it 'validates the correct password' do
        expect(user.valid_password?(CORRECT_PASSWORD)).to be true
      end

      it 'does not validate an incorrect password' do
        expect(user.valid_password?(INCORRECT_PASSWORD)).to be false
      end
    end

    context 'no pepper' do
      include_examples 'a password is validated if and only if it is correct'
    end

    context 'Devise.pepper is set' do
      before do
        Devise.pepper = 'pepper'
      end

      include_examples 'a password is validated if and only if it is correct'
    end

    context 'argon2_options[:secret] is set' do
      before do
        Devise.argon2_options[:secret] = 'pepper'
      end

      include_examples 'a password is validated if and only if it is correct'
    end

    context 'argon2_options[:secret] is an empty string' do
      before do
        Devise.pepper = 'devise pepper'
        Devise.argon2_options[:secret] = ''
      end

      include_examples 'a password is validated if and only if it is correct'

      it 'treats empty string as a valid secret, not as falsy' do
        user
        expect(
          ::Argon2::Password.verify_password(
            CORRECT_PASSWORD,
            user.encrypted_password,
            ''
          )
        ).to be true
      end
    end

    context 'encrypted_password is a BCrypt hash' do
      before do
        Devise.pepper = 'devise pepper'
        Devise.argon2_options.merge!({ secret: 'argon2 secret' })

        # Devise peppers by concatenating password and pepper:
        # https://github.com/heartcombo/devise/blob/main/lib/devise/encryptor.rb
        bcrypt_hash = BCrypt::Password.create("#{CORRECT_PASSWORD}#{Devise.pepper}", cost: 4)

        user.encrypted_password = bcrypt_hash
      end

      include_examples 'a password is validated if and only if it is correct'

      it 'updates hash if valid password is given' do
        expect{ user.valid_password?(CORRECT_PASSWORD) }.to(change(user, :encrypted_password))
        expect(
          ::Argon2::Password.verify_password(
            CORRECT_PASSWORD,
            user.encrypted_password,
            'argon2 secret'
          )
        ).to be true
      end

      it 'does not update the hash if an invalid password is given' do
        expect{ user.valid_password?(INCORRECT_PASSWORD) }.not_to(change(user, :encrypted_password))
      end
    end

    context 'encrypted_password is hashed with version 1 of devise-argon2' do
      let(:user) { OldUser.new(password: CORRECT_PASSWORD) }

      before do
        Devise.pepper = 'devise pepper'
        Devise.argon2_options.merge!({
          secret: 'argon2 secret',
          migrate_from_devise_argon2_v1: true
        })

        user.password_salt = 'devise-argon2 v1 salt'
        user.encrypted_password = ::Argon2::Password.create(
          "#{CORRECT_PASSWORD}#{user.password_salt}#{Devise.pepper}"
        )
      end

      include_examples 'a password is validated if and only if it is correct'

      it 'updates hash once if valid password is given' do
        expect{ user.valid_password?(CORRECT_PASSWORD) }.to(
          change(user, :encrypted_password)
          .and(change(user, :password_salt).to(nil))
        )
        expect(
          ::Argon2::Password.verify_password(
            CORRECT_PASSWORD,
            user.encrypted_password,
            'argon2 secret'
          )
        ).to be true
        expect{ user.valid_password?(CORRECT_PASSWORD) }.not_to(change(user, :encrypted_password))
      end

      it 'does not update the hash if an invalid password is given' do
        expect{ user.valid_password?(INCORRECT_PASSWORD) }.not_to(change(user, :encrypted_password))
      end

      it 'does not send password change notification emails on hash updates' do
        user.email = 'test@example.com'
        user.save!
        Devise.send_password_change_notification = true
        expect{ user.valid_password?(CORRECT_PASSWORD) }
          .not_to(change { ActionMailer::Base.deliveries.count })
      end
    end

    describe 'updating outdated work factors' do
      it 'updates work factors if a valid password is given' do
        user # build user

        Devise.argon2_options.merge!({
          m_cost: 4,
          t_cost: 3,
          p_cost: 2
        })

        expect{ user.valid_password?(CORRECT_PASSWORD) }.to(
          change{ work_factors(user.encrypted_password) }
            .from({ m_cost: 1 << DEFAULT_M_COST, t_cost: DEFAULT_T_COST, p_cost: DEFAULT_P_COST})
            .to({ m_cost: 1 << 4, t_cost: 3, p_cost: 2 })
        )
      end

      it 'does not update work factors if an invalid password is given' do
        user # build user

        Devise.argon2_options.merge!({
          m_cost: 4,
          t_cost: 3,
          p_cost: 2
        })

        expect{ user.valid_password?(INCORRECT_PASSWORD) }
          .not_to change{ work_factors(user.encrypted_password) }
      end

      it 'updates work factors for a persisted user' do
        user.save!

        Devise.argon2_options.merge!({
          m_cost: 4,
          t_cost: 3,
          p_cost: 2
        })

        expect{ user.valid_password?(CORRECT_PASSWORD) }.to(
          change{ work_factors(user.encrypted_password) }
            .from({ m_cost: 1 << DEFAULT_M_COST, t_cost: DEFAULT_T_COST, p_cost: DEFAULT_P_COST})
            .to({ m_cost: 1 << 4, t_cost: 3, p_cost: 2 })
        )
      end

      if Gem::Version.new(Argon2::VERSION) >= Gem::Version.new('2.3.0')
        it 'updates work factors if they changed via profile option' do
          # Build user with argon2 default work factors (which match the RFC_9106_LOW_MEMORY
          # profile.)
          Devise.argon2_options = {}
          user

          Devise.argon2_options = { profile: :pre_rfc_9106 }
          
          expect{ user.valid_password?(CORRECT_PASSWORD) }.to(
            change{ work_factors(user.encrypted_password) }
              .to(
                {
                  m_cost: 1 << Argon2::Profiles[:pre_rfc_9106][:m_cost],
                  t_cost: Argon2::Profiles[:pre_rfc_9106][:t_cost],
                  p_cost: Argon2::Profiles[:pre_rfc_9106][:p_cost]
                }
              )
          )
        end

        it 'gives precedence to the profile option over explicit configuration of work factors' do
          Devise.argon2_options = {
            m_cost: Argon2::Profiles[:pre_rfc_9106][:m_cost] + 1,
            t_cost: Argon2::Profiles[:pre_rfc_9106][:t_cost] + 1,
            p_cost: Argon2::Profiles[:pre_rfc_9106][:p_cost] + 1
          }
          user # build user

          Devise.argon2_options = {
            profile: :pre_rfc_9106,
            m_cost: Argon2::Profiles[:pre_rfc_9106][:m_cost] + 1,
            t_cost: Argon2::Profiles[:pre_rfc_9106][:t_cost] + 1,
            p_cost: Argon2::Profiles[:pre_rfc_9106][:p_cost] + 1
          }
          
          expect{ user.valid_password?(CORRECT_PASSWORD) }.to(
            change{ work_factors(user.encrypted_password) }
              .to(
                {
                  m_cost: 1 << Argon2::Profiles[:pre_rfc_9106][:m_cost],
                  t_cost: Argon2::Profiles[:pre_rfc_9106][:t_cost],
                  p_cost: Argon2::Profiles[:pre_rfc_9106][:p_cost]
                }
              )
          )
        end
      end
    end

    it 'ignores migrate_from_devise_argon2_v1 if password_salt is not present' do
      Devise.argon2_options.merge!({ migrate_from_devise_argon2_v1: true })
      expect{ user.valid_password?(CORRECT_PASSWORD) }.not_to(change(user, :encrypted_password))
    end

    context 'password exceeds maximum length' do
      it 'returns false for passwords over 4096 bytes' do
        long_password = 'a' * 4097
        expect(user.valid_password?(long_password)).to be false
      end

      it 'accepts passwords at exactly 4096 bytes' do
        max_password = 'a' * 4096
        user.encrypted_password = Argon2::Password.create(max_password)
        expect(user.valid_password?(max_password)).to be true
      end

      it 'short-circuits before calling Argon2 verify for oversized password' do
        expect(::Argon2::Password).not_to receive(:verify_password)
        expect(user.valid_password?('a' * 4097)).to be false
      end

      it 'honours argon2_options[:max_password_bytes] when lower than the default' do
        Devise.argon2_options[:max_password_bytes] = 64
        password_at_ceiling = 'a' * 64
        user.encrypted_password = Argon2::Password.create(password_at_ceiling)
        expect(user.valid_password?(password_at_ceiling)).to be true
        expect(user.valid_password?('a' * 65)).to be false
      ensure
        Devise.argon2_options.delete(:max_password_bytes)
      end
    end

    context 'password is nil' do
      it 'returns false without raising' do
        expect(user.valid_password?(nil)).to be false
      end

      it 'short-circuits before calling Argon2 verify' do
        expect(::Argon2::Password).not_to receive(:verify_password)
        expect(user.valid_password?(nil)).to be false
      end
    end

    context 'password is false' do
      it 'returns false without raising' do
        expect(user.valid_password?(false)).to be false
      end

      it 'short-circuits before calling Argon2 verify' do
        expect(::Argon2::Password).not_to receive(:verify_password)
        expect(user.valid_password?(false)).to be false
      end
    end

    context 'password is a non-String truthy value' do
      it 'returns false for Integer 0 without raising NoMethodError' do
        expect(user.valid_password?(0)).to be false
      end

      it 'returns false for Symbol without raising NoMethodError' do
        expect(user.valid_password?(:foo)).to be false
      end

      it 'returns false for Array without raising NoMethodError' do
        expect(user.valid_password?([])).to be false
      end

      it 'short-circuits before calling Argon2 verify' do
        expect(::Argon2::Password).not_to receive(:verify_password)
        expect(user.valid_password?(0)).to be false
      end
    end
  end

  describe 'password_digest' do
    context 'no pepper' do
      it 'hashes the given password with Argon2' do
        expect(
          Argon2::Password.verify_password(CORRECT_PASSWORD, user.encrypted_password)
        ).to be true
      end
    end

    context 'Devise.pepper is set' do
      before do
        Devise.pepper = 'pepper'
      end

      it 'uses Devise.pepper as secret key for Argon2' do
        expect(
          Argon2::Password.verify_password(CORRECT_PASSWORD, user.encrypted_password, 'pepper')
        ).to be true
      end
    end

    context 'argon2_options[:secret] is set' do
      before do
        Devise.argon2_options[:secret] = 'pepper'
      end

      it 'uses argon2_options[:secret] as secret key for Argon2' do
        expect(
          Argon2::Password.verify_password(CORRECT_PASSWORD, user.encrypted_password, 'pepper')
        ).to be true
      end
    end

    context 'both Devise.pepper and argon2_options[:secret] are set' do
      before do
        Devise.pepper = 'devise pepper'
        Devise.argon2_options[:secret] = 'argon2_options pepper'
      end

      it 'uses argon2_options[:secret] as secret key for Argon2' do
        expect(
          Argon2::Password.verify_password(
            CORRECT_PASSWORD,
            user.encrypted_password,
            'argon2_options pepper'
          )
        ).to be true
      end
    end

    it 'uses work factors given in argon2_options' do
      Devise.argon2_options.merge!({
        m_cost: 4,
        t_cost: 3,
        p_cost: 2
      })

      expect(work_factors(user.encrypted_password)).to eq(
        { m_cost: 1 << 4, t_cost: 3, p_cost: 2 }
      )
    end

    context 'argon2_options[:m_cost] is an absolute value' do
      it 'converts absolute m_cost to correct absolute hash m_cost' do
        Devise.argon2_options.merge!({ m_cost: 65536 })
        user
        expect(work_factors(user.encrypted_password)[:m_cost]).to eq(65536)
      end

      it 'handles m_cost as log2 when value is small' do
        Devise.argon2_options.merge!({ m_cost: 16 })
        user
        expect(work_factors(user.encrypted_password)[:m_cost]).to eq(65536)
      end
    end

    context 'password exceeds maximum length' do
      it 'raises ArgumentError for passwords over 4096 bytes' do
        long_password = 'a' * 4097
        expect { user.send(:password_digest, long_password) }.to raise_error(ArgumentError, /maximum length/)
      end

      it 'accepts passwords at exactly 4096 bytes' do
        max_password = 'a' * 4096
        expect { user.send(:password_digest, max_password) }.not_to raise_error
      end

      it 'raises ArgumentError for nil password' do
        expect { user.send(:password_digest, nil) }.to raise_error(ArgumentError, /cannot be nil/)
      end

      it 'raises ArgumentError for false password' do
        expect { user.send(:password_digest, false) }.to raise_error(ArgumentError, /cannot be nil or falsy/)
      end

      it 'raises ArgumentError for non-String input without bytesize' do
        expect { user.send(:password_digest, 123) }.to raise_error(ArgumentError, /bytesize/)
        expect { user.send(:password_digest, :foo) }.to raise_error(ArgumentError, /bytesize/)
      end

      it 'honours argon2_options[:max_password_bytes]' do
        Devise.argon2_options[:max_password_bytes] = 64
        expect { user.send(:password_digest, 'a' * 65) }.to raise_error(ArgumentError, /maximum length of 64/)
        expect { user.send(:password_digest, 'a' * 64) }.not_to raise_error
      ensure
        Devise.argon2_options.delete(:max_password_bytes)
      end
    end
  end

  describe 'normalize_m_cost' do
    it 'raises ArgumentError for non-numeric input' do
      expect { Devise::Models::Argon2.normalize_m_cost('abc') }.to raise_error(ArgumentError, /must be numeric/)
    end

    it 'returns nil for nil input' do
      expect(Devise::Models::Argon2.normalize_m_cost(nil)).to be_nil
    end

    it 'raises ArgumentError for zero' do
      expect { Devise::Models::Argon2.normalize_m_cost(0) }.to raise_error(ArgumentError, /must be positive/)
    end

    it 'raises ArgumentError for Float zero' do
      expect { Devise::Models::Argon2.normalize_m_cost(0.0) }.to raise_error(ArgumentError, /must be positive/)
    end

    it 'raises ArgumentError for negative values' do
      expect { Devise::Models::Argon2.normalize_m_cost(-1) }.to raise_error(ArgumentError, /must be positive/)
    end

    it 'converts absolute value > 30 to log2' do
      expect(Devise::Models::Argon2.normalize_m_cost(65536)).to eq(16)
    end

    it 'keeps log2 values <= 30 as-is' do
      expect(Devise::Models::Argon2.normalize_m_cost(16)).to eq(16)
    end

    it 'treats value as log2 when log2: true' do
      expect(Devise::Models::Argon2.normalize_m_cost(16, log2: true)).to eq(16)
    end

    it 'converts absolute value via log2 when log2: false' do
      expect(Devise::Models::Argon2.normalize_m_cost(16, log2: false)).to eq(4)
      expect(Devise::Models::Argon2.normalize_m_cost(65536, log2: false)).to eq(16)
    end

    it 'raises ArgumentError when log2 value exceeds 31' do
      expect { Devise::Models::Argon2.normalize_m_cost(32, log2: true) }.to raise_error(ArgumentError, /too large/)
    end

    it 'raises ArgumentError when absolute value converts to log2 > 31' do
      expect { Devise::Models::Argon2.normalize_m_cost(4294967296) }.to raise_error(ArgumentError, /too large/)
    end

    it 'converts float log2 value via rounding' do
      expect(Devise::Models::Argon2.normalize_m_cost(16.5)).to eq(17)
    end

    it 'converts float absolute value via Math.log2' do
      expect(Devise::Models::Argon2.normalize_m_cost(65536.0)).to eq(16)
    end
  end

  describe 'default_work_factors' do
    it 'uses legacy defaults when ARGON2_2_3_PLUS is false' do
      stub_const('Devise::Models::Argon2::ARGON2_2_3_PLUS', false)
      Devise::Models::Argon2.reset_caches!
      legacy = Devise::Models::Argon2.default_work_factors
      expect(legacy).to eq({ t_cost: 2, m_cost: 16, p_cost: 1 })
      Devise::Models::Argon2.reset_caches!
    end

    it 'is thread-safe under concurrent access' do
      Devise::Models::Argon2.reset_caches!
      results = 10.times.map do
        Thread.new { Devise::Models::Argon2.default_work_factors }
      end.map(&:value)
      expect(results.uniq.size).to eq(1)
    end
  end

  describe 'timing attack mitigation' do
    it 'dummy_argon2_verify does not raise' do
      expect(user.send(:dummy_argon2_verify, CORRECT_PASSWORD)).to be false
    end

    it 'processes invalid hash format without error' do
      user.encrypted_password = 'not-a-valid-hash'
      expect(user.valid_password?(CORRECT_PASSWORD)).to be false
    end

    it 'runs dummy verify on a valid Argon2 hash to equalise timing with the legacy branch' do
      expect(user).to receive(:dummy_argon2_verify).with(CORRECT_PASSWORD).and_call_original
      expect(user.valid_password?(CORRECT_PASSWORD)).to be true
    end

    it 'runs dummy verify on a BCrypt hash to equalise timing with the Argon2 branch' do
      bcrypt_hash = BCrypt::Password.create("#{CORRECT_PASSWORD}#{Devise.pepper}", cost: 4)
      user.encrypted_password = bcrypt_hash
      expect(user).to receive(:dummy_argon2_verify).with(CORRECT_PASSWORD).and_call_original
      expect(user.valid_password?(CORRECT_PASSWORD)).to be true
    end

    it 'runs dummy verify on garbage input without raising' do
      user.encrypted_password = 'not-a-real-hash'
      expect(user).to receive(:dummy_argon2_verify).with(CORRECT_PASSWORD).and_call_original
      expect(user.valid_password?(CORRECT_PASSWORD)).to be false
    end
  end

  describe 'BCrypt fallback' do
    context 'allow_bcrypt_fallback is false' do
      before do
        Devise.argon2_options.merge!({ allow_bcrypt_fallback: false })
        bcrypt_hash = BCrypt::Password.create("#{CORRECT_PASSWORD}#{Devise.pepper}", cost: 4)
        user.encrypted_password = bcrypt_hash
      end

      it 'rejects BCrypt hash even with correct password' do
        expect(user.valid_password?(CORRECT_PASSWORD)).to be false
      end

      it 'does not update the hash' do
        expect { user.valid_password?(CORRECT_PASSWORD) }.not_to(change(user, :encrypted_password))
      end
    end

    context 'allow_bcrypt_fallback is true (default)' do
      before do
        Devise.pepper = 'devise pepper'
        bcrypt_hash = BCrypt::Password.create("#{CORRECT_PASSWORD}#{Devise.pepper}", cost: 4)
        user.encrypted_password = bcrypt_hash
      end

      it 'accepts BCrypt hash with correct password' do
        expect(user.valid_password?(CORRECT_PASSWORD)).to be true
      end

      it 'updates hash on correct password' do
        expect { user.valid_password?(CORRECT_PASSWORD) }.to change(user, :encrypted_password)
      end
    end
  end

  describe 'dummy_argon2_verify' do
    it 'rescues errors and returns false' do
      allow(::Argon2::Password).to receive(:verify_password)
        .and_raise(::Argon2::ArgonHashFail.new('decode error'))

      expect(user.send(:dummy_argon2_verify, 'test')).to be false
    end
  end

  describe 'dummy_hash' do
    it 'is memoized across calls' do
      first = user.send(:dummy_hash)
      second = user.send(:dummy_hash)
      expect(first).to eq(second)
      expect(first.object_id).to eq(second.object_id)
    end

    it 'uses configured work factors' do
      dummy = user.send(:dummy_hash)
      expect(dummy).to include("m=#{1 << DEFAULT_M_COST}")
      expect(dummy).to include("t=#{DEFAULT_T_COST}")
      expect(dummy).to include("p=#{DEFAULT_P_COST}")
    end

    it 'falls back to default hash when config is invalid' do
      user # create user with valid config first
      allow(user).to receive(:configured_work_factors).and_raise(ArgumentError.new('invalid config'))
      dummy = user.send(:dummy_hash)
      defaults = Devise::Models::Argon2.default_work_factors
      m_log2 = Devise::Models::Argon2.normalize_m_cost(defaults[:m_cost])
      expected = "$argon2id$v=19$m=#{1 << m_log2},t=#{defaults[:t_cost]},p=#{defaults[:p_cost]}$#{Devise::Models::Argon2::DUMMY_SALT_B64}$dummy"
      expect(dummy).to eq(expected)
    end

    it 'is invalidated after update_hash' do
      user # build user
      first = user.send(:dummy_hash)
      Devise.argon2_options.merge!(m_cost: 4, t_cost: 2)
      user.valid_password?(CORRECT_PASSWORD)
      second = user.send(:dummy_hash)
      expect(first).not_to eq(second)
    end
  end

  describe 'with_argon2_transaction' do
    it 'yields directly when model has no transaction method' do
      allow(user.class).to receive(:respond_to?).with(:transaction).and_return(false)

      result = nil
      user.send(:with_argon2_transaction) { result = :executed }
      expect(result).to eq(:executed)
    end

    it 'uses transaction without requires_new when update_columns is unavailable' do
      allow(user).to receive(:respond_to?).and_call_original
      allow(user).to receive(:respond_to?).with(:update_columns).and_return(false)

      expect(user.class).to receive(:transaction).with(no_args)
      user.send(:with_argon2_transaction) { }
    end

    it 'falls back to yield when Mongoid::Errors::TransactionsNotSupported is raised' do
      unless defined?(::Mongoid::Errors::TransactionsNotSupported)
        stub_const('Mongoid::Errors::TransactionsNotSupported', Class.new(StandardError))
      end

      allow(user.class).to receive(:transaction).and_raise(Mongoid::Errors::TransactionsNotSupported)

      mock_logger = instance_double(Logger)
      allow(user).to receive(:logger).and_return(mock_logger)
      expect(mock_logger).to receive(:warn).with(/does not support transactions/)
      result = nil
      user.send(:with_argon2_transaction) { result = :executed }
      expect(result).to eq(:executed)
    end
  end

  describe 'update_without_callbacks' do
    it 'uses update_columns for ActiveRecord models' do
      user.save!

      expect(user).to receive(:update_columns).with({ encrypted_password: 'new_hash' })
      user.send(:update_without_callbacks, { encrypted_password: 'new_hash' })
    end

    it 'uses Mongoid set() when update_columns is unavailable' do
      user.save!
      allow(user).to receive(:respond_to?).and_call_original
      allow(user).to receive(:respond_to?).with(:update_columns).and_return(false)

      expect(user).to receive(:set).with({ encrypted_password: 'new_hash' })
      user.send(:update_without_callbacks, { encrypted_password: 'new_hash' })
    end

    it 'raises NotImplementedError when no adapter method is available' do
      user.save!
      allow(user).to receive(:respond_to?).and_call_original
      allow(user).to receive(:respond_to?).with(:update_columns).and_return(false)
      allow(user).to receive(:respond_to?).with(:set).and_return(false)

      expect { user.send(:update_without_callbacks, { encrypted_password: 'new_hash' }) }
        .to raise_error(NotImplementedError, /does not implement update_columns or set/)
    end
  end

  describe 'logger' do
    it 'allows setting a custom logger' do
      custom_logger = ::Logger.new(nil)
      Devise::Models::Argon2.logger = custom_logger
      expect(Devise::Models::Argon2.logger).to eq(custom_logger)
    end

    it 'falls back to STDOUT logger when Rails is not available' do
      Devise::Models::Argon2.reset_caches!
      hide_const('Rails')
      expect(Devise::Models::Argon2.logger).to be_a(::Logger)
    end
  end

  describe 'legacy_verify error handling' do
    it 'rescues BCrypt::Errors::InvalidHash gracefully' do
      user.encrypted_password = 'some-non-argon2-string'
      expect(user).to receive(:method).with(:valid_password?).and_raise(BCrypt::Errors::InvalidHash.new('invalid'))
      expect(user.valid_password?(CORRECT_PASSWORD)).to be false
    end

    it 'rescues BCrypt::Errors::InvalidSalt gracefully' do
      user.encrypted_password = 'some-non-argon2-string'
      expect(user).to receive(:method).with(:valid_password?).and_raise(BCrypt::Errors::InvalidSalt.new)
      expect(Devise::Models::Argon2.logger).to receive(:warn).with(/salt\/cost error/)
      expect(user.valid_password?(CORRECT_PASSWORD)).to be false
    end

    it 'rescues BCrypt::Errors::InvalidCost gracefully' do
      user.encrypted_password = 'some-non-argon2-string'
      expect(user).to receive(:method).with(:valid_password?).and_raise(BCrypt::Errors::InvalidCost.new)
      expect(Devise::Models::Argon2.logger).to receive(:warn).with(/salt\/cost error/)
      expect(user.valid_password?(CORRECT_PASSWORD)).to be false
    end

    it 'rescues unexpected errors from BCrypt fallback gracefully' do
      user.encrypted_password = 'some-non-argon2-string'
      expect(user).to receive(:method).with(:valid_password?).and_raise(StandardError.new('unexpected'))
      expect(user.valid_password?(CORRECT_PASSWORD)).to be false
    end

    it 'returns false safely when super_method is nil (broken inclusion chain)' do
      user.encrypted_password = 'some-non-argon2-string'
      method_double = instance_double(Method, super_method: nil)
      allow(user).to receive(:method).with(:valid_password?).and_return(method_double)
      expect(user.valid_password?(CORRECT_PASSWORD)).to be false
    end
  end

  describe 'argon2_options validation' do
    it 'raises on negative t_cost' do
      Devise.argon2_options = { t_cost: -1 }
      expect { User.argon2_hasher }.to raise_error(ArgumentError, /t_cost/)
    end

    it 'raises on non-integer m_cost' do
      Devise.argon2_options = { m_cost: 'abc' }
      expect { User.argon2_hasher }.to raise_error(ArgumentError, /m_cost/)
    end

    it 'raises on m_cost exceeding maximum' do
      Devise.argon2_options = { m_cost: 4294967296 }
      expect { User.argon2_hasher }.to raise_error(ArgumentError, /too large/)
    end

    it 'raises on invalid profile' do
      Devise.argon2_options = { profile: :nonexistent }
      expect { User.argon2_hasher }.to raise_error(ArgumentError, /profile/)
    end

    it 'raises on profile when argon2 is too old' do
      stub_const('Devise::Models::Argon2::ARGON2_2_3_PLUS', false)
      Devise.argon2_options = { profile: :interactive }
      expect { User.argon2_hasher }.to raise_error(ArgumentError, /requires argon2 >= 2.3/)
    end

    it 'raises on profile in compute_work_factors when argon2 is too old' do
      user
      stub_const('Devise::Models::Argon2::ARGON2_2_3_PLUS', false)
      Devise.argon2_options = { profile: :interactive }
      expect { user.send(:compute_work_factors) }.to raise_error(ArgumentError, /requires argon2 >= 2.3/)
    end

    it 'raises on t_cost > 100' do
      Devise.argon2_options = { t_cost: 101 }
      expect { User.argon2_hasher }.to raise_error(ArgumentError, /t_cost/)
    end

    it 'raises on non-String secret' do
      Devise.argon2_options = { secret: 12345 }
      expect { User.argon2_hasher }.to raise_error(ArgumentError, /secret.*String/)
    end

    it 'accepts valid options' do
      Devise.argon2_options = { t_cost: 3, m_cost: 16, p_cost: 2 }
      expect { User.argon2_hasher }.not_to raise_error
    end

    it 'resets validation on cache re-creation' do
      User.argon2_hasher
      Devise.argon2_options = { t_cost: -1 }
      expect { User.argon2_hasher }.to raise_error(ArgumentError, /t_cost/)
    end

    it 'warns when secret exceeds 32 bytes' do
      expect(Devise::Models::Argon2.logger).to receive(:warn).with(/max recommended: 32/)
      Devise.argon2_options = { secret: 'a' * 33 }
      User.argon2_hasher
    end

    it 'warns when p_cost exceeds 16' do
      expect(Devise::Models::Argon2.logger).to receive(:debug).with(/max recommended: 16/)
      Devise.argon2_options = { p_cost: 17 }
      User.validate_argon2_options!
    end

    if Gem::Version.new(Argon2::VERSION) >= Gem::Version.new('2.3.0')
      it 'warns when profile overrides explicit work factors' do
        expect(Devise::Models::Argon2.logger).to receive(:debug).with(/Profile overrides explicit/)
        Devise.argon2_options = {
          profile: :pre_rfc_9106,
          m_cost: 4,
          t_cost: 3,
          p_cost: 2
        }
        User.argon2_hasher
      end
    end
  end

  describe 'argon2_hasher caching' do
    it 'caches the hasher instance' do
      first_hasher = User.argon2_hasher.object_id
      second_hasher = User.argon2_hasher.object_id
      expect(second_hasher).to eq(first_hasher)
    end

    it 'invalidates cache when argon2_options change' do
      first_hasher = User.argon2_hasher.object_id
      Devise.argon2_options[:t_cost] = 2
      new_hasher = User.argon2_hasher.object_id
      expect(new_hasher).not_to eq(first_hasher)
    end

    it 'invalidates cache when pepper changes' do
      Devise.pepper = nil
      first_hasher = User.argon2_hasher.object_id
      Devise.pepper = 'new_pepper'
      new_hasher = User.argon2_hasher.object_id
      expect(new_hasher).not_to eq(first_hasher)
    end

    it 'is thread-safe under concurrent access' do
      hashers = 10.times.map do
        Thread.new { User.argon2_hasher.object_id }
      end.map(&:value)
      expect(hashers.uniq.size).to eq(1)
    end

    it 'does not invalidate cache for non-hasher options' do
      first_hasher = User.argon2_hasher.object_id
      Devise.argon2_options[:allow_bcrypt_fallback] = false
      Devise.argon2_options[:migrate_from_devise_argon2_v1] = true
      same_hasher = User.argon2_hasher.object_id
      expect(same_hasher).to eq(first_hasher)
    end
  end

  describe 'edge cases' do
    context 'encrypted_password is empty string' do
      before { user.encrypted_password = '' }

      it 'returns false without raising' do
        expect(user.valid_password?(CORRECT_PASSWORD)).to be false
      end
    end

    context 'encrypted_password is nil' do
      before { user.encrypted_password = nil }

      it 'returns false without raising' do
        expect { user.valid_password?(CORRECT_PASSWORD) }.not_to raise_error
        expect(user.valid_password?(CORRECT_PASSWORD)).to be false
      end
    end

    context 'encrypted_password is random garbage' do
      before { user.encrypted_password = 'not-a-valid-hash-at-all' }

      it 'falls back to BCrypt and fails gracefully' do
        expect(user.valid_password?(CORRECT_PASSWORD)).to be false
      end
    end

    context 'argon2_options has both profile and explicit work factors' do
      before do
        skip('requires Argon2 >= 2.3.0 for profile support') if Gem::Version.new(Argon2::VERSION) < Gem::Version.new('2.3.0')
        Devise.argon2_options = {
          profile: :pre_rfc_9106,
          m_cost: 99,
          t_cost: 99,
          p_cost: 99
        }
        user
      end

      it 'gives profile precedence' do
        wf = work_factors(user.encrypted_password)
        expect(wf[:t_cost]).to eq(Argon2::Profiles[:pre_rfc_9106][:t_cost])
      end
    end

    context 'concurrent valid_password? calls' do
      it 'does not deadlock or corrupt state' do
        user.save!
        threads = 5.times.map do
          Thread.new { user.valid_password?(CORRECT_PASSWORD) }
        end
        threads.each(&:join)
        expect(user.reload.valid_password?(CORRECT_PASSWORD)).to be true
      end
    end
  end

  describe 'module inclusion order' do
    it 'raises LoadError if DatabaseAuthenticatable is not included first' do
      expect {
        Class.new do
          include Devise::Models::Argon2
        end
      }.to raise_error(LoadError, /must be included after/)
    end

    it 'does not raise when included in a valid User model' do
      expect(User.ancestors).to include(described_class)
    end
  end

  describe 'password reset' do
    NEW_PASSWORD = 'new password'

    shared_examples 'ways of resetting the password' do
      it 'can be done via password_reset' do
        user.reset_password(NEW_PASSWORD, NEW_PASSWORD)
        expect(user.valid_password?(NEW_PASSWORD)).to be true
      end

      it 'can be done via password=' do
        user.password = NEW_PASSWORD
        expect(user.valid_password?(NEW_PASSWORD)).to be true
      end
    end

    context 'encrypted_password is hashed with the current version of devise-argon2' do
      include_examples 'ways of resetting the password'
    end

    context 'encrypted_password is hashed with version 1 of devise-argon2' do
      let(:user) { OldUser.new(password: CORRECT_PASSWORD) }

      before do
        Devise.argon2_options.merge!({ migrate_from_devise_argon2_v1: true })
        user.password_salt = 'devise-argon2 v1 salt'
        user.encrypted_password = ::Argon2::Password.create(
          "#{CORRECT_PASSWORD}#{user.password_salt}#{Devise.pepper}"
        )
      end

      include_examples 'ways of resetting the password'
    end

    context 'v1 user persisted with transaction' do
      let(:user) { OldUser.create!(password: CORRECT_PASSWORD, email: 'test@example.com') }

      before do
        Devise.argon2_options.merge!({ migrate_from_devise_argon2_v1: true })
        v1_hash = ::Argon2::Password.create(
          "#{CORRECT_PASSWORD}v1 salt#{Devise.pepper}"
        )
        user.send(:update_without_callbacks, password_salt: 'v1 salt', encrypted_password: v1_hash)
      end

      it 'atomically updates password_salt and encrypted_password' do
        user.reset_password(NEW_PASSWORD, NEW_PASSWORD)
        user.reload
        expect(user.password_salt).to be_nil
        expect(user.valid_password?(NEW_PASSWORD)).to be true
      end

      it 'does not corrupt state on failure' do
        original_salt = user.password_salt
        allow(user).to receive(:password_digest).and_raise(StandardError)

        expect { user.reset_password(NEW_PASSWORD, NEW_PASSWORD) }
          .to raise_error(StandardError)
        user.reload
        expect(user.password_salt).to eq(original_salt)
      end

      it 'wraps password= in transaction for persisted v1 user' do
        user.password = NEW_PASSWORD
        user.save!
        user.reload
        expect(user.password_salt).to be_nil
        expect(user.valid_password?(NEW_PASSWORD)).to be true
      end

      it 'rolls back password= on failure for persisted v1 user' do
        original_salt = user.password_salt
        original_hash = user.encrypted_password
        allow(user).to receive(:password_digest).and_raise(StandardError)

        expect { user.password = NEW_PASSWORD }.to raise_error(StandardError)
        user.reload
        expect(user.password_salt).to eq(original_salt)
        expect(user.encrypted_password).to eq(original_hash)
      end
    end
  end

  describe 'stored_work_factors' do
    it 'returns nil when HashFormat parsing raises ArgonHashFail' do
      user.encrypted_password = '$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$dGhpcyBpcyBhIHRlc3Q'
      allow(::Argon2::HashFormat).to receive(:new).and_raise(::Argon2::ArgonHashFail.new('parse error'))
      expect(user.send(:stored_work_factors)).to be_nil
    end
  end

  describe 'configured_work_factors' do
    it 'is memoized across calls' do
      user
      first = user.send(:configured_work_factors).object_id
      second = user.send(:configured_work_factors).object_id
      expect(first).to eq(second)
    end

    it 'is invalidated after update_hash' do
      user # build with default config
      first = user.send(:configured_work_factors).object_id
      Devise.argon2_options.merge!(m_cost: 4, t_cost: 2)
      user.valid_password?(CORRECT_PASSWORD)
      second = user.send(:configured_work_factors).object_id
      expect(first).not_to eq(second)
    end
  end

  describe 'cache invalidation on password=' do
    it 'invalidates stored_work_factors when password is set directly' do
      user # build with m_cost: 3
      original_stored = user.send(:stored_work_factors)

      Devise.argon2_options.merge!(m_cost: 4)
      user.password = CORRECT_PASSWORD

      expect(user.send(:stored_work_factors)).not_to eq(original_stored)
    end

    it 'outdated_work_factors? returns true after password= with changed config' do
      user # build with m_cost: 3, t_cost: 1, p_cost: 1
      old_stored = user.send(:stored_work_factors)

      Devise.argon2_options.merge!(m_cost: 4, t_cost: 2)
      user.password = CORRECT_PASSWORD

      expect(user.send(:stored_work_factors)).not_to eq(old_stored)
    end
  end

  describe 'outdated_work_factors?' do
    it 'returns true when stored_work_factors is nil' do
      user
      allow(user).to receive(:stored_work_factors).and_return(nil)
      expect(user.send(:outdated_work_factors?)).to be true
    end
  end
end
