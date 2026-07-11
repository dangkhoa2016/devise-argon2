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

      if Argon2::VERSION >= '2.3.0'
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

        it 'gives precendence to the profile option over explicit configuration of work factors' do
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
    it 'uses Mongoid set() when model responds to set' do
      user.save!
      allow(user).to receive(:respond_to?).with(:set).and_return(true)

      expect(user).to receive(:set).with({ encrypted_password: 'new_hash' })
      user.send(:update_without_callbacks, { encrypted_password: 'new_hash' })
    end
  end

  describe 'logger' do
    it 'allows setting a custom logger' do
      custom_logger = ::Logger.new(nil)
      Devise::Models::Argon2.logger = custom_logger
      expect(Devise::Models::Argon2.logger).to eq(custom_logger)
    end

    it 'falls back to STDOUT logger when Rails is not available' do
      Devise::Models::Argon2.instance_variable_set(:@logger, nil)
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
end
