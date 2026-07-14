require_relative "lib/devise-argon2/version"

Gem::Specification.new do |gem|
  gem.name = "devise-argon2"
  gem.version = Devise::Argon2::VERSION
  gem.authors = ["Tamas Erdos", "Moritz Höppner", "Đăng Khoa"]
  gem.email = ["tamas at tamaserdos com", "", "i.am@dangkhoa.dev"]
  gem.description = %q{Enables Devise to hash passwords with Argon2id}
  gem.summary = %q{Enables Devise to hash passwords with Argon2id}
  gem.license = 'MIT'
  gem.homepage = "https://github.com/dangkhoa2016/devise-argon2"

  gem.files = Dir['lib/**/*', 'LICENSE*', 'README*', 'CHANGELOG*']
  gem.require_paths = ["lib"]
  gem.required_ruby_version = '>= 3.1'
  gem.metadata = {
    'source_code_uri'       => 'https://github.com/dangkhoa2016/devise-argon2',
    'changelog_uri'         => 'https://github.com/dangkhoa2016/devise-argon2/blob/main/CHANGELOG.md',
    'rubygems_mfa_required' => 'true'
  }

  gem.add_dependency 'devise', '>= 4.0'
  gem.add_dependency 'argon2', '~> 2.1'
end
