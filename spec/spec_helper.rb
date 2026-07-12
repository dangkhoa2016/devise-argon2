ORM = ENV.fetch('ORM', 'active_record')

if ENV['COVERAGE']
  require 'simplecov'
  SimpleCov.start do
    add_filter '/spec/'
    add_filter '/spec/rails_app/'
    minimum_coverage 90
    minimum_coverage_by_file 80
  end
end

require 'bundler/setup'

require 'rails_app/config/environment'
require "orm/#{ORM}"

RSpec.configure do |config|
end
