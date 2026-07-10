ENV['RAILS_ENV'] = 'test'

# Load the Rails application.
require_relative "application"

# Initialize the Rails application.
Rails.application.initialize!

# Ensure Devise mappings are registered before route helpers
Rails.application.routes_reloader.reload!
