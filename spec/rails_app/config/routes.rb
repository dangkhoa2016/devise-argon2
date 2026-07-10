Rails.application.routes.draw do
  devise_for :users
  devise_for :old_users
end
