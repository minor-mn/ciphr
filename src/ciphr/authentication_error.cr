module Ciphr
  # Raised when encrypted data fails authentication: it was modified,
  # truncated, or the key, nonce or associated data is wrong.
  class AuthenticationError < Exception
  end
end
