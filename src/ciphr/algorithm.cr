require "./digest/*"

module Ciphr
  # Hash algorithms with a built-in pure Crystal implementation.
  enum Algorithm
    MD5
    SHA1
    SHA256
    SHA384
    SHA512

    # Returns a new digest instance for this algorithm.
    def new_digest : Digest::Base
      case self
      in MD5    then Digest::MD5.new
      in SHA1   then Digest::SHA1.new
      in SHA256 then Digest::SHA256.new
      in SHA384 then Digest::SHA384.new
      in SHA512 then Digest::SHA512.new
      end
    end
  end
end
