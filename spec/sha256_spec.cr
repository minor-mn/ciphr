require "./spec_helper"
require "digest/sha256"

# Never uses the CPU's SHA-256 instructions.
private class SoftwareSHA256 < Ciphr::Digest::SHA256
  private def hardware? : Bool
    false
  end
end

# The other digest specs only cover the implementation that this CPU selects.
describe Ciphr::Digest::SHA256 do
  it "has the same result with and without CPU instructions" do
    random = Random.new(1)
    (0..300).each do |size|
      data = random.random_bytes(size)
      split = random.rand(size + 1)
      expected = ::Digest::SHA256.digest(data)

      {Ciphr::Digest::SHA256.new, SoftwareSHA256.new}.each do |digest|
        digest.update(data[0, split]).update(data[split..]).final.should eq(expected)
      end
    end
  end
end
