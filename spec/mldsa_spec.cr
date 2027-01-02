require "./spec_helper"

private SEED = Bytes.new(32, &.to_u8)

# The hints of a signature: the positions, then where those of each row end.
private def hints(signature : Bytes, omega : Int32, rows : Int32) : Bytes
  signature[signature.size - omega - rows, omega + rows]
end

{% for set in [
                {44, 4, 80, 1312, 2420,
                 "9f107644c1084526af3bc8098680b05499a2325a644e388fb4f970e058d19d46",
                 "4d9736a262364bfe30a6d3d94dc5761f3f60316fafedd7c78156c3641f7a662a",
                 "372bd100e08f7d239090762bfc5c5c7f79efa20261c2470d56b2df9c51038126"},
                {65, 6, 55, 1952, 3309,
                 "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
                 "1494cfed0b3c18c0b8534b86460e06cec9ae1b8f0ced906dc8b140241a1ac738",
                 "ff2db428afed1b80230e4c1314bbbcf32dbaff1129c696c3a3ab2b54f31114f3"},
                {87, 8, 75, 2592, 4627,
                 "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd",
                 "8f03e353d5c3d3d1f8d7348a1c56008fba78a7b73c10b95a583d53b27a863cb2",
                 "4a54e9c8f01b39836e1c6bc3efb6dd91b13205bb3f9aebfded0901f1fa27ac5d"},
              ] %}
  {% number = set[0] %}
  {% rows = set[1] %}
  {% omega = set[2] %}

  describe Ciphr::MLDSA{{ number }} do
    # Computed with OpenSSL 3.6: the key of the seed 00 to 1f, and its
    # signatures of "hello" without randomness.
    it "matches OpenSSL" do
      key = Ciphr::MLDSA{{ number }}::PrivateKey.new(SEED)
      public_key = key.public_key.to_slice
      public_key.size.should eq({{ set[3] }})
      public_key.size.should eq(Ciphr::MLDSA{{ number }}::PUBLIC_KEY_SIZE)
      Ciphr::Digest::SHA256.hexdigest(public_key).should eq({{ set[5] }})

      signature = key.sign("hello", deterministic: true)
      signature.size.should eq({{ set[4] }})
      signature.size.should eq(Ciphr::MLDSA{{ number }}::SIGNATURE_SIZE)
      Ciphr::Digest::SHA256.hexdigest(signature).should eq({{ set[6] }})
      Ciphr::Digest::SHA256.hexdigest(key.sign("hello".to_slice, "ctx".to_slice, deterministic: true)).should eq({{ set[7] }})
    end

    it "signs with generated keys" do
      other = Ciphr::MLDSA{{ number }}::PrivateKey.new(SEED).public_key
      3.times do |i|
        key = Ciphr::MLDSA{{ number }}::PrivateKey.generate
        public_key = Ciphr::MLDSA{{ number }}::PublicKey.new(key.public_key.to_slice)
        message = "message #{i}" * (i * 100)
        signature = key.sign(message)
        public_key.verify(message, signature).should be_true
        public_key.verify(message + "x", signature).should be_false
        other.verify(message, signature).should be_false
        # With randomness, unless asked
        key.sign(message).should_not eq(signature)
        key.sign(message, deterministic: true).should eq(key.sign(message, deterministic: true))
      end
    end

    it "signs for a context" do
      key = Ciphr::MLDSA{{ number }}::PrivateKey.new(SEED)
      signature = key.sign("message", "one")
      key.public_key.verify("message", signature, "one").should be_true
      key.public_key.verify("message", signature, "two").should be_false
      key.public_key.verify("message", signature).should be_false
      key.public_key.verify("message", key.sign("message"), "one").should be_false

      longest = "c" * 255
      key.public_key.verify("message", key.sign("message", longest), longest).should be_true
      expect_raises(ArgumentError, "255") { key.sign("message", longest + "c") }
      expect_raises(ArgumentError, "255") { key.public_key.verify("message", signature, longest + "c") }
    end

    it "rejects every signature with a changed bit" do
      key = Ciphr::MLDSA{{ number }}::PrivateKey.new(SEED)
      signature = key.sign("message", deterministic: true)
      random = Random.new({{ number }})
      300.times do
        changed = signature.dup
        changed[random.rand(changed.size)] ^= 1_u8 << random.rand(8)
        key.public_key.verify("message", changed).should be_false
      end
      key.public_key.verify("message", signature).should be_true
    end

    it "rejects malformed signatures" do
      key = Ciphr::MLDSA{{ number }}::PrivateKey.new(SEED)
      public_key = key.public_key
      signature = key.sign("message", deterministic: true)
      [0, 1, signature.size - 1, signature.size + 1].each do |size|
        public_key.verify("message", Bytes.new(size, 1_u8)).should be_false
      end
      public_key.verify("message", Bytes.new(signature.size)).should be_false
      public_key.verify("message", Bytes.new(signature.size, 0xff_u8)).should be_false

      # More hints than there may be
      changed = signature.dup
      hints(changed, {{ omega }}, {{ rows }})[{{ omega }}] = {{ omega }}_u8 + 1
      public_key.verify("message", changed).should be_false

      # Hints of a row that do not end after those of the row before
      changed = signature.dup
      ends = hints(changed, {{ omega }}, {{ rows }})[{{ omega }}, {{ rows }}]
      ends[{{ rows }} - 1] = 0_u8 if ends[{{ rows }} - 2] > 0
      public_key.verify("message", changed).should be_false

      # Positions that are not in their order: there is one encoding only
      changed = signature.dup
      positions = hints(changed, {{ omega }}, {{ rows }})
      row = (0...{{ rows }}).find! { |index| positions[{{ omega }} + index] - (index == 0 ? 0 : positions[{{ omega }} + index - 1]) >= 2 }
      first = row == 0 ? 0 : positions[{{ omega }} + row - 1].to_i
      positions[first], positions[first + 1] = positions[first + 1], positions[first]
      public_key.verify("message", changed).should be_false
      changed = signature.dup
      positions = hints(changed, {{ omega }}, {{ rows }})
      positions[first + 1] = positions[first]
      public_key.verify("message", changed).should be_false

      # Something after the last hint
      changed = signature.dup
      positions = hints(changed, {{ omega }}, {{ rows }})
      count = positions[{{ omega }} + {{ rows }} - 1].to_i
      if count < {{ omega }}
        positions[{{ omega }} - 1] = 1_u8
        public_key.verify("message", changed).should be_false
      end
    end

    it "loads and stores keys" do
      key = Ciphr::MLDSA{{ number }}::PrivateKey.generate
      key.to_slice.size.should eq(32)
      again = Ciphr::MLDSA{{ number }}::PrivateKey.new(key.to_slice)
      again.public_key.should eq(key.public_key)
      again.public_key.verify("message", key.sign("message")).should be_true
      key.inspect.should_not contain(key.to_slice.hexstring[0, 8])

      [0, 31, 33, 64].each do |size|
        expect_raises(ArgumentError, "32 bytes") { Ciphr::MLDSA{{ number }}::PrivateKey.new(Bytes.new(size)) }
      end
      [0, {{ set[3] }} - 1, {{ set[3] }} + 1].each do |size|
        expect_raises(Ciphr::MLDSA::InvalidPublicKey, "{{ set[3] }} bytes") { Ciphr::MLDSA{{ number }}::PublicKey.new(Bytes.new(size)) }
      end
    end
  end
{% end %}

describe Ciphr::MLDSA do
  it "does not take the key of another set" do
    key = Ciphr::MLDSA44::PrivateKey.new(SEED)
    expect_raises(Ciphr::MLDSA::InvalidPublicKey) { Ciphr::MLDSA65::PublicKey.new(key.public_key.to_slice) }
    # The same seed is another key in each set.
    Ciphr::MLDSA65::PrivateKey.new(SEED).public_key.to_slice[0, 32].should_not eq(key.public_key.to_slice[0, 32])
  end

  it "transforms polynomials and back" do
    random = Random.new(1)
    a = Ciphr::MLDSA::Polynomial::Element.new(256) { random.rand(Ciphr::MLDSA::Q) }
    b = Ciphr::MLDSA::Polynomial::Element.new(256) { random.rand(Ciphr::MLDSA::Q) }
    Ciphr::MLDSA::Polynomial.inverse_ntt!(Ciphr::MLDSA::Polynomial.ntt(a)).should eq(a)

    # The product of the transforms is that of the polynomials modulo
    # x^256 + 1.
    product = Ciphr::MLDSA::Polynomial.inverse_ntt!(
      Ciphr::MLDSA::Polynomial.multiply(Ciphr::MLDSA::Polynomial.ntt(a), Ciphr::MLDSA::Polynomial.ntt(b)))
    expected = Array.new(256, 0_u64)
    q = Ciphr::MLDSA::Q.to_u64
    256.times do |i|
      256.times do |j|
        term = a[i].to_u64 * b[j] % q
        index = (i + j) % 256
        expected[index] = (expected[index] + (i + j < 256 ? term : q - term)) % q
      end
    end
    product.to_a.map(&.to_u64).should eq(expected)
  end

  it "splits coefficients as FIPS 204 defines it" do
    q = Ciphr::MLDSA::Q.to_i32
    random = Random.new(2)
    values = [0, 1, q - 1, q - 2, (q - 1) // 2, (q + 1) // 2] + Array.new(20_000) { random.rand(q) }
    {(q - 1) // 32, (q - 1) // 88}.each do |gamma2|
      # Around each step, too
      edges = (0..(q - 1) // (2 * gamma2)).flat_map { |step| [step * 2 * gamma2 + gamma2 - 1, step * 2 * gamma2 + gamma2, step * 2 * gamma2 + gamma2 + 1] }
      (values + edges.select { |value| value < q }).each do |value|
        lower = value % (2 * gamma2)
        lower -= 2 * gamma2 if lower > gamma2
        upper = value - lower == q - 1 ? 0 : (value - lower) // (2 * gamma2)
        lower -= 1 if value - lower == q - 1
        Ciphr::MLDSA::Polynomial.decompose(value.to_u32, gamma2).should eq({upper, lower})
      end
    end
    values.each do |value|
      lower = value % 8192
      lower -= 8192 if lower > 4096
      Ciphr::MLDSA::Polynomial.power2round(value.to_u32).should eq({((value - lower) // 8192).to_u32, lower})
    end
  end
end
