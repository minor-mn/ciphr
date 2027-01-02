require "./complete_point"

module Ciphr::P384
  # Multiples of the base point G, to multiply it by secret scalars faster than
  # with `CompletePoint#*`, and in constant time like there.
  #
  # :nodoc:
  class BaseTable
    # Computed on first use, which takes a few milliseconds.
    def self.instance : BaseTable
      @@instance ||= new
    end

    @@instance : BaseTable?

    # j * 16^i * G at index 16 * i + j, for the 96 digits i of a scalar.
    @points : Slice(CompletePoint)

    def initialize
      point = CompletePoint.infinity
      base = CompletePoint.new(G.x, G.y, G.z)

      @points = Slice(CompletePoint).new(96 * 16, point)
      96.times do |i|
        point = CompletePoint.infinity
        16.times do |j|
          @points[16 * i + j] = point
          point += base
        end
        base = point
      end
    end

    # Returns the affine coordinates of *scalar* * G as plain integers. The
    # *scalar* must not be a multiple of the order of G.
    def multiply(scalar : Limbs) : {Limbs, Limbs}
      point = CompletePoint.infinity
      96.times do |i|
        point += CompletePoint.lookup(@points[16 * i, 16], CompletePoint.digit(scalar, i))
      end
      point.affine
    end
  end
end
