# A seedless inject or reduce with a block takes its first element from the
# walk itself: a receiver that yields nothing answers nil, an empty Range
# included (not its begin), a beginless Range raises each's TypeError, and a
# receiver's each runs once.
n = 0
p (5..n).inject { |a, x| a + x }
p (5...5).reduce { |a, x| a + x }
p (3..1).inject { |a, x| a * x }
p (5..n).inject(1) { |a, x| a + x }
p (1..4).inject { |a, x| a + x }
p (1..1).reduce { |a, x| a * x }
p ("c".."a").inject { |a, x| a + x }
p ("a".."c").reduce { |a, x| a + x }
r = (..n)
begin
  r.inject { |a, x| a + x }
rescue TypeError => e
  p e.class
end

# a Range held boxed
b = ARGV.size > 9 ? [1] : (4..1)
p b.inject { |a, x| a * x }

class Walk
  include Enumerable
  def initialize(xs) = @xs = xs
  def each
    puts "each"
    @xs.each { |x| yield x }
  end
end
w = ARGV.size > 9 ? [1] : Walk.new([2, 3, 4])
p w.inject { |a, x| a * x }
p Walk.new([]).reduce { |a, x| a + x }
