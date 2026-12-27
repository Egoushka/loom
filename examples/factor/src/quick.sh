# Quick and often wrong: only tries small primes, and says "1 x N" when none fits.
n=$(cat .loom/managed/input.txt)
for p in 2 3 5 7 11 13 17 19 23 29 31; do
  if [ $((n % p)) -eq 0 ] && [ "$n" -ne "$p" ]; then echo "$p x $((n / p))"; exit; fi
done
echo "1 x $n"
