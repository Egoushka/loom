# Slow and thorough: tries every number up to the square root.
n=$(cat .loom/managed/input.txt)
i=2
while [ $((i * i)) -le "$n" ]; do
  if [ $((n % i)) -eq 0 ]; then echo "$i x $((n / i))"; exit; fi
  i=$((i + 1))
done
echo "prime" >&2
exit 1
