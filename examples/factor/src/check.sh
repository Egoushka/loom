# Accepts an answer only if both factors are above 1 and multiply to the input.
read -r a _ b < .loom/managed/candidate.txt || true
n=$(cat .loom/managed/input.txt)
[ "$a" -gt 1 ] && [ "$b" -gt 1 ] && [ $((a * b)) -eq "$n" ]
