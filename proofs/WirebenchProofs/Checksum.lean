/-
RFC 1071 Internet checksum and RFC 1624 incremental update.

Models `internet_checksum` (`crates/wirebench/src/packet.rs`) and `incremental_checksum_u16`
(`crates/wirebench/src/nat.rs`). Both accumulate 16-bit words in a `u32` and fold the carries
back with `while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }`. Every sum below is
under `2^18`, so two folding rounds reach the loop's fixed point.
-/
import Std.Tactic.BVDecide

namespace Wirebench.Checksum

/-- One round of end-around carry folding. -/
def foldOnce (sum : BitVec 32) : BitVec 32 :=
  (sum &&& 0xffff#32) + (sum >>> 16)

/-- The fold loop for sums below `2^18`. -/
def fold (sum : BitVec 32) : BitVec 32 :=
  foldOnce (foldOnce sum)

/-- `!(sum as u16)` widened back to 32 bits. -/
def complement (folded : BitVec 32) : BitVec 32 :=
  (~~~folded) &&& 0xffff#32

/-- Two rounds are enough: the fold loop has terminated for every sum of up to four words. -/
theorem fold_terminates (sum : BitVec 32) (h : sum ≤ 0x3fffc#32) :
    fold sum >>> 16 = 0#32 := by
  unfold fold foldOnce
  bv_decide

/-- A receiver that sums two data words and their checksum sees all ones (RFC 1071). -/
theorem checksum_verifies_two_words (a b : BitVec 32)
    (ha : a ≤ 0xffff#32) (hb : b ≤ 0xffff#32) :
    fold (a + b + complement (fold (a + b))) = 0xffff#32 := by
  unfold fold foldOnce complement
  bv_decide

/-- The same for three data words. -/
theorem checksum_verifies_three_words (a b c : BitVec 32)
    (ha : a ≤ 0xffff#32) (hb : b ≤ 0xffff#32) (hc : c ≤ 0xffff#32) :
    fold (a + b + c + complement (fold (a + b + c))) = 0xffff#32 := by
  unfold fold foldOnce complement
  bv_decide

/-- `internet_checksum(data ++ checksum) == 0`, the property the Rust tests assert. -/
theorem checksum_of_verified_data_is_zero (a b : BitVec 32)
    (ha : a ≤ 0xffff#32) (hb : b ≤ 0xffff#32) :
    complement (fold (a + b + complement (fold (a + b)))) = 0#32 := by
  unfold fold foldOnce complement
  bv_decide

/-- `incremental_checksum_u16`: `HC' = ~(~HC + ~m + m')` (RFC 1624, equation 3). -/
def incremental (oldCheck oldWord newWord : BitVec 32) : BitVec 32 :=
  complement (fold (complement oldCheck + complement oldWord + newWord))

/--
Replacing word `m` by `m'` under a checksum that covered `rest + m` yields a checksum a
receiver accepts for `rest + m'`. This is what keeps TCP, UDP, and ICMP checksums valid when
`NatTable` rewrites an address half or a port.

The words covered before and after the rewrite must not all be zero (`hold`, `hnew`). Every
checksum `NatTable` updates covers a nonzero word that the rewrite leaves alone: the TCP and
UDP pseudo-headers carry the protocol number, and an outbound ICMP Echo Request carries type 8.
-/
theorem incremental_update_verifies (rest m m' : BitVec 32)
    (hr : rest ≤ 0xffff#32) (hm : m ≤ 0xffff#32) (hm' : m' ≤ 0xffff#32)
    (hold : rest + m ≠ 0#32) (hnew : rest + m' ≠ 0#32) :
    fold (rest + m' + incremental (complement (fold (rest + m))) m m') = 0xffff#32 := by
  unfold incremental fold foldOnce complement
  bv_decide

/--
The excluded case is real: when the rewritten words are all zero the update returns `0`, and
a receiver then folds to `0` instead of `0xffff` (the positive-zero corner of RFC 1624,
section 3).
-/
theorem incremental_update_all_zero_words :
    fold (0#32 + 0#32 + incremental (complement (fold (0#32 + 0x8000#32))) 0x8000#32 0#32)
      = 0#32 := by
  decide

/-- The ICMP identifier update in `rewrite_ipv4_nat`: a zero result is stored as `0xffff`. -/
def incrementalNonzero (oldCheck oldWord newWord : BitVec 32) : BitVec 32 :=
  if incremental oldCheck oldWord newWord = 0#32 then 0xffff#32
  else incremental oldCheck oldWord newWord

/--
Storing negative zero closes that corner: the receiver accepts the result for every rewritten
word, including an Echo Reply whose restored identifier, sequence number, and payload are all
zero.
-/
theorem incremental_nonzero_update_verifies (rest m m' : BitVec 32)
    (hr : rest ≤ 0xffff#32) (hm : m ≤ 0xffff#32) (hm' : m' ≤ 0xffff#32)
    (hold : rest + m ≠ 0#32) :
    fold (rest + m' + incrementalNonzero (complement (fold (rest + m))) m m') = 0xffff#32 := by
  unfold incrementalNonzero incremental fold foldOnce complement
  bv_decide

/-- The incremental result always fits the 16-bit checksum field. -/
theorem incremental_fits_u16 (c m m' : BitVec 32) :
    incremental c m m' ≤ 0xffff#32 := by
  unfold incremental complement
  bv_decide

end Wirebench.Checksum
