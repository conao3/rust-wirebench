/-
IPv4 subnet membership.

Models `SubnetIp::contains` (`crates/wirebench/src/fabric.rs`):

    let mask = if prefix_len == 0 { 0 } else { !0u32 << (32 - prefix_len.min(32)) };
    (ip & mask) == (other & mask)

The fabric uses it to pick the cable whose L2 segment owns an ARP target.
-/
import Std.Tactic.BVDecide

namespace Wirebench.Subnet

/-- Network mask for a prefix length, widened to 32 bits so it can drive the shift. -/
def mask (prefixLen : BitVec 32) : BitVec 32 :=
  if prefixLen = 0#32 then 0#32 else (~~~0#32) <<< (32#32 - prefixLen)

/-- `SubnetIp { ip, prefix_len }.contains(other)`. -/
def contains (ip prefixLen other : BitVec 32) : Prop :=
  ip &&& mask prefixLen = other &&& mask prefixLen

/-- A subnet contains its own address. -/
theorem contains_self (ip prefixLen : BitVec 32) : contains ip prefixLen ip := by
  unfold contains
  rfl

/-- `/0` contains every address. -/
theorem prefix_zero_contains_all (ip other : BitVec 32) : contains ip 0#32 other := by
  unfold contains mask
  bv_decide

/-- `/32` contains exactly its own address. -/
theorem prefix_32_is_equality (ip other : BitVec 32) :
    contains ip 32#32 other ↔ ip = other := by
  unfold contains mask
  constructor <;> intro h <;> bv_decide

/-- Membership is symmetric in the two addresses. -/
theorem contains_symm (ip prefixLen other : BitVec 32)
    (h : contains ip prefixLen other) : contains other prefixLen ip := by
  unfold contains at *
  exact h.symm

/-- Membership is transitive, so each prefix length partitions the address space. -/
theorem contains_trans (a b c prefixLen : BitVec 32)
    (hab : contains a prefixLen b) (hbc : contains b prefixLen c) : contains a prefixLen c := by
  unfold contains at *
  exact hab.trans hbc

/-- A longer prefix is a subset of every shorter one: `/24` membership implies `/16`. -/
theorem shorter_prefix_contains_more (ip other long short : BitVec 32)
    (hlong : long ≤ 32#32) (hle : short ≤ long)
    (h : contains ip long other) : contains ip short other := by
  unfold contains mask at *
  bv_decide

/-- The mask has no host bits set below a network bit: it is a contiguous run of ones. -/
theorem mask_is_contiguous (prefixLen : BitVec 32) (h : prefixLen ≤ 32#32) :
    (~~~(mask prefixLen)) &&& ((~~~(mask prefixLen)) + 1#32) = 0#32 := by
  unfold mask
  bv_decide

end Wirebench.Subnet
