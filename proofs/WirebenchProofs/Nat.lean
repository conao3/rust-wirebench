/-
`NatTable` ephemeral port allocation and the ICMP quote bound.

Models the cursor step in `allocate_port` (`crates/wirebench/src/nat.rs`):

    inner.next_port = if inner.next_port >= inner.port_max { inner.port_min }
                      else { inner.next_port + 1 };

and the quote length in `build_icmp_frag_needed` (`crates/wirebench/src/packet.rs`):

    let quote_len = total_len.min(ihl + 8);
-/

namespace Wirebench.Nat

/-- One step of the round-robin port cursor. -/
def nextPort (portMin portMax next : Nat) : Nat :=
  if next ≥ portMax then portMin else next + 1

/-- The cursor never leaves the configured range. -/
theorem nextPort_in_range (portMin portMax next : Nat)
    (hrange : portMin ≤ portMax) (hlo : portMin ≤ next) (hhi : next ≤ portMax) :
    portMin ≤ nextPort portMin portMax next ∧ nextPort portMin portMax next ≤ portMax := by
  unfold nextPort
  split <;> omega

/-- `next_port + 1` cannot overflow `u16`: the increment only runs below `port_max`. -/
theorem nextPort_fits_u16 (portMin portMax next : Nat)
    (hmax : portMax ≤ 65535) (hmin : portMin ≤ portMax) :
    nextPort portMin portMax next ≤ 65535 := by
  unfold nextPort
  split <;> omega

/-- The cursor advances to a different port whenever the range holds more than one. -/
theorem nextPort_moves (portMin portMax next : Nat)
    (hrange : portMin < portMax) (hhi : next ≤ portMax) :
    nextPort portMin portMax next ≠ next := by
  unfold nextPort
  split <;> omega

/-- Offset of the cursor from `portMin`, the position inside the `span`-sized ring. -/
def offset (portMin next : Nat) : Nat := next - portMin

/-- One step moves the cursor one position around a ring of `span = max - min + 1` ports. -/
theorem nextPort_is_ring_successor (portMin portMax next : Nat)
    (hlo : portMin ≤ next) (hhi : next ≤ portMax) :
    offset portMin (nextPort portMin portMax next)
      = (offset portMin next + 1) % (portMax - portMin + 1) := by
  unfold nextPort offset
  split
  next =>
    have h : next = portMax := by omega
    subst h
    simp [Nat.mod_self]
  next =>
    rw [Nat.mod_eq_of_lt (by omega)]
    omega

/-- The ICMP error quotes at most the original datagram, so slicing `orig_ip[..quote_len]`
stays in bounds, and the synthesized frame never exceeds the 576-byte minimum reassembly size. -/
theorem quote_len_bounds (totalLen ihl : Nat) (hihl : ihl ≤ 60) (hlen : ihl ≤ totalLen) :
    min totalLen (ihl + 8) ≤ totalLen ∧ ihl ≤ min totalLen (ihl + 8)
      ∧ 14 + 20 + 8 + min totalLen (ihl + 8) ≤ 576 := by
  omega

end Wirebench.Nat
