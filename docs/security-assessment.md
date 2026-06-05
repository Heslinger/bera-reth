# Bera-Reth Web3 Security Assessment

**Scope**: bera-reth execution client (Rust, reth v1.11.4 base)  
**Date**: 2026-06-05  
**Methodology**: Adversarial code review — system model construction, invariant analysis, and concrete exploit tracing

---

## Phase 1 — System & Invariant Mastery

### Actor Lifecycle

| Actor | Trust Level | Reach |
|---|---|---|
| Consensus client (BeaconKit) | Trusted (JWT-authenticated) | Engine API (`newPayloadV4P11`, `forkchoiceUpdatedV3P11`, `getPayloadV4P11`) |
| P2P peers | Untrusted | Block/header import via `validate_block_pre_execution` → `validate_block_post_execution` |
| Transaction submitters | Untrusted | Mempool; pool validator rejects type-0x7E (PoL) transactions |
| SYSTEM_ADDRESS (`0xff…fe`) | Protocol-only | PoL system call inside `apply_pre_execution_changes` |

### Value Flow

```
Block N-1 proposer →  prev_proposer_pubkey in header N
                                 ↓
apply_pre_execution_changes  →  transact_system_call(SYSTEM_ADDRESS, pol_distributor, distributeFor(pubkey))
                                 ↓
pol_distributor contract  →  on-chain reward distribution logic
                                 ↓
Receipt[0] with PoL logs  →  committed to state before user txs execute
```

Fees from user transactions flow through standard EIP-1559 mechanics with a minimum base fee enforced by Prague1 (1 gwei) and Prague2 (0 gwei).

### Core Invariants

1. **Post-Prague1**: Every block's first transaction MUST be a PoL tx from SYSTEM_ADDRESS with the exact deterministic hash `keccak256(EIP-2718(PoLTx{chain_id, SYSTEM_ADDRESS, pol_contract, block_number-1, ...}))`.
2. **Post-Prague1**: `prev_proposer_pubkey` MUST be present in the block header and absent before Prague1.
3. **Post-Prague3 (until Prague4)**: No ERC-20 `Transfer` events where `from` ∈ `blocked_addresses` unless `to` == `rescue_address`; no Transfer events where `from` or `to` == `bex_vault_address`; no `InternalBalanceChanged` events from `bex_vault_address`.
4. **PoL gas**: PoL execution cost is forced to 0; does not count against block gas budget.
5. **Single PoL per block**: Exactly one PoL tx at index 0; any type-0x7E tx elsewhere rejects the block.

### External Dependencies

- `pol_distributor_address` — external on-chain contract; no signature/auth on the call; trusted from genesis config.
- `deposit_contract_address` — custom 5-field event signature (`DEPOSIT_EVENT_SIGNATURE`).
- Hardfork timestamps sourced from genesis JSON; all forks activate by timestamp, not block number, post-merge.

---

## Phase 2 — Attack Surface Analysis

Vectors examined:

- PoL system call manipulation and double-application
- Prague3 log-scanning bypass (spoofed events, missing address filter)
- PoL distributor interaction with Prague3 restrictions
- Engine API fork-gate circumvention
- Gas accounting for failed PoL calls
- `Sealed` type invariant violations
- Header hash consistency with `prev_proposer_pubkey`
- Block number underflow in nonce derivation

---

## Phase 3 — Validated Findings

---

### [FINDING-1] Prague3 Transfer Check Lacks `log.address` Filter — PoL Distributor Can Halt Chain

**Severity**: HIGH  
**Impact**: Complete chain halt during Prague3 if the PoL distributor contract emits ERC-20 Transfer events that involve blocked addresses or the BEX vault.

#### Root Cause

`consensus/mod.rs`, lines 135–179, scans **all** receipts for ERC-20 Transfer events:

```rust
for receipt in &result.receipts {          // includes PoL receipt at index 0
    for log in &receipt.logs {
        if log.topics().first() == Some(&TRANSFER_EVENT_SIGNATURE) &&
            log.topics().len() >= 3
        {
            let from_addr = Address::from_word(log.topics()[1]);
            let to_addr   = Address::from_word(log.topics()[2]);

            // BEX vault check — no filter on log.address
            if let Some(bex_vault) = bex_vault_address &&
                (from_addr == bex_vault || to_addr == bex_vault)
            {
                return Err(...Prague3BexVaultTransfer...);
            }

            // Blocked address check — no filter on log.address
            if blocked_addresses.contains(&from_addr) {
                if rescue_address != Some(to_addr) {
                    return Err(...Prague3BlockedAddressTransfer...);
                }
            }
        }
    }
}
```

The critical omission: there is **no** `log.address` guard. The check fires for any contract that emits the `Transfer(address indexed, address indexed, uint256)` event signature — including the PoL distributor contract itself (receipt at index 0, which is always present during Prague3).

The PoL distributor (genesis-configured) might legitimately:
- Distribute reward tokens (ERC-20) to staking vault addresses that are also `blocked_addresses`.
- Send fee tokens to the BEX vault.

If the distributor emits such a Transfer event, `validate_block_post_execution` returns an error for **every single block** during Prague3.

#### Attack Path

1. **Precondition**: Prague3 is active (`is_prague3_active_at_timestamp` returns true). The PoL distributor contract is the genesis-configured address `0xD2f19a79b026Fb636A7c300bF5947df113940761`.
2. Each block's `apply_pre_execution_changes` executes `distributeFor(prev_proposer_pubkey)` on the distributor.
3. The distributor emits `Transfer(blocked_addr, non_rescue_addr, reward_amount)` in its logs (e.g., distributing BGT rewards to a blocked staking vault that is in `blocked_addresses`).
4. `validate_block_post_execution` scans receipt[0] (PoL receipt), finds the Transfer event, sees `from_addr ∈ blocked_addresses` with `to_addr ≠ rescue_address`.
5. Returns `ConsensusError::Other(Prague3BlockedAddressTransfer)`.
6. **All blocks during Prague3 are rejected** → chain halt.

This does not require a malicious actor — a lack of coordination between the PoL distributor contract and the Prague3 blocked address list is sufficient to trigger it.

#### Remediation

Two-part fix:

**Part A** — Exclude PoL distributor logs from Prague3 Transfer checks:

```rust
// Only check logs from contracts OTHER than the PoL distributor
for log in receipt.logs.iter().filter(|l| l.address != pol_distributor_address) {
    if log.topics().first() == Some(&TRANSFER_EVENT_SIGNATURE) ...
```

**Part B** — Add `log.address` verification to ensure the Transfer event is emitted by an actual token contract, not an arbitrary intermediary:

```rust
// Optional: additionally ensure the emitting contract is a known ERC-20
// (or at minimum is not the PoL distributor)
```

At a minimum, the PoL system call receipt must be excluded from Prague3 Transfer scanning, or the PoL distributor logs must be explicitly filtered out.

---

### [FINDING-2] Fake ERC-20 Transfer Events Can Grief Block Proposers During Prague3

**Severity**: MEDIUM  
**Impact**: An adversary controlling a transaction that reaches a block (e.g., via a non-standard proposer) can cause that block to be permanently rejected, denying the proposer their reward.

#### Root Cause

Same missing `log.address` filter as FINDING-1. Any contract may emit:

```solidity
emit Transfer(blocked_address, arbitrary_address, 1);
```

This is the standard ERC-20 Transfer event signature. Since the check only inspects `log.topics[1]` and `log.topics[2]`, a malicious contract can forge the appearance of a transfer from a blocked address to a non-rescue address.

**Mitigation in current codebase**: During Prague3, `builder.rs` builds **empty blocks** (no user transactions):

```rust
let prague3_active = chain_spec.is_prague3_active_at_timestamp(attributes.timestamp());
while !prague3_active && let Some(pool_tx) = best_txs.next() { ... }
```

This prevents the standard bera-reth proposer from including malicious transactions. However, the **consensus validator does not enforce this empty-block rule** — a non-standard proposer (running a patched client, or a future alternative client) that includes user transactions in a Prague3 block would have those blocks pass `validate_block_pre_execution` but fail `validate_block_post_execution` if a malicious transaction is present.

#### Exploit Scenario (requires non-standard proposer)

1. Adversary deploys contract `Griever` that emits `Transfer(blocked_addr, attacker_addr, 1)` on call.
2. Adversary submits a transaction `tx` calling `Griever`.
3. A non-standard proposer (not enforcing empty blocks) includes `tx` in a Prague3 block.
4. `validate_block_post_execution` rejects the block → proposer loses block reward.
5. Adversary paid 0 cost (transaction never confirmed).

#### Remediation

Enforce the empty-block invariant in the consensus validator, not only in the payload builder:

```rust
// In validate_block_pre_execution (or validate_block_post_execution):
if self.chain_spec.is_prague3_active_at_timestamp(block.header().timestamp) {
    let non_pol_tx_count = block.body().transactions()
        .filter(|tx| !matches!(tx, BerachainTxEnvelope::Berachain(_)))
        .count();
    if non_pol_tx_count > 0 {
        return Err(ConsensusError::Other(
            "Prague3 blocks must not contain user transactions".into()
        ));
    }
}
```

This closes the builder/validator asymmetry and makes the Prague3 empty-block rule an enforced consensus invariant.

---

### [FINDING-3] PoL System Call Revert/Halt Does Not Fail Block Execution

**Severity**: LOW–MEDIUM  
**Impact**: If the PoL distributor contract reverts or runs out of gas, PoL rewards are silently not distributed. The failed receipt is committed and block execution continues uninterrupted.

#### Root Cause

`executor.rs` lines 135–173: the result of `transact_system_call` is accepted unconditionally as long as no EVM-level error is returned (i.e., `Ok(result_and_state)`):

```rust
match self.evm.transact_system_call(caller_address, pol_distributor_address, calldata) {
    Ok(result_and_state) => {
        // result_and_state.result could be ExecutionResult::Halt or ::Revert
        // No check. Receipt is built, state committed, execution continues.
        let receipt = self.receipt_builder.build_receipt(...);
        self.receipts.push(receipt);
        self.evm.db_mut().commit(result_and_state.state);
        Ok(())
    }
    Err(e) => Err(BlockExecutionError::other(e)),
}
```

Additionally, in `evm/mod.rs`, `gas_used` is forced to 0 only for `ExecutionResult::Success`:

```rust
result.result = match result.result {
    ExecutionResult::Success { .. } => ExecutionResult::Success { gas_used: 0, .. },
    other => other,  // Halt retains gas_used = 30_000_000
};
```

A halted PoL call would produce a receipt with `success=false` and potentially `cumulative_gas_used` reflecting 30 M gas, creating an inconsistency with block header's `gas_used` field (which only counts user transactions).

#### Exploit Scenario

1. PoL distributor contract has a bug causing it to `REVERT` on the current `prev_proposer_pubkey`.
2. `execute_pol_transaction_with_receipt` captures the revert result.
3. A receipt with `success=false` is pushed to `self.receipts[0]`.
4. Block execution continues; user transactions proceed normally.
5. Block is accepted by all nodes.
6. The block proposer whose key was supposed to receive PoL rewards receives nothing, with no chain-level alarm.

#### Remediation

Validate the PoL execution result before proceeding:

```rust
match result_and_state.result {
    ExecutionResult::Success { .. } => { /* proceed */ }
    ExecutionResult::Revert { output, .. } => {
        return Err(BlockExecutionError::other(
            format!("PoL system call reverted: {output:?}")
        ));
    }
    ExecutionResult::Halt { reason, .. } => {
        return Err(BlockExecutionError::other(
            format!("PoL system call halted: {reason:?}")
        ));
    }
}
```

Whether a PoL revert should halt the chain or be tolerated is a protocol design decision, but the silent failure mode is undesirable.

---

### [FINDING-4] `Sealed::new_unchecked` Breaks Hash–Content Invariant in `block_to_payload`

**Severity**: LOW  
**Impact**: `Sealed<PoLTx>` whose stored hash does not match the hash of its current content. Does not affect consensus state but violates the type contract and could cause subtle bugs in code that relies on the hash.

#### Root Cause

`engine/mod.rs`, `block_to_payload` function, lines 74–87:

```rust
block_data.body.transactions = block_data.body.transactions.into_iter().map(|tx| {
    match tx {
        BerachainTxEnvelope::Berachain(sealed_pol_tx) => {
            let pol_tx_hash = sealed_pol_tx.hash();     // hash BEFORE mutation
            let mut pol_tx  = sealed_pol_tx.into_inner();
            pol_tx.from = SYSTEM_ADDRESS;               // mutate `from`
            BerachainTxEnvelope::Berachain(
                Sealed::new_unchecked(pol_tx, pol_tx_hash)  // hash is now STALE
            )
        }
        other => other,
    }
}).collect();
```

`PoLTx::tx_hash` includes the `from` field in RLP encoding (verified in `rlp_encode`, line 162: `self.from.encode(out)`). After mutation, `pol_tx_hash` no longer matches `keccak256(encode_2718(pol_tx))`.

The comment indicates this is defensive code for a scenario where `from` arrives as `0x0` from `debug.etherscan`. However, `create_pol_transaction` always sets `from = SYSTEM_ADDRESS`, so in practice `pol_tx.from` should already be `SYSTEM_ADDRESS` when this code runs, making the mutation a no-op in the normal path.

#### Remediation

Replace `new_unchecked` with `Sealed::new` (which recomputes the hash) after mutation:

```rust
pol_tx.from = SYSTEM_ADDRESS;
BerachainTxEnvelope::Berachain(Sealed::new(pol_tx))
```

Or, more defensively, assert that `pol_tx.from` was already `SYSTEM_ADDRESS` and log an error if not, rather than silently patching it post-hoc with an incorrect hash.

---

## Summary Table

| ID | Title | Severity | Exploitable Without Insider Access |
|----|-------|----------|------------------------------------|
| FINDING-1 | Prague3 missing `log.address` filter → PoL distributor can halt chain | HIGH | No (requires PoL distributor to emit blocked Transfer) |
| FINDING-2 | Fake Transfer events grief proposers during Prague3 | MEDIUM | Partially (requires non-standard proposer) |
| FINDING-3 | PoL revert silently accepted — rewards lost, no chain alarm | LOW–MEDIUM | No (requires PoL distributor to revert) |
| FINDING-4 | `Sealed::new_unchecked` after content mutation | LOW | No |

---

## Non-Issues Confirmed Sound

The following potential vectors were examined and found to be correctly handled:

- **PoL double-execution**: The system call in `apply_pre_execution_changes` commits state once; `execute_transaction_without_commit` for the PoL tx returns a dummy with empty state; `commit_transaction` skips PoL entirely. No double-apply.
- **Block number underflow (nonce = block_number − 1)**: `U256::ZERO - 1` wraps to `U256::MAX`, which fails `try_into::<u64>()` and returns a `BlockExecutionError`. Genesis block is never executed via this path.
- **PoL tx hash binding**: `validate_pol_transaction` rebuilds the expected PoL tx from scratch and compares `keccak256(encode_2718(...))`. An attacker cannot forge a PoL tx without knowing chain_spec, pubkey, block_number, and base_fee — all deterministic at consensus time.
- **Engine API fork gating**: `newPayloadV4` is rejected after Prague1; `newPayloadV4P11` requires Prague1. The fork boundary is enforced in both directions. `forkchoiceUpdatedV3` blocks if `payload_attributes` contains a Prague1 timestamp.
- **Prague3 Transfer check ordering**: The `InternalBalanceChanged` check correctly filters by `log.address == bex_vault_address`. Only the ERC-20 Transfer check is missing the address filter.
- **Receipt index alignment**: PoL receipt is at index 0 (added in `execute_pol_transaction_with_receipt`); user tx receipts are at indices 1, 2, … with `on_state(Transaction(receipts.len()))` called before each push. Indices are consistent.
