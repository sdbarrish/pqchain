//! Staking rewards: capped issuance, participation-based payouts,
//! commission, delegators, claims.

use pqchain::codec::{Tx, Wire};
use pqchain::consensus::FinalityCert;
use pqchain::crypto::*;
use pqchain::ledger::*;

struct Net {
    hot: Vec<Keypair>,
    cold: Vec<Keypair>,
    l: Ledger,
    last: Option<Block>,
}

fn net() -> Net {
    let hot: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let cold: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let l = Ledger::genesis(
        hot.iter()
            .zip(&cold)
            .map(|(h, c)| GenesisValidator { signing_key: h.public.clone(), withdrawal: c.address(), stake: 2_000 })
            .collect(),
        &[],
    );
    Net { hot, cold, l, last: None }
}

impl Net {
    /// Next Kerckhoffs block, carrying the parent's certificate signed by `signers`.
    fn k_block_signed(&mut self, txs: Vec<KerckhoffsTx>, signers: &[usize]) -> Result<(), String> {
        let (h, parent) = self.l.tip(ChainId::Kerckhoffs);
        let who = self.l.scheduled_proposer(ChainId::Kerckhoffs, h + 1, &parent, 0, self.l.current_anchor()).unwrap();
        let key = self.hot.iter().find(|k| k.address() == who).unwrap();
        let cert = self.last.as_ref().map(|b| {
            let mut c = FinalityCert::new(ChainId::Kerckhoffs, b.header().height, b.hash());
            for i in signers {
                c.add_vote(&self.hot[*i]);
            }
            c
        });
        let b = propose_with_cert(&self.l, key, ChainId::Kerckhoffs, Body::Kerckhoffs(txs), h + 1, 0, cert);
        let b = Block::from_bytes(&b.to_bytes()).unwrap(); // certificate survives the wire
        self.l.apply_block(&b)?;
        self.last = Some(b);
        Ok(())
    }
    fn k_block(&mut self, txs: Vec<KerckhoffsTx>) -> Result<(), String> {
        self.k_block_signed(txs, &[0, 1, 2, 3])
    }
    fn reward(&self, a: &Address) -> u64 {
        self.l.rewards.get(a).copied().unwrap_or(0)
    }
}

#[test]
fn a_block_is_rewarded_when_the_next_block_proves_its_signers() {
    let mut n = net();
    n.k_block(vec![]).unwrap();
    assert_eq!(n.l.minted, 0, "first block's reward waits for its certificate");
    n.k_block(vec![]).unwrap();
    assert_eq!(n.l.minted, BLOCK_REWARD);
    for c in &n.cold {
        assert_eq!(n.reward(&c.address()), BLOCK_REWARD / 4, "equal stake, equal share");
    }
}

#[test]
fn absent_validators_earn_nothing_and_their_share_is_not_issued() {
    let mut n = net();
    n.k_block(vec![]).unwrap();
    n.k_block_signed(vec![], &[0, 1, 2]).unwrap(); // validator 3 did not sign block 1
    assert_eq!(n.reward(&n.cold[3].address()), 0);
    assert_eq!(n.reward(&n.cold[0].address()), BLOCK_REWARD / 4);
    assert_eq!(n.l.minted, 3 * BLOCK_REWARD / 4, "absent share never minted");
}

#[test]
fn invalid_parent_certificates_are_rejected() {
    let mut n = net();
    n.k_block(vec![]).unwrap();
    // Minority certificate (50% of stake).
    let mut weak = Net { hot: n.hot.iter().map(|k| Keypair::from_seed(k.seed())).collect(), cold: vec![], l: n.l.clone(), last: n.last.clone() };
    assert!(weak.k_block_signed(vec![], &[0, 1]).unwrap_err().contains("last certificate"));
    // A certificate for some other block, or a header that lies about it.
    let (h, parent) = n.l.tip(ChainId::Kerckhoffs);
    let who = n.l.scheduled_proposer(ChainId::Kerckhoffs, h + 1, &parent, 0, n.l.current_anchor()).unwrap();
    let key = n.hot.iter().find(|k| k.address() == who).unwrap();
    let mut wrong = FinalityCert::new(ChainId::Kerckhoffs, 1, [9; 32]);
    for k in &n.hot {
        wrong.add_vote(k);
    }
    let b = propose_with_cert(&n.l, key, ChainId::Kerckhoffs, Body::Kerckhoffs(vec![]), 2, 0, Some(wrong));
    assert!(n.l.clone().apply_block(&b).unwrap_err().contains("parent"));
    let mut swapped = propose_with_cert(&n.l, key, ChainId::Kerckhoffs, Body::Kerckhoffs(vec![]), 2, 0, None);
    let mut good = FinalityCert::new(ChainId::Kerckhoffs, 1, n.last.as_ref().unwrap().hash());
    for k in &n.hot {
        good.add_vote(k);
    }
    swapped.last_cert = Some(good); // not committed by the signed header
    assert!(n.l.clone().apply_block(&swapped).unwrap_err().contains("does not match the header"));
}

#[test]
fn issuance_halves_and_never_exceeds_the_cap() {
    assert_eq!(block_reward(0), BLOCK_REWARD);
    assert_eq!(block_reward(MAX_ISSUANCE / 2 - 1), BLOCK_REWARD);
    assert_eq!(block_reward(MAX_ISSUANCE / 2), BLOCK_REWARD / 2);
    assert_eq!(block_reward(MAX_ISSUANCE - MAX_ISSUANCE / 4), BLOCK_REWARD / 4);
    assert_eq!(block_reward(MAX_ISSUANCE), 0);
    // Simulate full issuance era by era (jumping whole blocks at a time).
    let (mut minted, mut last) = (0u64, u64::MAX);
    loop {
        let r = block_reward(minted);
        assert!(r <= last, "reward never increases");
        if r == 0 {
            break;
        }
        // Mint until this era's reward changes.
        let mut blocks = 1u64;
        while block_reward(minted + r * blocks) == r && minted + r * blocks < MAX_ISSUANCE {
            blocks *= 2;
        }
        let mut lo = blocks / 2;
        while lo < blocks {
            let mid = (lo + blocks).div_ceil(2);
            if block_reward(minted + r * (mid - 1)) == r && minted + r * (mid - 1) < MAX_ISSUANCE { lo = mid } else { blocks = mid - 1 }
        }
        minted += r * lo.max(1);
        last = r;
        assert!(minted <= MAX_ISSUANCE);
    }
    assert!(minted <= MAX_ISSUANCE && minted > MAX_ISSUANCE * 99 / 100, "converges to just under the cap ({minted})");
}

#[test]
fn delegators_earn_minus_commission() {
    let mut n = net();
    let node = n.hot[0].address();
    let alice = Keypair::generate().address();
    n.l.delegations.push(Delegation { node, stake: 2_000, reward: alice });
    n.l.validators.get_mut(&node).unwrap().delegated = 2_000;
    n.l.validator_history.insert(0, std::sync::Arc::new(n.l.validators.clone()));
    n.k_block(vec![]).unwrap();
    n.k_block(vec![]).unwrap();
    // Block 1 was anchored at height 0 (validator 0: 4,000 of 10,000 weight).
    let share = BLOCK_REWARD * 4_000 / 10_000;
    let to_delegators = share / 2;
    let fee = to_delegators * DELEGATION_FEE_BPS / 10_000;
    assert_eq!(n.reward(&alice), to_delegators - fee);
    assert_eq!(n.reward(&n.cold[0].address()), share / 2 + fee);
}

#[test]
fn claim_pays_once_and_cannot_be_replayed() {
    let mut n = net();
    n.k_block(vec![]).unwrap();
    n.k_block(vec![]).unwrap();
    let key = Keypair::from_seed(n.cold[2].seed());
    let claim = KerckhoffsTx::claim_rewards(&key, 0);
    let claim = KerckhoffsTx::from_bytes(&claim.to_bytes()).unwrap();
    n.k_block(vec![claim.clone()]).unwrap();
    let paid = n.l.balance(ChainId::Kerckhoffs, &key.address(), &NATIVE);
    assert_eq!(paid, BLOCK_REWARD / 4);
    assert!(n.reward(&key.address()) > 0, "this block's reward for block 2 accrued after the claim");
    assert!(n.l.clone().apply_kerckhoffs(&claim).unwrap_err().contains("nonce"));
    n.k_block(vec![KerckhoffsTx::claim_rewards(&key, 1)]).unwrap();
    assert!(n.l.balance(ChainId::Kerckhoffs, &key.address(), &NATIVE) > paid);
    let thief = Keypair::generate();
    let mut forged = KerckhoffsTx::claim_rewards(&thief, 0);
    if let KerckhoffsKind::ClaimRewards { authority, .. } = &mut forged.kind {
        *authority = key.public.clone();
    }
    assert!(n.l.clone().apply_kerckhoffs(&forged).is_err());
    let _ = Tx::Kerckhoffs(forged);
}
