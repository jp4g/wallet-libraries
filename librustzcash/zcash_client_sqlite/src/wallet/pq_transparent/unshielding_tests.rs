//! Paying a post-quantum address from the account's Ironwood notes, from the quote
//! through the hand-off for broadcast.

use super::*;
use crate::testing::{
    BlockCache,
    db::{TestDb, TestDbFactory},
};
use orchard::{
    circuit::{OrchardCircuitVersion, ProvingKey},
    keys::{Scope, SpendAuthorizingKey},
};
use pczt::v3::Pczt;
use rusqlite::Connection;
use secrecy::ExposeSecret;
use std::collections::HashMap;
use zakura_pq_keys::{PqPublicKeyRecord, PqSigner, SeedPqSigner};
use zcash_client_backend::{
    TransferType,
    data_api::{
        Account as _, WalletRead,
        testing::{
            AddressType, FakeCompactOutput, IronwoodFvk, TestBuilder, TestState,
            orchard::OrchardPoolTester, pool::ShieldedPoolTester,
        },
        wallet::ConfirmationsPolicy,
    },
    decrypt_transaction,
    pq_transparent::payment::{Destination, PaymentAmount, QuotedPayment},
    proto::service::BlockId,
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{Transaction, fees::zip317::FeeRule},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};

type State = TestState<BlockCache, TestDb, LocalNetwork>;

/// The Ironwood note the account receives.
const NOTE: u64 = 1_000_000;
/// What the payment sends to the post-quantum address.
const AMOUNT: u64 = 300_000;

/// A wallet whose account holds one confirmed Ironwood note, has provisioned PQ transparent keys,
/// and has discovered them up to the chain tip.
fn funded() -> (State, Vec<PqPublicKeyRecord>, BlockId) {
    funded_with_notes(1, NOTE)
}

fn funded_with_notes(count: usize, value: u64) -> (State, Vec<PqPublicKeyRecord>, BlockId) {
    let activation = BlockHeight::from_u32(100_000);
    let network = LocalNetwork {
        nu7: Some(activation),
        nu8: Some(activation),
        ..TestBuilder::<(), ()>::DEFAULT_NETWORK
    };
    let mut st = TestBuilder::new()
        .with_network(network)
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let received = IronwoodFvk(OrchardPoolTester::test_account_fvk(&st));
    let output = FakeCompactOutput::new(
        &received,
        AddressType::DefaultExternal,
        Zatoshis::from_u64(value).unwrap(),
    );
    let (h, _, _) = st.generate_next_block_multi(&vec![output; count]);
    st.scan_cached_blocks(h, 1);
    // Further blocks give the note's anchor a checkpoint to witness against.
    let mut tip = h;
    for _ in 0..5 {
        let (h, _) = st.generate_empty_block();
        st.scan_cached_blocks(h, 1);
        tip = h;
    }

    let account = st.test_account().unwrap().id();
    let seed = secrecy::SecretVec::new(st.test_seed().unwrap().expose_secret().clone());
    let mut signer = SeedPqSigner::new(&seed, &network, tip + 1).unwrap();
    let index = |n| zakura_pq_keys::PqKeyIndex::new(n).unwrap();
    let keys = signer
        .keygen_public(
            zip32::AccountId::ZERO,
            PqKeyPolicy::first_slice(),
            index(0)..index(10),
        )
        .unwrap();
    let db = st.wallet_mut().db_mut();
    super::tests::provision_through(db, account, &mut signer, 10);
    let hash = wallet::get_block_hash(&db.conn, tip).unwrap().unwrap();
    let indexed = BlockId {
        height: u32::from(tip).into(),
        hash: hash.0.to_vec(),
    };
    // Discovery has scanned the account's whole history up to the tip.
    let account_id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let scan = coverage::Scan::begin(&db.conn, &network, account_id, &indexed).unwrap();
    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET scanned_height=?1,scanned_hash=?2,scanned_start=?3",
            params![indexed.height, &indexed.hash, u32::from(scan.start)],
        )
        .unwrap();
    (st, keys, indexed)
}

/// A post-quantum address of the account's own, which the payment pays.
fn recipient(st: &State, keys: &[PqPublicKeyRecord]) -> Destination {
    let target = st.wallet().chain_height().unwrap().unwrap() + 1;
    Destination::PqTransparent(
        PqTransparentReceiver::from_provisioned_key(st.network(), &keys[5], target).unwrap(),
    )
}

fn propose(
    st: &mut State,
    tip: &BlockId,
    to: &Destination,
) -> Result<(uuid::Uuid, QuotedPayment), SqliteClientError> {
    let account = st.test_account().unwrap().id();
    st.wallet_mut().db_mut().propose_ironwood_payment(
        account,
        tip,
        to,
        PaymentAmount::Exact(Zatoshis::const_from_u64(AMOUNT)),
        ConfirmationsPolicy::MIN,
        &FeeRule::standard(),
    )
}

fn spendable(st: &State) -> Zatoshis {
    let account = st.test_account().unwrap().id();
    st.get_spendable_balance(account, ConfirmationsPolicy::MIN)
}

/// Who holds the lock on each of the account's Ironwood notes, and until when.
fn locks(conn: &Connection) -> Vec<(Option<[u8; 32]>, Option<u32>)> {
    let mut statement = conn
        .prepare("SELECT lock_owner, lock_expiry_height FROM ironwood_received_notes")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn ironwood_notes_pay_a_post_quantum_address_with_change_kept_in_ironwood() {
    let (mut st, keys, tip) = funded();
    let to = recipient(&st, &keys);
    let (_, quote) = propose(&mut st, &tip, &to).unwrap();

    // The post-quantum output carries the amount, and the change stays in Ironwood at the
    // account's internal address.
    let pq = quote.pczt.pq_transparent().outputs();
    assert_eq!(pq.len(), 1);
    assert_eq!(pq[0].txout().value().into_u64(), AMOUNT);
    let fee = quote.pczt.fee().unwrap().into_u64();
    let ufvk = st
        .wallet()
        .get_account(st.test_account().unwrap().id())
        .unwrap()
        .unwrap()
        .ufvk()
        .unwrap()
        .clone();
    let internal = ufvk.orchard().unwrap().address_at(0u32, Scope::Internal);
    let change = quote.pczt.ironwood_outputs().unwrap();
    assert_eq!(change.len(), 1);
    assert_eq!(change[0].recipient, internal);
    assert_eq!(change[0].value.into_u64(), NOTE - AMOUNT - fee);
    assert_eq!(quote.change_value.into_u64(), NOTE - AMOUNT - fee);
    assert!(quote.pczt.transparent().inputs().is_empty());
    assert!(quote.pczt.pq_transparent().inputs().is_empty());
}

#[test]
fn send_max_pays_every_note_to_the_post_quantum_address() {
    let (mut st, keys, tip) = funded();
    let to = recipient(&st, &keys);
    let account = st.test_account().unwrap().id();
    let (_, quote) = st
        .wallet_mut()
        .db_mut()
        .propose_ironwood_payment(
            account,
            &tip,
            &to,
            PaymentAmount::Max,
            ConfirmationsPolicy::MIN,
            &FeeRule::standard(),
        )
        .unwrap();
    let fee = quote.pczt.fee().unwrap().into_u64();
    let pq = quote.pczt.pq_transparent().outputs();
    assert_eq!(pq.len(), 1);
    assert_eq!(pq[0].txout().value().into_u64(), NOTE - fee);
    assert_eq!(quote.change_value, Zatoshis::ZERO);
    assert!(quote.pczt.ironwood_outputs().unwrap().is_empty());
}

#[test]
fn a_payment_locks_its_notes_until_it_is_cancelled() {
    let (mut st, keys, tip) = funded();
    let to = recipient(&st, &keys);
    assert_eq!(spendable(&st).into_u64(), NOTE);
    let (id, quote) = propose(&mut st, &tip, &to).unwrap();

    // The note is locked to this payment until the payment expires, so neither ordinary
    // selection nor another payment can take it.
    let expiry = u32::from(quote.pczt.expiry_height());
    assert_eq!(
        locks(&st.wallet().db().conn),
        vec![(Some(*proposals::lock_owner(id).as_bytes()), Some(expiry))]
    );
    assert_eq!(spendable(&st), Zatoshis::ZERO);
    assert!(matches!(
        propose(&mut st, &tip, &to),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::InsufficientFunds
        ))
    ));

    // Cancelling releases it.
    assert!(
        st.wallet_mut()
            .db_mut()
            .cancel_pq_transparent_payment(id)
            .unwrap()
    );
    assert_eq!(locks(&st.wallet().db().conn), vec![(None, None)]);
    assert_eq!(spendable(&st).into_u64(), NOTE);
    propose(&mut st, &tip, &to).unwrap();
}

#[test]
fn an_external_request_cannot_spend_notes_without_locking_them() {
    let (mut st, keys, tip) = funded();
    let to = recipient(&st, &keys);
    let (id, quote) = propose(&mut st, &tip, &to).unwrap();
    let db = st.wallet_mut().db_mut();
    assert!(db.cancel_pq_transparent_payment(id).unwrap());

    // The same request, handed in from outside, names no notes for the wallet to lock.
    let account = db.get_account_ids().unwrap()[0];
    assert!(matches!(
        db.reserve_pq_transparent_payment(account, &quote.pczt),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::SpendsShieldedNotes
        ))
    ));
    assert_eq!(locks(&db.conn), vec![(None, None)]);
}

#[test]
fn broadcast_records_change_and_keeps_signed_notes_locked_through_rewinds() {
    let (mut st, keys, tip) = funded();
    let to = recipient(&st, &keys);
    let (id, quote) = propose(&mut st, &tip, &to).unwrap();
    let network = *st.network();
    let target = tip_target(&tip);

    // The account's own key signs the Ironwood spend; the request needs no other signer.
    let mut signed = Pczt::parse(&quote.pczt.serialize(), &network, target).unwrap();
    signed.finalize_io().unwrap();
    signed
        .prove(&ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap())
        .unwrap();
    let sk = OrchardPoolTester::usk_to_sk(st.test_account().unwrap().usk());
    assert_eq!(
        signed
            .sign_ironwood(&SpendAuthorizingKey::from(sk))
            .unwrap(),
        1
    );
    let db = st.wallet_mut().db_mut();
    // The signatures bind the effects, so corrupting only the proof must fail
    // before it can occupy the one saved transaction slot.
    let extracted = Pczt::parse(&signed.serialize(), &network, target)
        .unwrap()
        .finalize()
        .unwrap()
        .extract()
        .unwrap();
    let proof = extracted
        .ironwood_bundle()
        .unwrap()
        .authorization()
        .proof()
        .as_ref();
    let mut invalid_reply = signed.serialize();
    let offset = invalid_reply
        .windows(proof.len())
        .position(|bytes| bytes == proof)
        .unwrap();
    invalid_reply[offset] ^= 1;
    assert!(matches!(
        db.store_signed_pq_transparent_payment(id, &invalid_reply, &[]),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::UnauthorizedReply
        ))
    ));
    db.store_signed_pq_transparent_payment(id, &signed.serialize(), &[])
        .unwrap();

    // A signed payment keeps its note locked, and can no longer be cancelled.
    assert!(!db.cancel_pq_transparent_payment(id).unwrap());
    let raw: Vec<u8> = db
        .conn
        .query_row(
            "SELECT signed_tx FROM pq_transparent_proposals WHERE id=?1",
            [id],
            |row| row.get(0),
        )
        .unwrap();
    let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();

    // The block still authenticates the original root after normal pruning.
    db.conn
        .execute("DELETE FROM ironwood_tree_checkpoints", [])
        .unwrap();
    db.broadcast_candidate(id, &tip, false).unwrap();

    // Simulate a rewind that unmines the funding, a later proposal taking the
    // lock, and a fork replacing the anchor. Each must fail before recording.
    for change in [
        "UPDATE transactions SET mined_height=NULL WHERE id_tx IN (SELECT transaction_id FROM ironwood_received_notes)",
        "UPDATE ironwood_received_notes SET lock_owner=zeroblob(32)",
        "UPDATE blocks SET hash = randomblob(32) WHERE height IN (SELECT ironwood_anchor_height FROM pq_transparent_proposals)",
    ] {
        let snapshot = db.conn.transaction().unwrap();
        snapshot.execute(change, []).unwrap();
        let before = locks(&snapshot);
        let account = snapshot
            .query_row(
                "SELECT account_id FROM pq_transparent_proposals WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            matches!(
                notes::check_ironwood_spends(
                    &snapshot,
                    &network,
                    target,
                    &tx,
                    &quote.pczt,
                    id,
                    account,
                    &db.transparent_pir_session,
                    true
                ),
                Err(SqliteClientError::PqTransparent(
                    PqTransparentWalletError::InputUnavailable
                ))
            ),
            "{change}"
        );
        assert_eq!(locks(&snapshot), before);
        snapshot.rollback().unwrap();
    }

    // The checks before the RPCs change nothing. The last check before broadcast records
    // the note as spent by this transaction and retains the lock, and doing so again is
    // harmless.
    db.broadcast_candidate(id, &tip, false).unwrap();
    assert!(locks(&db.conn)[0].0.is_some());
    db.broadcast_candidate(id, &tip, true).unwrap();
    db.broadcast_candidate(id, &tip, true).unwrap();
    let until = u32::from(quote.pczt.expiry_height()) + PQ_TRANSPARENT_SETTLEMENT_DEPTH as u32;
    let held = (Some(*proposals::lock_owner(id).as_bytes()), Some(until));
    let after = locks(&db.conn);
    assert_eq!(after.len(), 2);
    assert!(after.contains(&held));
    assert!(after.contains(&(None, None)));
    let change: Vec<u64> = db
        .conn
        .prepare(
            "SELECT n.value FROM ironwood_received_notes n JOIN transactions t
         ON t.id_tx=n.transaction_id WHERE t.txid=?1 AND t.mined_height IS NULL AND n.is_change=1",
        )
        .unwrap()
        .query_map([tx.txid().as_ref()], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(change, vec![quote.change_value.into_u64()]);
    let spent_by: Vec<u8> = db
        .conn
        .query_row(
            "SELECT t.txid FROM ironwood_received_note_spends s
             JOIN transactions t ON t.id_tx = s.transaction_id",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(spent_by, tx.txid().as_ref());

    // The funding note remains unavailable.
    assert_eq!(spendable(&st), Zatoshis::ZERO);
    assert!(matches!(
        propose(&mut st, &tip, &to),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::InsufficientFunds
        ))
    ));

    // The transaction decrypts as a payment from the account, with its change received
    // back at the internal address.
    let account = st.test_account().unwrap().id();
    let ufvk = st
        .wallet()
        .get_account(account)
        .unwrap()
        .unwrap()
        .ufvk()
        .unwrap()
        .clone();
    let plain = decrypt_transaction(
        &network,
        None,
        Some(target - 1),
        &tx,
        &HashMap::from([(account, ufvk)]),
    );
    let received: Vec<_> = plain
        .ironwood_outputs()
        .iter()
        .map(|output| (output.transfer_type(), output.note().0.value().inner()))
        .collect();
    assert_eq!(
        received,
        vec![(
            TransferType::AccountInternal,
            NOTE - AMOUNT - quote.pczt.fee().unwrap().into_u64()
        )]
    );
}

#[test]
fn another_spend_of_the_note_blocks_broadcast() {
    let (mut st, keys, tip) = funded();
    let to = recipient(&st, &keys);
    let (id, quote) = propose(&mut st, &tip, &to).unwrap();
    let network = *st.network();
    let target = tip_target(&tip);
    let mut signed = Pczt::parse(&quote.pczt.serialize(), &network, target).unwrap();
    signed.finalize_io().unwrap();
    signed
        .prove(&ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap())
        .unwrap();
    let sk = OrchardPoolTester::usk_to_sk(st.test_account().unwrap().usk());
    signed
        .sign_ironwood(&SpendAuthorizingKey::from(sk))
        .unwrap();
    let db = st.wallet_mut().db_mut();
    db.store_signed_pq_transparent_payment(id, &signed.serialize(), &[])
        .unwrap();

    // Another transaction spends the note too. While it has expired unmined, it does not
    // count; once it is live, it blocks broadcast.
    let nf: Vec<u8> = db
        .conn
        .query_row("SELECT nf FROM ironwood_received_notes", [], |row| {
            row.get(0)
        })
        .unwrap();
    db.conn
        .execute(
            "INSERT INTO transactions (txid, expiry_height, min_observed_height)
             VALUES (?1, ?2, ?2)",
            params![[9u8; 32], u32::from(target) - 1],
        )
        .unwrap();
    db.conn
        .execute(
            "INSERT INTO ironwood_received_note_spends (ironwood_received_note_id, transaction_id)
             SELECT n.id, t.id_tx FROM ironwood_received_notes n, transactions t
             WHERE n.nf = ?1 AND t.txid = ?2",
            params![nf, [9u8; 32]],
        )
        .unwrap();
    db.broadcast_candidate(id, &tip, false).unwrap();
    db.conn
        .execute(
            "UPDATE transactions SET expiry_height = 0 WHERE txid = ?1",
            [[9u8; 32]],
        )
        .unwrap();
    assert!(matches!(
        db.broadcast_candidate(id, &tip, true),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::InputUnavailable
        ))
    ));
}

fn tip_target(tip: &BlockId) -> BlockHeight {
    BlockHeight::from_u32(u32::try_from(tip.height).unwrap() + 1)
}

#[test]
fn oversized_ironwood_payment_leaves_excess_notes_available() {
    // The extra note would cover the oversized request and its fee if the
    // wallet ignored NU8's Ironwood action limit.
    let limit = zcash_protocol::consensus::NU8_ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT;
    let value = 10_000_000;
    let (mut st, keys, tip) = funded_with_notes(limit + 1, value);
    let to = recipient(&st, &keys);
    let account = st.test_account().unwrap().id();
    let db = st.wallet_mut().db_mut();
    let pay = |db: &mut WalletDb<_, _, _, _>, amount| {
        db.propose_ironwood_payment(
            account,
            &tip,
            &to,
            amount,
            ConfirmationsPolicy::MIN,
            &FeeRule::standard(),
        )
    };
    let total = value * limit as u64;
    assert!(matches!(
        pay(
            db,
            PaymentAmount::Exact(Zatoshis::from_u64(total + 1).unwrap())
        ),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::InsufficientFunds
        ))
    ));
    assert_eq!(locks(&db.conn), vec![(None, None); limit + 1]);
    let (id, quote) = pay(db, PaymentAmount::Max).unwrap();
    assert_eq!(
        quote.recipient_value.into_u64() + quote.fee.into_u64(),
        total
    );
    assert_eq!(quote.pczt.ironwood_spend_nullifiers().unwrap().len(), limit);
    assert!(db.cancel_pq_transparent_payment(id).unwrap());

    // Change shares an Ironwood action even at the limit.
    let exact = Zatoshis::from_u64(quote.recipient_value.into_u64() - 1).unwrap();
    let (_, quote) = pay(db, PaymentAmount::Exact(exact)).unwrap();
    assert_eq!(quote.change_value.into_u64(), 1);
    assert_eq!(spendable(&st).into_u64(), value);
}

/// An address index served from fixed answers, as a caller with its own transport would
/// serve [`PqIndex`]. Each `latest_block` call returns the next tip in `tips`.
#[derive(Clone)]
pub(super) struct FakeIndex {
    chain: &'static str,
    tips: std::sync::Arc<std::sync::Mutex<Vec<BlockId>>>,
}

impl FakeIndex {
    pub(super) fn new(chain: &'static str, tips: Vec<BlockId>) -> Self {
        Self {
            chain,
            tips: std::sync::Arc::new(std::sync::Mutex::new(tips)),
        }
    }
}

/// A streamed answer the broadcast check never reads for a payment without legacy inputs.
struct NoAnswer;

impl<T> zcash_client_backend::pq_transparent::history::PqIndexStream<T> for NoAnswer {
    async fn message(&mut self) -> Result<Option<T>, tonic::Status> {
        Err(tonic::Status::unimplemented("not read"))
    }
}

impl zcash_client_backend::pq_transparent::history::PqIndex for FakeIndex {
    async fn lightd_info(
        &mut self,
    ) -> Result<zcash_client_backend::proto::service::LightdInfo, tonic::Status> {
        Ok(zcash_client_backend::proto::service::LightdInfo {
            chain_name: self.chain.into(),
            pq_transparent_support: true,
            ..Default::default()
        })
    }
    async fn block(
        &mut self,
        _: u64,
    ) -> Result<zcash_client_backend::proto::compact_formats::CompactBlock, tonic::Status> {
        Err(tonic::Status::unimplemented("block"))
    }
    async fn block_range(
        &mut self,
        _: u64,
        _: u64,
    ) -> Result<
        impl zcash_client_backend::pq_transparent::history::PqIndexStream<
            zcash_client_backend::proto::compact_formats::CompactBlock,
        >,
        tonic::Status,
    > {
        Err::<NoAnswer, _>(tonic::Status::unimplemented("block_range"))
    }
    async fn taddress_transactions(
        &mut self,
        _: zcash_client_backend::proto::service::TransparentAddressBlockFilter,
    ) -> Result<
        impl zcash_client_backend::pq_transparent::history::PqIndexStream<
            zcash_client_backend::proto::service::RawTransaction,
        >,
        tonic::Status,
    > {
        Err::<NoAnswer, _>(tonic::Status::unimplemented("taddress_transactions"))
    }
    async fn latest_block(&mut self) -> Result<BlockId, tonic::Status> {
        let mut tips = self.tips.lock().unwrap();
        if tips.is_empty() {
            return Err(tonic::Status::unavailable("no tip"));
        }
        Ok(tips.remove(0))
    }
    async fn address_utxos(
        &mut self,
        _: zcash_client_backend::proto::service::GetAddressUtxosArg,
    ) -> Result<
        impl zcash_client_backend::pq_transparent::history::PqIndexStream<
            zcash_client_backend::proto::service::GetAddressUtxosReply,
        >,
        tonic::Status,
    > {
        Err::<NoAnswer, _>(tonic::Status::unimplemented("address_utxos"))
    }
    async fn transaction(
        &mut self,
        _: zcash_client_backend::proto::service::TxFilter,
    ) -> Result<zcash_client_backend::proto::service::RawTransaction, tonic::Status> {
        Err(tonic::Status::unimplemented("transaction"))
    }
}

#[test]
fn broadcast_over_any_index_returns_the_stored_bytes_and_keeps_its_checks() {
    let (mut st, keys, tip) = funded();
    let to = recipient(&st, &keys);
    let (id, quote) = propose(&mut st, &tip, &to).unwrap();
    let network = *st.network();
    let target = tip_target(&tip);
    let mut signed = Pczt::parse(&quote.pczt.serialize(), &network, target).unwrap();
    signed.finalize_io().unwrap();
    signed
        .prove(&ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap())
        .unwrap();
    let sk = OrchardPoolTester::usk_to_sk(st.test_account().unwrap().usk());
    signed
        .sign_ironwood(&SpendAuthorizingKey::from(sk))
        .unwrap();
    let db = st.wallet_mut().db_mut();
    db.store_signed_pq_transparent_payment(id, &signed.serialize(), &[])
        .unwrap();
    let stored: Vec<u8> = db
        .conn
        .query_row(
            "SELECT signed_tx FROM pq_transparent_proposals WHERE id=?1",
            [id],
            |row| row.get(0),
        )
        .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let other = BlockId {
        height: tip.height,
        hash: vec![7; 32],
    };

    // An index on another network is refused before the payment is read.
    let mut wrong = FakeIndex::new("main", vec![tip.clone(), tip.clone()]);
    assert!(matches!(
        rt.block_on(db.pq_transparent_payment_for_broadcast_with(id, &mut wrong)),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::Index(_)
        ))
    ));
    // An index whose tip moves during the checks is refused.
    let mut moving = FakeIndex::new("regtest", vec![tip.clone(), other.clone()]);
    assert!(matches!(
        rt.block_on(db.pq_transparent_payment_for_broadcast_with(id, &mut moving)),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::ChainChanged
        ))
    ));
    // An index at another block than the wallet's discovery is refused.
    let mut forked = FakeIndex::new("regtest", vec![other.clone(), other]);
    assert!(matches!(
        rt.block_on(db.pq_transparent_payment_for_broadcast_with(id, &mut forked)),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::DiscoveryIncomplete
        ))
    ));
    // An index failing a request fails the broadcast.
    let mut silent = FakeIndex::new("regtest", vec![tip.clone()]);
    assert!(matches!(
        rt.block_on(db.pq_transparent_payment_for_broadcast_with(id, &mut silent)),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::Index(_)
        ))
    ));
    // A consistent index gets exactly the stored signed bytes, on every retry.
    for _ in 0..2 {
        let mut index = FakeIndex::new("regtest", vec![tip.clone(), tip.clone()]);
        let raw = rt
            .block_on(db.pq_transparent_payment_for_broadcast_with(id, &mut index))
            .unwrap();
        assert_eq!(raw, stored);
    }
}

/// The Ironwood-funded payment composed with application records in one transaction.
#[cfg(feature = "transaction-scoped-pq")]
mod tx_scoped {
    use super::*;
    use sha2::Digest as _;

    fn ext_rows(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM ext_operations", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn proposal_and_signed_store_commit_or_roll_back_with_extension_rows() {
        let (mut st, keys, tip) = funded();
        let to = recipient(&st, &keys);
        let account = st.test_account().unwrap().id();
        let network = *st.network();
        let target = tip_target(&tip);
        st.wallet_mut()
            .db_mut()
            .conn
            .execute_batch(
                "CREATE TABLE ext_operations (
                 payment BLOB NOT NULL, note TEXT NOT NULL CHECK(note != 'fail'))",
            )
            .unwrap();
        fn propose_in<CL, R>(
            db: &mut WalletDb<crate::SqlTransaction<'_>, &LocalNetwork, CL, R>,
            account: crate::AccountUuid,
            tip: &BlockId,
            to: &Destination,
        ) -> Result<(uuid::Uuid, QuotedPayment), SqliteClientError> {
            db.propose_ironwood_payment_in_tx(
                account,
                tip,
                to,
                PaymentAmount::Exact(Zatoshis::const_from_u64(AMOUNT)),
                ConfirmationsPolicy::MIN,
                &FeeRule::standard(),
                crate::wallet::pq_transparent::PqSenderDiscovery::Complete,
            )
        }

        // A failing extension write leaves the note unlocked and no payment saved.
        let failed: Result<(), SqliteClientError> = st
            .wallet_mut()
            .db_mut()
            .transactionally_with_extension(|db, ext| {
                let (id, _) = propose_in(db, account, &tip, &to)?;
                ext.execute(
                    "INSERT INTO ext_operations (payment, note) VALUES (?1, 'fail')",
                    [id],
                )?;
                Ok(())
            });
        assert!(matches!(
            failed,
            Err(SqliteClientError::DbError(rusqlite::Error::SqliteFailure(ref e, _)))
                if e.code == rusqlite::ErrorCode::ConstraintViolation
        ));
        assert_eq!(locks(&st.wallet().db().conn), vec![(None, None)]);
        assert!(
            st.wallet()
                .db()
                .list_pq_payments(None, None, 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(spendable(&st).into_u64(), NOTE);

        let (id, quote) = st
            .wallet_mut()
            .db_mut()
            .transactionally_with_extension::<_, _, SqliteClientError>(|db, ext| {
                let (id, quote) = propose_in(db, account, &tip, &to)?;
                ext.execute(
                    "INSERT INTO ext_operations (payment, note) VALUES (?1, 'proposed')",
                    [id],
                )?;
                Ok((id, quote))
            })
            .unwrap();
        let db = st.wallet().db();
        assert_eq!(ext_rows(&db.conn), 1);
        let summary = db.get_pq_payment(id).unwrap().unwrap();
        assert_eq!(summary.locked_notes, 1);
        assert_eq!(summary.reserved_outpoints, 0);
        assert!(summary.ironwood_anchor_height.is_some());
        assert!(!summary.is_signed());
        // Notes need no transparent funding.
        let funding = db.pq_payment_funding(id).unwrap();
        assert!(funding.transactions.is_empty() && funding.missing.is_empty());

        // Prove and sign outside any wallet transaction.
        let mut signed = Pczt::parse(&quote.pczt.serialize(), &network, target).unwrap();
        signed.finalize_io().unwrap();
        signed
            .prove(&ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap())
            .unwrap();
        let sk = OrchardPoolTester::usk_to_sk(st.test_account().unwrap().usk());
        signed
            .sign_ironwood(&SpendAuthorizingKey::from(sk))
            .unwrap();
        let reply = signed.serialize();

        let failed: Result<(), SqliteClientError> = st
            .wallet_mut()
            .db_mut()
            .transactionally_with_extension(|db, ext| {
                db.store_signed_pq_transparent_payment_in_tx(id, &reply, &[])?;
                ext.execute(
                    "INSERT INTO ext_operations (payment, note) VALUES (?1, 'fail')",
                    [id],
                )?;
                Ok(())
            });
        assert!(matches!(
            failed,
            Err(SqliteClientError::DbError(rusqlite::Error::SqliteFailure(ref e, _)))
                if e.code == rusqlite::ErrorCode::ConstraintViolation
        ));
        let summary = st.wallet().db().get_pq_payment(id).unwrap().unwrap();
        assert!(!summary.is_signed());
        assert_eq!(summary.signed_tx_digest, None);
        assert_eq!(
            locks(&st.wallet().db().conn),
            vec![(
                Some(*proposals::lock_owner(id).as_bytes()),
                Some(u32::from(quote.pczt.expiry_height()))
            )]
        );

        st.wallet_mut()
            .db_mut()
            .transactionally_with_extension::<_, _, SqliteClientError>(|db, ext| {
                db.store_signed_pq_transparent_payment_in_tx(id, &reply, &[])?;
                ext.execute(
                    "INSERT INTO ext_operations (payment, note) VALUES (?1, 'signed')",
                    [id],
                )?;
                Ok(())
            })
            .unwrap();
        let db = st.wallet().db();
        assert_eq!(ext_rows(&db.conn), 2);
        let summary = db.get_pq_payment(id).unwrap().unwrap();
        assert!(summary.is_signed());
        let raw: Vec<u8> = db
            .conn
            .query_row(
                "SELECT signed_tx FROM pq_transparent_proposals WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        let tx = Transaction::read(raw.as_slice(), BranchId::Nu8).unwrap();
        assert_eq!(summary.txid, Some(tx.txid()));
        assert_eq!(
            summary.signed_tx_digest,
            Some(sha2::Sha256::digest(&raw).into())
        );
        assert_eq!(
            summary.stored_signed_envelope_digest,
            Some(sha2::Sha256::digest(&reply).into())
        );
        assert_eq!(db.list_pq_payments(None, None, 10).unwrap(), vec![summary]);
        // A signed payment cannot be cancelled in a transaction either.
        assert!(
            !st.wallet_mut()
                .db_mut()
                .transactionally(|db| db.cancel_pq_transparent_payment_in_tx(id))
                .unwrap()
        );
    }

    use crate::wallet::pq_transparent::PqBroadcastAdmission;

    /// Proves and signs a saved Ironwood-funded payment with the account's key and stores it.
    fn sign_and_store(st: &mut State, id: uuid::Uuid, quote: &QuotedPayment, tip: &BlockId) {
        let network = *st.network();
        let mut signed = Pczt::parse(&quote.pczt.serialize(), &network, tip_target(tip)).unwrap();
        signed.finalize_io().unwrap();
        signed
            .prove(&ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap())
            .unwrap();
        let sk = OrchardPoolTester::usk_to_sk(st.test_account().unwrap().usk());
        signed
            .sign_ironwood(&SpendAuthorizingKey::from(sk))
            .unwrap();
        st.wallet_mut()
            .db_mut()
            .store_signed_pq_transparent_payment(id, &signed.serialize(), &[])
            .unwrap();
    }

    fn stored_tx(conn: &Connection, id: uuid::Uuid) -> Vec<u8> {
        conn.query_row(
            "SELECT signed_tx FROM pq_transparent_proposals WHERE id=?1",
            [id],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn recorded_spends(conn: &Connection) -> i64 {
        conn.query_row(
            "SELECT count(*) FROM ironwood_received_note_spends",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn is_incomplete<T>(result: Result<T, SqliteClientError>) -> bool {
        matches!(
            result,
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::DiscoveryIncomplete
            ))
        )
    }

    #[test]
    fn broadcast_admission_commits_with_the_extension_attempt_or_not_at_all() {
        let (mut st, keys, tip) = funded();
        let to = recipient(&st, &keys);
        let (id, quote) = propose(&mut st, &tip, &to).unwrap();
        sign_and_store(&mut st, id, &quote, &tip);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let db = st.wallet_mut().db_mut();
        db.conn
            .execute_batch(
                "CREATE TABLE ext_attempts (
                 txid BLOB NOT NULL, digest BLOB NOT NULL, state TEXT NOT NULL)",
            )
            .unwrap();
        let stored = stored_tx(&db.conn, id);
        let locks_before = locks(&db.conn);
        let attempts = |conn: &Connection| -> i64 {
            conn.query_row("SELECT count(*) FROM ext_attempts", [], |row| row.get(0))
                .unwrap()
        };
        let start = |ext: &crate::ExtensionTransaction<'_>, admitted: &PqBroadcastAdmission| {
            ext.execute(
                "INSERT INTO ext_attempts (txid, digest, state) VALUES (?1, ?2, 'started')",
                params![admitted.txid.as_ref(), &admitted.tx_digest[..]],
            )
        };

        // A failing extension write undoes the engine's spend and change records too.
        let failed: Result<(Vec<u8>, ()), SqliteClientError> =
            rt.block_on(db.pq_transparent_payment_for_broadcast_with_extension(
                id,
                &mut FakeIndex::new("regtest", vec![tip.clone(), tip.clone()]),
                crate::wallet::pq_transparent::PqSenderDiscovery::Complete,
                |ext, admitted| {
                    start(ext, admitted)?;
                    Err(SqliteClientError::AccountUnknown)
                },
            ));
        assert!(matches!(failed, Err(SqliteClientError::AccountUnknown)));
        assert_eq!(recorded_spends(&db.conn), 0);
        assert_eq!(attempts(&db.conn), 0);
        assert_eq!(locks(&db.conn), locks_before);

        // Success returns exactly the stored bytes, after the attempt and spend committed.
        let (raw, admitted) = rt
            .block_on(db.pq_transparent_payment_for_broadcast_with_extension(
                id,
                &mut FakeIndex::new("regtest", vec![tip.clone(), tip.clone()]),
                crate::wallet::pq_transparent::PqSenderDiscovery::Complete,
                |ext, admitted| {
                    start(ext, admitted)?;
                    Ok::<_, SqliteClientError>(admitted.clone())
                },
            ))
            .unwrap();
        assert_eq!(raw, stored);
        let tx = Transaction::read(raw.as_slice(), BranchId::Nu8).unwrap();
        assert_eq!(admitted.txid, tx.txid());
        assert_eq!(
            admitted.tx_digest,
            <[u8; 32]>::from(sha2::Sha256::digest(&raw))
        );
        assert_eq!(admitted.tip, tip);
        assert_eq!(admitted.tx_len, raw.len());
        assert_eq!(attempts(&db.conn), 1);
        assert_eq!(recorded_spends(&db.conn), 1);

        // The wallet moves on after the evidence was gathered: the final check refuses it
        // and the closure never runs.
        let (h, _) = st.generate_empty_block();
        st.scan_cached_blocks(h, 1);
        let db = st.wallet_mut().db_mut();
        let generation =
            discovery::require_public_discovery(&db.conn, db.transparent_ledger_mode).unwrap();
        let moved: Result<(Vec<u8>, ()), SqliteClientError> = db.commit_broadcast(
            id,
            &tip,
            Some(generation),
            super::proposals::CandidateDiscovery::Complete,
            |_, _| -> Result<(), SqliteClientError> {
                panic!("admission must fail before the extension writes")
            },
        );
        assert!(is_incomplete(moved));
        assert_eq!(attempts(&db.conn), 1);
    }

    use crate::wallet::pq_transparent::PqSenderDiscovery;

    /// A funded wallet whose account never provisioned PQ transparent keys, so it has no PQ
    /// account state at all, and the indexed tip at the wallet's tip.
    fn unprovisioned() -> (State, BlockId) {
        let activation = BlockHeight::from_u32(100_000);
        let network = LocalNetwork {
            nu7: Some(activation),
            nu8: Some(activation),
            ..TestBuilder::<(), ()>::DEFAULT_NETWORK
        };
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let received = IronwoodFvk(OrchardPoolTester::test_account_fvk(&st));
        let output = FakeCompactOutput::new(
            &received,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(NOTE),
        );
        let (h, _, _) = st.generate_next_block_multi(&[output]);
        st.scan_cached_blocks(h, 1);
        let mut tip = h;
        for _ in 0..5 {
            let (h, _) = st.generate_empty_block();
            st.scan_cached_blocks(h, 1);
            tip = h;
        }
        let db = st.wallet().db();
        let rows: i64 = db
            .conn
            .query_row("SELECT count(*) FROM pq_transparent_accounts", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0);
        let hash = wallet::get_block_hash(&db.conn, tip).unwrap().unwrap();
        let indexed = BlockId {
            height: u32::from(tip).into(),
            hash: hash.0.to_vec(),
        };
        (st, indexed)
    }

    /// Another wallet's PQ transparent receiver.
    fn external(st: &State) -> Destination {
        Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            st.network().network_type(),
            zcash_address::unified::PqScheme::Bonsai,
            [5; 32],
        ))
    }

    fn propose_with(
        st: &mut State,
        tip: &BlockId,
        to: &Destination,
        discovery: PqSenderDiscovery,
    ) -> Result<(uuid::Uuid, QuotedPayment), SqliteClientError> {
        let account = st.test_account().unwrap().id();
        st.wallet_mut().db_mut().transactionally(|db| {
            db.propose_ironwood_payment_in_tx(
                account,
                tip,
                to,
                PaymentAmount::Exact(Zatoshis::const_from_u64(AMOUNT)),
                ConfirmationsPolicy::MIN,
                &FeeRule::standard(),
                discovery,
            )
        })
    }

    /// Broadcast admission under the narrowed rule, writing nothing else.
    fn narrowed_broadcast<'a>(
        db: &'a mut WalletDb<
            Connection,
            LocalNetwork,
            crate::util::testing::FixedClock,
            zcash_client_backend::data_api::testing::TestRng,
        >,
        id: uuid::Uuid,
        index: &'a mut FakeIndex,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, SqliteClientError>> + 'a {
        async move {
            db.pq_transparent_payment_for_broadcast_with_extension(
                id,
                index,
                PqSenderDiscovery::IronwoodOnly,
                |_, _| Ok::<_, SqliteClientError>(()),
            )
            .await
            .map(|(raw, ())| raw)
        }
    }

    #[test]
    fn an_ironwood_only_payment_needs_no_sender_discovery_but_a_bound_tip() {
        let (mut st, tip) = unprovisioned();
        let to = external(&st);
        let forked = BlockId {
            height: tip.height,
            hash: vec![7; 32],
        };
        // The methods without a policy keep requiring discovery.
        assert!(is_incomplete(propose(&mut st, &tip, &to)));
        assert!(is_incomplete(propose_with(
            &mut st,
            &tip,
            &to,
            PqSenderDiscovery::Complete
        )));
        // The narrowed rule still binds the indexed tip to the wallet's.
        assert!(is_incomplete(propose_with(
            &mut st,
            &forked,
            &to,
            PqSenderDiscovery::IronwoodOnly
        )));
        assert_eq!(locks(&st.wallet().db().conn), vec![(None, None)]);

        let (id, quote) =
            propose_with(&mut st, &tip, &to, PqSenderDiscovery::IronwoodOnly).unwrap();
        assert!(quote.pczt.transparent().inputs().is_empty());
        assert!(quote.pczt.pq_transparent().inputs().is_empty());
        sign_and_store(&mut st, id, &quote, &tip);
        let db = st.wallet_mut().db_mut();
        let stored = stored_tx(&db.conn, id);
        // Signing touched no PQ account state.
        let rows: i64 = db
            .conn
            .query_row("SELECT count(*) FROM pq_transparent_accounts", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let index = |tips: Vec<BlockId>| FakeIndex::new("regtest", tips);
        // Broadcast without the policy still needs the sender's discovery.
        assert!(
            rt.block_on(db.pq_transparent_payment_for_broadcast_with(
                id,
                &mut index(vec![tip.clone(), tip.clone()])
            ))
            .is_err()
        );
        assert_eq!(recorded_spends(&db.conn), 0);
        // The narrowed rule needs no public discovery authority: the index sees only its tip.
        db.transparent_ledger_mode = None;
        // An index on another fork, or whose tip moves, is still refused.
        assert!(is_incomplete(rt.block_on(narrowed_broadcast(
            db,
            id,
            &mut index(vec![forked.clone(), forked.clone()])
        ))));
        assert!(matches!(
            rt.block_on(narrowed_broadcast(
                db,
                id,
                &mut index(vec![tip.clone(), forked.clone()])
            )),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::ChainChanged
            ))
        ));
        assert_eq!(recorded_spends(&db.conn), 0);
        let raw = rt
            .block_on(narrowed_broadcast(
                db,
                id,
                &mut index(vec![tip.clone(), tip.clone()]),
            ))
            .unwrap();
        assert_eq!(raw, stored);
        assert_eq!(recorded_spends(&db.conn), 1);
    }

    #[test]
    fn a_payment_to_the_senders_own_key_still_needs_complete_discovery() {
        let (mut st, keys, tip) = funded();
        let own = recipient(&st, &keys);
        // With discovery complete, the policy changes nothing.
        let (id, _) = propose_with(&mut st, &tip, &own, PqSenderDiscovery::IronwoodOnly).unwrap();
        assert!(
            st.wallet_mut()
                .db_mut()
                .cancel_pq_transparent_payment(id)
                .unwrap()
        );
        // Once coverage is stale, paying an own key is refused, and holds no note.
        st.wallet()
            .db()
            .conn
            .execute("UPDATE pq_transparent_keys SET scanned_start=NULL, scanned_height=NULL, scanned_hash=NULL", [])
            .unwrap();
        assert!(is_incomplete(propose_with(
            &mut st,
            &tip,
            &own,
            PqSenderDiscovery::IronwoodOnly
        )));
        assert_eq!(locks(&st.wallet().db().conn), vec![(None, None)]);
        // Another wallet's receiver is still payable.
        let to = external(&st);
        propose_with(&mut st, &tip, &to, PqSenderDiscovery::IronwoodOnly).unwrap();
    }

    /// Signs and stores an Ironwood-only payment to the account's key 0, which the wallet
    /// has not provisioned, under the narrowed rule. Returns the signer for key 0.
    fn paid_unprovisioned_key<'s>(
        st: &mut State,
        tip: &BlockId,
        seed: &'s secrecy::SecretVec<u8>,
    ) -> (uuid::Uuid, SeedPqSigner<'s>, Destination) {
        let network = *st.network();
        let target = tip_target(tip);
        let mut signer = SeedPqSigner::new(&seed, &network, target).unwrap();
        let index = |n| zakura_pq_keys::PqKeyIndex::new(n).unwrap();
        let keys = signer
            .keygen_public(
                zip32::AccountId::ZERO,
                PqKeyPolicy::first_slice(),
                index(0)..index(1),
            )
            .unwrap();
        let own = Destination::PqTransparent(
            PqTransparentReceiver::from_provisioned_key(&network, &keys[0], target).unwrap(),
        );
        let (id, quote) = propose_with(st, tip, &own, PqSenderDiscovery::IronwoodOnly).unwrap();
        sign_and_store(st, id, &quote, tip);
        (id, signer, own)
    }

    fn key0_issued(conn: &Connection) -> bool {
        conn.query_row(
            "SELECT issued FROM pq_transparent_keys WHERE scope=0 AND key_index=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
    }

    #[test]
    fn a_key_paid_before_provisioning_is_never_issued_as_fresh() {
        let (mut st, tip) = unprovisioned();
        let seed = secrecy::SecretVec::new(st.test_seed().unwrap().expose_secret().clone());
        let (id, mut signer, _) = paid_unprovisioned_key(&mut st, &tip, &seed);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let account = st.test_account().unwrap().id();
        let db = st.wallet_mut().db_mut();
        db.transparent_ledger_mode = None;
        rt.block_on(narrowed_broadcast(
            db,
            id,
            &mut FakeIndex::new("regtest", vec![tip.clone(), tip.clone()]),
        ))
        .unwrap();
        // The wallet provisions key 0 only now.
        super::super::tests::provision_through(db, account, &mut signer, 1);
        assert!(key0_issued(&db.conn));
        assert!(!matches!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            crate::wallet::pq_transparent::IssuedReceiver::Fresh(_)
        ));
    }

    #[test]
    fn evidence_without_authority_admits_only_a_still_exempt_payment() {
        let (mut st, tip) = unprovisioned();
        let seed = secrecy::SecretVec::new(st.test_seed().unwrap().expose_secret().clone());
        let (id, mut signer, _) = paid_unprovisioned_key(&mut st, &tip, &seed);
        let account = st.test_account().unwrap().id();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let db = st.wallet_mut().db_mut();
        db.transparent_ledger_mode = None;
        let mut index = FakeIndex::new("regtest", vec![tip.clone(), tip.clone()]);
        let (tip_seen, generation, discovery) = rt
            .block_on(db.broadcast_evidence(
                id,
                &mut index,
                super::proposals::CandidateDiscovery::Narrowed,
            ))
            .unwrap();
        assert_eq!(generation, None);
        assert_eq!(discovery, super::proposals::CandidateDiscovery::ExemptOnly);
        // Another connection provisions the recipient key and completes its discovery: the
        // payment is no longer exempt, and complete discovery would now pass.
        super::super::tests::provision_through(db, account, &mut signer, 1);
        let account_id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        let scan = coverage::Scan::begin(&db.conn, &db.params.clone(), account_id, &tip).unwrap();
        db.conn
            .execute(
                "UPDATE pq_transparent_keys SET scanned_height=?1,scanned_hash=?2,scanned_start=?3",
                params![tip.height, &tip.hash, u32::from(scan.start)],
            )
            .unwrap();
        let refused: Result<(Vec<u8>, ()), SqliteClientError> =
            db.commit_broadcast(id, &tip_seen, generation, discovery, |_, _| {
                panic!("a payment that lost its exemption is refused before the extension")
            });
        assert!(is_incomplete(refused));
        assert_eq!(recorded_spends(&db.conn), 0);
    }

    #[test]
    fn admission_refuses_signed_bytes_that_are_not_exactly_one_v7_transaction() {
        let (mut st, tip) = unprovisioned();
        let to = external(&st);
        let (id, quote) =
            propose_with(&mut st, &tip, &to, PqSenderDiscovery::IronwoodOnly).unwrap();
        sign_and_store(&mut st, id, &quote, &tip);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let db = st.wallet_mut().db_mut();
        let stored = stored_tx(&db.conn, id);
        let set = |conn: &Connection, raw: &[u8]| {
            conn.execute(
                "UPDATE pq_transparent_proposals SET signed_tx=?1 WHERE id=?2",
                rusqlite::params![raw, id],
            )
            .unwrap();
        };
        let mut trailing = stored.clone();
        trailing.push(0);
        let malformed = stored[..stored.len() / 2].to_vec();
        for bad in [trailing, malformed] {
            set(&db.conn, &bad);
            let refused = rt.block_on(narrowed_broadcast(
                db,
                id,
                &mut FakeIndex::new("regtest", vec![tip.clone(), tip.clone()]),
            ));
            assert!(refused.is_err());
            assert_eq!(recorded_spends(&db.conn), 0);
        }
        set(&db.conn, &stored);
        let raw = rt
            .block_on(narrowed_broadcast(
                db,
                id,
                &mut FakeIndex::new("regtest", vec![tip.clone(), tip.clone()]),
            ))
            .unwrap();
        assert_eq!(raw, stored);
    }

    fn make_ext(conn: &Connection) {
        conn.execute_batch(
            "CREATE TABLE ext_operations (
             payment BLOB NOT NULL, note TEXT NOT NULL CHECK(note != 'fail'))",
        )
        .unwrap();
    }

    fn payments(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM pq_transparent_proposals", [], |r| {
            r.get(0)
        })
        .unwrap()
    }

    #[test]
    fn releasing_an_expired_payment_rolls_back_with_the_extension() {
        let (mut st, tip) = unprovisioned();
        let to = external(&st);
        let account = st.test_account().unwrap().id();
        let (old, _) = propose_with(&mut st, &tip, &to, PqSenderDiscovery::IronwoodOnly).unwrap();
        let db = st.wallet_mut().db_mut();
        make_ext(&db.conn);
        // The saved payment expires; its note lock stays until a proposal releases it.
        db.conn
            .execute(
                "UPDATE pq_transparent_proposals SET expiry_height=1 WHERE id=?1",
                [old],
            )
            .unwrap();
        let held = locks(&db.conn);
        assert_ne!(held, vec![(None, None)]);
        let attempt = |db: &mut WalletDb<Connection, LocalNetwork, _, _>, note: &str| {
            db.transactionally_with_extension::<_, _, SqliteClientError>(|db, ext| {
                let (id, _) = db.propose_ironwood_payment_in_tx(
                    account,
                    &tip,
                    &to,
                    PaymentAmount::Exact(Zatoshis::const_from_u64(AMOUNT)),
                    ConfirmationsPolicy::MIN,
                    &FeeRule::standard(),
                    PqSenderDiscovery::IronwoodOnly,
                )?;
                ext.execute(
                    "INSERT INTO ext_operations (payment, note) VALUES (?1, ?2)",
                    rusqlite::params![id, note],
                )?;
                Ok(id)
            })
        };
        // A failing extension write undoes the release of the expired payment too.
        assert!(attempt(db, "fail").is_err());
        assert_eq!(payments(&db.conn), 1);
        assert!(db.get_pq_payment(old).unwrap().is_some());
        assert_eq!(locks(&db.conn), held);
        let new = attempt(db, "proposed").unwrap();
        assert!(db.get_pq_payment(old).unwrap().is_none());
        assert!(db.get_pq_payment(new).unwrap().is_some());
        assert_eq!(payments(&db.conn), 1);
    }

    /// The wallet's unmined change notes and the txid of the transaction holding them.
    fn pending_change(conn: &Connection) -> Vec<(u64, Vec<u8>)> {
        let mut statement = conn
            .prepare(
                "SELECT n.value, t.txid FROM ironwood_received_notes n
                 JOIN transactions t ON t.id_tx = n.transaction_id
                 WHERE n.is_change AND t.mined_height IS NULL ORDER BY n.id",
            )
            .unwrap();
        statement
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn pending_change_follows_admission_through_rollback_commit_and_reopen() {
        let (mut st, tip) = unprovisioned();
        let to = external(&st);
        let (id, quote) =
            propose_with(&mut st, &tip, &to, PqSenderDiscovery::IronwoodOnly).unwrap();
        assert!(quote.change_value.is_positive());
        sign_and_store(&mut st, id, &quote, &tip);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let db = st.wallet_mut().db_mut();
        db.transparent_ledger_mode = None;
        let admit = |db: &mut WalletDb<Connection, LocalNetwork, _, _>, fail: bool| {
            rt.block_on(db.pq_transparent_payment_for_broadcast_with_extension(
                id,
                &mut FakeIndex::new("regtest", vec![tip.clone(), tip.clone()]),
                PqSenderDiscovery::IronwoodOnly,
                |_, admitted| {
                    if fail {
                        Err(SqliteClientError::AccountUnknown)
                    } else {
                        Ok(admitted.txid)
                    }
                },
            ))
        };
        assert!(pending_change(&db.conn).is_empty());
        assert!(admit(db, true).is_err());
        assert!(pending_change(&db.conn).is_empty());
        let (_, txid) = admit(db, false).unwrap();
        let expected = vec![(quote.change_value.into_u64(), txid.as_ref().to_vec())];
        assert_eq!(pending_change(&db.conn), expected);
        // A copy of the committed database, opened afresh, holds the same change.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reopened.db");
        db.conn
            .execute("VACUUM INTO ?1", [path.to_str().unwrap()])
            .unwrap();
        let reopened = Connection::open(&path).unwrap();
        assert_eq!(pending_change(&reopened), expected);
    }

    #[test]
    fn admission_refuses_a_stored_transaction_of_another_version() {
        let (mut st, tip) = unprovisioned();
        let to = external(&st);
        let (id, quote) =
            propose_with(&mut st, &tip, &to, PqSenderDiscovery::IronwoodOnly).unwrap();
        sign_and_store(&mut st, id, &quote, &tip);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let db = st.wallet_mut().db_mut();
        db.conn
            .execute(
                "UPDATE pq_transparent_proposals SET signed_tx=?1 WHERE id=?2",
                rusqlite::params![
                    crate::wallet::pq_transparent::tests::tx_scoped::v5_transaction(),
                    id
                ],
            )
            .unwrap();
        let refused: Result<(Vec<u8>, ()), SqliteClientError> =
            rt.block_on(db.pq_transparent_payment_for_broadcast_with_extension(
                id,
                &mut FakeIndex::new("regtest", vec![tip.clone(), tip.clone()]),
                PqSenderDiscovery::IronwoodOnly,
                |_, _| panic!("a v5 transaction is refused before the extension"),
            ));
        assert!(refused.is_err());
        assert_eq!(recorded_spends(&db.conn), 0);
        assert!(pending_change(&db.conn).is_empty());
    }
}
