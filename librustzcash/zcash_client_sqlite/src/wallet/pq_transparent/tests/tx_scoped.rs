//! The transaction-scoped payment entry points, payment inspection and funding resolution.

use super::*;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use zcash_client_backend::{
    pq_transparent::payment::{Destination, PaymentAmount},
    proto::service::BlockId,
};
use zcash_primitives::transaction::fees::zip317::FeeRule;
use zcash_protocol::value::Zatoshis;

type Db = WalletDb<
    rusqlite::Connection,
    LocalNetwork,
    crate::util::testing::FixedClock,
    zcash_client_backend::data_api::testing::TestRng,
>;

/// Creates the test extension table, whose CHECK constraint refuses the note `fail`.
pub(crate) fn create_ext_table(conn: &rusqlite::Connection) {
    conn.execute_batch(
        "CREATE TABLE ext_operations (
         payment BLOB NOT NULL, note TEXT NOT NULL CHECK(note != 'fail'))",
    )
    .unwrap();
}

/// Whether `result` failed on the extension table's CHECK constraint, not on an engine error.
pub(crate) fn is_ext_check_failure<T>(result: &Result<T, SqliteClientError>) -> bool {
    matches!(
        result,
        Err(SqliteClientError::DbError(rusqlite::Error::SqliteFailure(e, Some(message))))
            if e.code == rusqlite::ErrorCode::ConstraintViolation
                && message.contains("note != 'fail'")
    )
}

/// The number of extension rows.
pub(crate) fn ext_rows(conn: &rusqlite::Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM ext_operations", [], |row| row.get(0))
        .unwrap()
}

/// A wallet whose new-seed account has
/// discovered its PQ keys at block 12, and holds one 4 ZEC PQ coin.
fn funded() -> (
    tempfile::NamedTempFile,
    Db,
    AccountUuid,
    BlockId,
    zcash_protocol::TxId,
) {
    let network = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    create_ext_table(&db.conn);
    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);

    let account = db
        .transactionally(|db| {
            db.create_account_from_new_seed_in_tx("Regtest", &seed, &birthday, None)
                .map(|(account, _)| account)
        })
        .unwrap();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    db.update_chain_tip(12.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network, 13.into()).unwrap();
    provision_through(&mut db, account, &mut signer, 10);
    let tip = BlockId {
        height: 12,
        hash: vec![1; 32],
    };
    let scan = coverage::Scan::begin(&db.conn, &network, id, &tip).unwrap();
    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET scanned_start=?1,scanned_height=12,scanned_hash=?2",
            params![u32::from(scan.start), &tip.hash],
        )
        .unwrap();
    let funding = index_payment(&db.conn, id, 1, 4_000_000, 12.into(), false);
    (file, db, account, tip, funding)
}

fn propose_in_tx(
    db: &mut WalletDb<crate::SqlTransaction<'_>, &LocalNetwork, impl Sized, impl Sized>,
    account: AccountUuid,
    tip: &BlockId,
) -> Result<uuid::Uuid, SqliteClientError> {
    let recipient = Destination::Legacy {
        network: network().network_type(),
        address: transparent::address::TransparentAddress::PublicKeyHash([2; 20]),
    };
    Ok(db
        .propose_pq_transparent_spend_in_tx(
            account,
            tip,
            vec![],
            &recipient,
            PaymentAmount::Exact(Zatoshis::const_from_u64(1_000_000)),
            crate::wallet::pq_transparent::one_confirmation(),
            &FeeRule::standard(),
        )?
        .0)
}

fn spendable(db: &Db, account: AccountUuid) -> usize {
    db.spendable_pq_transparent_coins(
        account,
        13.into(),
        crate::wallet::pq_transparent::one_confirmation(),
    )
    .unwrap()
    .len()
}

#[test]
fn a_failed_extension_write_rolls_back_the_reservation() {
    let (_file, mut db, account, tip, _) = funded();
    assert_eq!(spendable(&db, account), 1);
    let failed: Result<(), SqliteClientError> = db.transactionally_with_extension(|db, ext| {
        let id = propose_in_tx(db, account, &tip)?;
        // The reservation is visible inside the transaction.
        assert_eq!(db.list_pq_payments(None, None, 10)?.len(), 1);
        ext.execute(
            "INSERT INTO ext_operations (payment, note) VALUES (?1, 'fail')",
            [id],
        )?;
        Ok(())
    });
    assert!(is_ext_check_failure(&failed));
    assert!(db.list_pq_payments(None, None, 10).unwrap().is_empty());
    assert_eq!(spendable(&db, account), 1);
    assert_eq!(ext_rows(&db.conn), 0);

    let id = db
        .transactionally_with_extension::<_, _, SqliteClientError>(|db, ext| {
            let id = propose_in_tx(db, account, &tip)?;
            ext.execute(
                "INSERT INTO ext_operations (payment, note) VALUES (?1, 'proposed')",
                [id],
            )?;
            Ok(id)
        })
        .unwrap();
    assert_eq!(ext_rows(&db.conn), 1);
    assert_eq!(spendable(&db, account), 0);

    // Cancelling in a transaction that then fails keeps the reservation.
    let failed: Result<(), SqliteClientError> = db.transactionally_with_extension(|db, ext| {
        assert!(db.cancel_pq_transparent_payment_in_tx(id)?);
        ext.execute(
            "INSERT INTO ext_operations (payment, note) VALUES (?1, 'fail')",
            [id],
        )?;
        Ok(())
    });
    assert!(is_ext_check_failure(&failed));
    assert!(db.get_pq_payment(id).unwrap().is_some());
    assert_eq!(spendable(&db, account), 0);
    db.transactionally_with_extension::<_, _, SqliteClientError>(|db, ext| {
        assert!(db.cancel_pq_transparent_payment_in_tx(id)?);
        ext.execute("DELETE FROM ext_operations WHERE payment = ?1", [id])?;
        Ok(())
    })
    .unwrap();
    assert!(db.get_pq_payment(id).unwrap().is_none());
    assert_eq!(spendable(&db, account), 1);
    assert_eq!(ext_rows(&db.conn), 0);
}

#[test]
fn inspection_lists_current_and_historical_payments() {
    let (_file, mut db, account, tip, funding) = funded();
    let id = db
        .transactionally_with_extension::<_, _, SqliteClientError>(|db, _| {
            propose_in_tx(db, account, &tip)
        })
        .unwrap();
    let envelope = db
        .pq_payment_envelope(id)
        .unwrap()
        .unwrap()
        .expose_secret()
        .clone();
    let current = db.get_pq_payment(id).unwrap().unwrap();
    assert_eq!(current.account, account);
    assert!(current.has_envelope());
    assert_eq!(
        current.envelope_digest,
        Some(<[u8; 32]>::from(Sha256::digest(&envelope)))
    );
    assert!(!current.is_signed());
    assert_eq!(current.signed_tx_digest, None);
    assert_eq!(current.txid, None);
    assert_eq!(current.reserved_outpoints, 1);
    assert_eq!(current.locked_notes, 0);
    assert_eq!(current.hold_active, Some(true));
    assert!(current.expiry_height.is_some());

    // A payment signed before `pq_transparent_key_path_reset` keeps only its signed bytes,
    // and its expiry is long past.
    let historical = uuid::Uuid::from_bytes([0xff; 16]);
    let id_ref = wallet::get_account_ref(&db.conn, account).unwrap().0;
    db.conn
        .execute(
            "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope, signed_tx)
             VALUES (?1, ?2, 2, X'', X'01')",
            params![historical, id_ref],
        )
        .unwrap();
    let old = db.get_pq_payment(historical).unwrap().unwrap();
    assert!(old.is_signed());
    assert!(!old.has_envelope());
    assert_eq!(old.envelope_digest, None);
    assert_eq!(old.signed_tx_digest, Some(Sha256::digest([1u8]).into()));
    assert_eq!(old.txid, None);
    assert_eq!(old.expiry_height, Some(2.into()));
    assert!(db.pq_payment_envelope(historical).unwrap().is_none());

    // Both are listed, page by page, and the account filter applies.
    let all = db.list_pq_payments(Some(account), None, 10).unwrap();
    assert_eq!(all.len(), 2);
    let first = db.list_pq_payments(None, None, 1).unwrap();
    let second = db.list_pq_payments(None, Some(first[0].id), 1).unwrap();
    assert_eq!(second.len(), 1);
    assert_ne!(first[0].id, second[0].id);
    assert!(
        db.list_pq_payments(None, Some(second[0].id), 1)
            .unwrap()
            .is_empty()
    );
    assert!(
        db.list_pq_payments(Some(AccountUuid::from_uuid(uuid::Uuid::nil())), None, 10)
            .unwrap()
            .is_empty()
    );
    assert!(db.get_pq_payment(uuid::Uuid::nil()).unwrap().is_none());

    // Funding resolves the reserved coin's retained transaction, which spendable coin
    // listing no longer offers.
    assert_eq!(spendable(&db, account), 0);
    let resolved = db.pq_payment_funding(id).unwrap();
    assert_eq!(resolved.transactions.len(), 1);
    assert_eq!(resolved.transactions[0].txid(), funding);
    assert!(resolved.missing.is_empty());
    // The saved request accepts exactly that funding.
    let target = BlockHeight::from_u32(13);
    pczt::v3::Pczt::parse(&envelope, &network(), target)
        .unwrap()
        .verify_spent_coins(&resolved.transactions)
        .unwrap();
    // A reserved outpoint the wallet holds no transaction for is reported missing.
    db.conn
        .execute(
            "INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
             VALUES (?1, 3, ?2)",
            params![[9u8; 32], historical],
        )
        .unwrap();
    let unresolved = db.pq_payment_funding(historical).unwrap();
    assert!(unresolved.transactions.is_empty());
    assert_eq!(
        unresolved.missing,
        vec![transparent::bundle::OutPoint::new([9; 32], 3)]
    );
    assert!(matches!(
        db.pq_payment_funding(uuid::Uuid::nil()),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::UnknownPayment
        ))
    ));
}

fn open(file: &tempfile::NamedTempFile) -> Db {
    WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap()
}

#[test]
fn an_engine_error_after_extension_and_engine_writes_rolls_back_both() {
    let (file, mut db, account, tip, _) = funded();
    let failed: Result<(), SqliteClientError> = db.transactionally_with_extension(|db, ext| {
        ext.execute(
            "INSERT INTO ext_operations (payment, note) VALUES (X'00', 'first')",
            [],
        )?;
        // This reservation succeeds; the second payment finds the only coin reserved.
        propose_in_tx(db, account, &tip)?;
        propose_in_tx(db, account, &tip)?;
        Ok(())
    });
    assert!(matches!(
        failed,
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::InsufficientFunds
        ))
    ));
    drop(db);
    // Neither write survives, as a reopened handle shows.
    let db = open(&file);
    assert_eq!(ext_rows(&db.conn), 0);
    assert!(db.list_pq_payments(None, None, 10).unwrap().is_empty());
    assert_eq!(spendable(&db, account), 1);
}

#[test]
fn committed_payments_and_extension_rows_survive_reopening() {
    let (file, mut db, account, tip, _) = funded();
    let id = db
        .transactionally_with_extension::<_, _, SqliteClientError>(|db, ext| {
            let id = propose_in_tx(db, account, &tip)?;
            ext.execute(
                "INSERT INTO ext_operations (payment, note) VALUES (?1, 'proposed')",
                [id],
            )?;
            Ok(id)
        })
        .unwrap();
    drop(db);
    let db = open(&file);
    assert_eq!(ext_rows(&db.conn), 1);
    assert_eq!(
        db.get_pq_payment(id).unwrap().unwrap().reserved_outpoints,
        1
    );
}

#[test]
fn inspection_reads_one_snapshot_inside_a_caller_transaction() {
    let (file, mut db, account, tip, _) = funded();
    let id = db
        .transactionally_with_extension::<_, _, SqliteClientError>(|db, _| {
            propose_in_tx(db, account, &tip)
        })
        .unwrap();
    // In WAL mode a reader's snapshot coexists with another connection's commit.
    db.conn
        .query_row("PRAGMA journal_mode=WAL", [], |row| row.get::<_, String>(0))
        .unwrap();
    let mut writer = open(&file);
    db.conn.execute_batch("BEGIN").unwrap();
    let before = db.list_pq_payments(None, None, 10).unwrap();
    assert_eq!(before.len(), 1);
    // Another connection cancels the payment while the reader's transaction is open.
    assert!(writer.cancel_pq_transparent_payment(id).unwrap());
    assert_eq!(db.list_pq_payments(None, None, 10).unwrap(), before);
    assert_eq!(db.get_pq_payment(id).unwrap().as_ref(), before.first());
    assert_eq!(db.pq_payment_funding(id).unwrap().transactions.len(), 1);
    db.conn.execute_batch("COMMIT").unwrap();
    assert!(db.get_pq_payment(id).unwrap().is_none());
    assert!(matches!(
        db.pq_payment_funding(id),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::UnknownPayment
        ))
    ));
}

#[test]
fn a_page_is_bounded_and_continues_after_the_cursor() {
    let (_file, db, account, _, _) = funded();
    let id_ref = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let count = MAX_PQ_PAYMENT_PAGE + 5;
    for n in 0..count {
        let mut bytes = [0u8; 16];
        bytes[12..].copy_from_slice(&n.to_be_bytes());
        db.conn
            .execute(
                "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope)
                 VALUES (?1, ?2, 2, X'00')",
                params![uuid::Uuid::from_bytes(bytes), id_ref],
            )
            .unwrap();
    }
    let first = db.list_pq_payments(None, None, u32::MAX).unwrap();
    assert_eq!(first.len(), MAX_PQ_PAYMENT_PAGE as usize);
    let rest = db
        .list_pq_payments(Some(account), first.last().map(|p| p.id), u32::MAX)
        .unwrap();
    assert_eq!(rest.len(), 5);
    assert!(rest[0].id > first.last().unwrap().id);
    // Expired unsigned rows are listed, with an inactive hold.
    assert_eq!(rest[0].hold_active, Some(false));
}

/// A transaction with one input from elsewhere and one P2PKH output of `value` to `pkh`.
pub(crate) fn p2pkh_transaction(
    version: zcash_primitives::transaction::TxVersion,
    branch: zcash_protocol::consensus::BranchId,
    value: u64,
    pkh: [u8; 20],
) -> zcash_primitives::transaction::Transaction {
    use transparent::{
        address::Script,
        bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
    };
    use zcash_primitives::transaction::TransactionData;
    let bundle = Bundle {
        vin: vec![TxIn::from_parts(
            OutPoint::new([3; 32], 0),
            Script::default(),
            u32::MAX,
        )],
        vout: vec![TxOut::new(
            Zatoshis::from_u64(value).unwrap(),
            transparent::address::TransparentAddress::PublicKeyHash(pkh)
                .script()
                .into(),
        )],
        authorization: Authorized,
    };
    TransactionData::<zcash_primitives::transaction::Authorized>::from_parts(
        version,
        branch,
        0,
        12.into(),
        Some(bundle),
        None,
        None,
        None,
    )
    .freeze()
    .unwrap()
}

/// A v5 transaction with one transparent output, which an NU8 read also accepts.
pub(crate) fn v5_transaction() -> Vec<u8> {
    let tx = p2pkh_transaction(
        zcash_primitives::transaction::TxVersion::V5,
        zcash_protocol::consensus::BranchId::Nu6,
        1000,
        [4; 20],
    );
    let mut raw = vec![];
    tx.write(&mut raw).unwrap();
    raw
}

#[test]
fn a_txid_is_reported_only_for_exactly_one_v7_transaction() {
    let (_file, db, account, _, funding) = funded();
    let id_ref = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let valid: Vec<u8> = db
        .conn
        .query_row(
            "SELECT raw FROM pq_transparent_transactions WHERE txid=?1",
            [funding.as_ref()],
            |row| row.get(0),
        )
        .unwrap();
    let mut trailing = valid.clone();
    trailing.push(0);
    let other_version = v5_transaction();
    // An NU8 read alone would accept the v5 transaction and the trailing bytes.
    assert!(
        zcash_primitives::transaction::Transaction::read(
            other_version.as_slice(),
            zcash_protocol::consensus::BranchId::Nu8
        )
        .is_ok()
    );
    let cases: [(&[u8], Option<zcash_protocol::TxId>); 4] = [
        (&valid, Some(funding)),
        (&trailing, None),
        (&other_version, None),
        (&[1, 2, 3], None),
    ];
    for (n, (raw, txid)) in cases.into_iter().enumerate() {
        let id = uuid::Uuid::from_bytes([n as u8 + 1; 16]);
        db.conn
            .execute(
                "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope, signed_tx)
                 VALUES (?1, ?2, 2, X'', ?3)",
                params![id, id_ref, raw],
            )
            .unwrap();
        let summary = db.get_pq_payment(id).unwrap().unwrap();
        assert!(summary.is_signed());
        assert_eq!(summary.txid, txid, "case {n}");
        assert_eq!(summary.signed_tx_digest, Some(Sha256::digest(raw).into()));
    }
}

#[test]
fn funding_resolution_reads_the_wallets_stored_copy_mined_or_not() {
    let (_file, mut db, account, tip, _) = funded();
    let id = db
        .transactionally_with_extension::<_, _, SqliteClientError>(|db, _| {
            propose_in_tx(db, account, &tip)
        })
        .unwrap();
    let id_ref = wallet::get_account_ref(&db.conn, account).unwrap().0;
    // A real P2PKH legacy funding transaction the ordinary wallet stored, and two
    // reservations of the payment on it: one of its output, one of an output it does not have.
    let tx = p2pkh_transaction(
        zcash_primitives::transaction::TxVersion::V5,
        zcash_protocol::consensus::BranchId::for_height(&network(), 12.into()),
        1_000_000,
        [6; 20],
    );
    let legacy = tx.txid();
    let mut raw = vec![];
    tx.write(&mut raw).unwrap();
    assert!(
        tx.transparent_bundle().unwrap().vout[0]
            .recipient_address()
            .is_some_and(|a| matches!(
                a,
                transparent::address::TransparentAddress::PublicKeyHash(_)
            ))
    );
    let _ = id_ref;
    wallet::put_tx_data(&db.conn, &tx, None, None, None, 12.into()).unwrap();
    db.conn
        .execute(
            "UPDATE transactions SET mined_height=12 WHERE txid=?1",
            [legacy.as_ref()],
        )
        .unwrap();
    for index in [0u32, 99] {
        db.conn
            .execute(
                "INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
                 VALUES (?1, ?2, ?3)",
                params![legacy.as_ref(), index, id],
            )
            .unwrap();
    }
    let txids = |db: &Db| -> Vec<zcash_protocol::TxId> {
        let mut found: Vec<_> = db
            .pq_payment_funding(id)
            .unwrap()
            .transactions
            .iter()
            .map(|tx| tx.txid())
            .collect();
        found.sort();
        found
    };
    // The PQ coin's indexed copy and the legacy copy, once each though it is reserved twice,
    // and the reservation of a missing output still resolves: the evidence is identity only.
    let both = txids(&db);
    assert_eq!(both.len(), 2);
    assert!(both.contains(&legacy));
    // A rewind clears the mined height but keeps the bytes.
    db.conn
        .execute(
            "UPDATE transactions SET mined_height=NULL, block=NULL WHERE txid=?1",
            [legacy.as_ref()],
        )
        .unwrap();
    assert_eq!(txids(&db), both);
    // A stored copy with bytes after the transaction is damage, mined or retained unmined.
    let mut trailing = raw.clone();
    trailing.push(0);
    for mined in [Some(12u32), None] {
        db.conn
            .execute(
                "UPDATE transactions SET raw=?2, mined_height=?3 WHERE txid=?1",
                params![legacy.as_ref(), &trailing, mined],
            )
            .unwrap();
        assert!(matches!(
            db.pq_payment_funding(id),
            Err(SqliteClientError::CorruptedData(_))
        ));
    }
    db.conn
        .execute(
            "UPDATE transactions SET raw=?2, mined_height=NULL WHERE txid=?1",
            params![legacy.as_ref(), &raw],
        )
        .unwrap();
    assert_eq!(txids(&db), both);
    // The PQ request still checks its own coin against that evidence.
    let envelope = db.pq_payment_envelope(id).unwrap().unwrap();
    pczt::v3::Pczt::parse(envelope.expose_secret(), &network(), 13.into())
        .unwrap()
        .verify_spent_coins(&db.pq_payment_funding(id).unwrap().transactions)
        .unwrap();
    // A malformed stored copy, or one with another id, is damage rather than missing.
    db.conn
        .execute(
            "UPDATE transactions SET raw=X'00' WHERE txid=?1",
            [legacy.as_ref()],
        )
        .unwrap();
    assert!(db.pq_payment_funding(id).is_err());
    db.conn
        .execute(
            "UPDATE transactions SET raw=?2 WHERE txid=?1",
            params![legacy.as_ref(), v5_transaction()],
        )
        .unwrap();
    assert!(matches!(
        db.pq_payment_funding(id),
        Err(SqliteClientError::CorruptedData(_))
    ));
    // Without any stored copy the outpoints are reported missing.
    db.conn
        .execute("DELETE FROM transactions WHERE txid=?1", [legacy.as_ref()])
        .unwrap();
    let funding = db.pq_payment_funding(id).unwrap();
    assert_eq!(funding.transactions.len(), 1);
    assert_eq!(
        funding.missing,
        vec![
            transparent::bundle::OutPoint::new(*legacy.as_ref(), 0),
            transparent::bundle::OutPoint::new(*legacy.as_ref(), 99),
        ]
    );
}

#[test]
fn a_summary_reports_the_hold_at_the_expiry_and_settlement_boundaries() {
    let (_file, mut db, account, tip, _) = funded();
    let id = db
        .transactionally_with_extension::<_, _, SqliteClientError>(|db, _| {
            propose_in_tx(db, account, &tip)
        })
        .unwrap();
    let set = |db: &Db, expiry: u32, signed: bool, target: Option<u32>| {
        db.conn
            .execute(
                "UPDATE pq_transparent_proposals SET expiry_height=?2,
                 signed_tx=CASE WHEN ?3 THEN X'00' ELSE NULL END WHERE id=?1",
                params![id, expiry, signed],
            )
            .unwrap();
        db.conn.execute("DELETE FROM scan_queue", []).unwrap();
        if let Some(target) = target {
            // The tip is the block below the target.
            db.conn
                .execute(
                    "INSERT INTO scan_queue (block_range_start, block_range_end, priority)
                     VALUES (1, ?1, 10)",
                    [target],
                )
                .unwrap();
        }
        db.get_pq_payment(id).unwrap().unwrap().hold_active
    };
    let e = 50;
    // Unsigned: held through the expiry height, released one block later.
    assert_eq!(set(&db, e, false, Some(e)), Some(true));
    assert_eq!(set(&db, e, false, Some(e + 1)), Some(false));
    // Signed: held through the settlement depth after expiry.
    assert_eq!(set(&db, e, true, Some(e + 1)), Some(true));
    assert_eq!(set(&db, e, true, Some(e + 1000)), Some(true));
    assert_eq!(set(&db, e, true, Some(e + 1001)), Some(false));
    // A payment that never expires is always held.
    assert_eq!(set(&db, 0, false, Some(1_000_000)), Some(true));
    assert_eq!(db.get_pq_payment(id).unwrap().unwrap().expiry_height, None);
    // With no known tip the hold is unknown.
    assert_eq!(set(&db, e, true, None), None);
    let _ = &mut db;
}

#[test]
fn a_new_seed_account_commits_or_rolls_back_with_the_extension() {
    let network = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    create_ext_table(&db.conn);
    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    // A failing extension write undoes the account too.
    let failed: Result<_, SqliteClientError> = db.transactionally_with_extension(|db, ext| {
        let (account, _) =
            db.create_account_from_new_seed_in_tx("Regtest", &seed, &birthday, None)?;
        ext.execute(
            "INSERT INTO ext_operations (payment, note) VALUES (?1, 'fail')",
            [account.expose_uuid()],
        )?;
        Ok(account)
    });
    assert!(is_ext_check_failure(&failed));
    assert!(wallet::get_account_ids(&db.conn).unwrap().is_empty());
    assert_eq!(ext_rows(&db.conn), 0);

    let account = db
        .transactionally_with_extension::<_, _, SqliteClientError>(|db, ext| {
            let (account, _) =
                db.create_account_from_new_seed_in_tx("Regtest", &seed, &birthday, None)?;
            ext.execute(
                "INSERT INTO ext_operations (payment, note) VALUES (?1, 'account')",
                [account.expose_uuid()],
            )?;
            Ok(account)
        })
        .unwrap();
    assert_eq!(ext_rows(&db.conn), 1);
    // A new seed may issue before its first scan.
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let skip: bool = db
        .conn
        .query_row(
            "SELECT NOT initial_scan_required FROM pq_transparent_accounts WHERE account_id=?1",
            [id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(skip);
}
