//! Entry points for applications that compose PQ transparent payments with their own
//! records in one wallet transaction, and read-only inspection of saved payments.
//!
//! Each `*_in_tx` method runs the same selection, witness, expiry, locking and reservation
//! code as its self-committing counterpart, but inside a transaction the caller opened with
//! [`WalletDb::transactionally_with_extension`]. Nothing is committed until the caller's
//! closure returns `Ok`, so an extension write that fails after the engine reserved inputs
//! rolls the reservation back too.
//!
//! # Errors abort the transaction
//!
//! An `*_in_tx` method that fails may already have written part of its effects, as its
//! self-committing counterpart does inside its own transaction: an account import may have
//! upgraded a viewing key, or a reservation may hold some of its outpoints. Those writes are
//! undone only because the counterpart's transaction rolls back. The same holds here, so a
//! caller must propagate every error from these methods out of the closure, never catch it
//! and return `Ok`. None of them offers method-level recovery inside a transaction.

use std::borrow::{Borrow, BorrowMut};

use rusqlite::{Connection, OptionalExtension};
use secrecy::SecretVec;
use sha2::{Digest, Sha256};
use transparent::bundle::OutPoint;
use uuid::Uuid;
use zcash_client_backend::{
    data_api::wallet::ConfirmationsPolicy,
    pq_transparent::history::PqIndex,
    pq_transparent::payment::{Destination, PaymentAmount, QuotedPayment, SelectedCoin},
    proto::service::BlockId,
};
use zcash_primitives::transaction::{Transaction, TxVersion, fees::zip317::FeeRule};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, BranchId, Parameters},
};

use super::{coins, invalid};
use crate::{
    AccountUuid, ExtensionTransaction, SqlTransaction, WalletDb,
    error::{PqTransparentWalletError, SqliteClientError},
    wallet,
};

impl<P: Parameters + Clone, CL, R> WalletDb<SqlTransaction<'_>, &P, CL, R> {
    /// [`WalletDb::propose_ironwood_payment`] inside the caller's wallet transaction.
    ///
    /// The returned proving request contains the account's full viewing key. Share it only
    /// with a trusted prover. Any error must abort the enclosing transaction; see the
    /// [module documentation](self).
    #[cfg(feature = "orchard")]
    pub fn propose_ironwood_payment_in_tx(
        &mut self,
        account: AccountUuid,
        indexed_tip: &BlockId,
        recipient: &Destination,
        amount: PaymentAmount,
        confirmations: ConfirmationsPolicy,
        rule: &FeeRule,
    ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
        super::notes::check_ironwood_recipient(recipient)?;
        self.propose_ironwood_payment_within(
            account,
            indexed_tip,
            recipient,
            amount,
            confirmations,
            rule,
            false,
        )
    }

    /// [`WalletDb::propose_ironwood_payment_with_policy`] inside the caller's wallet
    /// transaction. The returned proving request contains the account's full viewing key.
    /// Any error must abort the enclosing transaction; see the [module documentation](self).
    #[cfg(feature = "orchard")]
    #[allow(clippy::too_many_arguments)]
    pub fn propose_ironwood_payment_with_policy_in_tx(
        &mut self,
        account: AccountUuid,
        indexed_tip: &BlockId,
        recipient: &Destination,
        amount: PaymentAmount,
        confirmations: ConfirmationsPolicy,
        rule: &FeeRule,
        discovery: PqSenderDiscovery,
    ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
        super::notes::check_ironwood_recipient(recipient)?;
        self.propose_ironwood_payment_within(
            account,
            indexed_tip,
            recipient,
            amount,
            confirmations,
            rule,
            discovery.narrowed(),
        )
    }

    /// [`WalletDb::propose_pq_transparent_spend`] inside the caller's wallet transaction.
    /// Any error must abort the enclosing transaction; see the [module documentation](self).
    #[allow(clippy::too_many_arguments)]
    pub fn propose_pq_transparent_spend_in_tx(
        &mut self,
        account: AccountUuid,
        indexed_tip: &BlockId,
        legacy_inputs: Vec<SelectedCoin>,
        recipient: &Destination,
        amount: PaymentAmount,
        confirmations: ConfirmationsPolicy,
        rule: &FeeRule,
    ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
        super::selection::check_legacy_inputs(&legacy_inputs)?;
        self.propose_pq_transparent_spend_within(
            account,
            indexed_tip,
            legacy_inputs,
            recipient,
            amount,
            confirmations,
            rule,
        )
    }
}

impl<P: Parameters, CL, R> WalletDb<SqlTransaction<'_>, &P, CL, R> {
    /// [`WalletDb::store_signed_pq_transparent_payment`] inside the caller's wallet
    /// transaction. Do expensive proving before opening the transaction. Any error must abort
    /// the enclosing transaction; see the [module documentation](self).
    pub fn store_signed_pq_transparent_payment_in_tx(
        &mut self,
        id: Uuid,
        signed_envelope: &[u8],
        funding: &[Transaction],
    ) -> Result<(), SqliteClientError> {
        self.store_signed_pq_transparent_payment_within(id, signed_envelope, funding)
    }

    /// [`WalletDb::cancel_pq_transparent_payment`] inside the caller's wallet transaction,
    /// with the same caveats about signing requests that left the wallet. Any error must abort
    /// the enclosing transaction; see the [module documentation](self).
    pub fn cancel_pq_transparent_payment_in_tx(
        &mut self,
        id: Uuid,
    ) -> Result<bool, SqliteClientError> {
        self.cancel_pq_transparent_payment_within(id)
    }
}

impl<P: Parameters, CL: crate::util::Clock, R: rand_core::Rng>
    WalletDb<SqlTransaction<'_>, &P, CL, R>
{
    /// [`WalletDb::create_account_from_new_seed`] inside the caller's wallet transaction.
    /// Any error must abort the enclosing transaction: a failed import may already have
    /// upgraded an existing account's viewing key. See the [module documentation](self).
    pub fn create_account_from_new_seed_in_tx(
        &mut self,
        account_name: &str,
        seed: &secrecy::SecretVec<u8>,
        birthday: &zcash_client_backend::data_api::AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<(AccountUuid, zcash_keys::keys::UnifiedSpendingKey), SqliteClientError> {
        self.create_account_from_new_seed_within(account_name, seed, birthday, key_source)
    }
}

/// The most payments one [`WalletDb::list_pq_payments`] call returns. A larger `limit` is
/// reduced to it.
pub const MAX_PQ_PAYMENT_PAGE: u32 = 100;

/// A saved PQ transparent payment as recorded by the wallet, without its signing request.
///
/// Historical rows are included as stored: a payment signed before the
/// `pq_transparent_key_path_reset` migration keeps its signed transaction but no request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqPaymentSummary {
    /// The wallet's identifier for the payment.
    pub id: Uuid,
    /// The account the payment spends from.
    pub account: AccountUuid,
    /// The expiry height of the signing request, or `None` for a request without one.
    pub expiry_height: Option<BlockHeight>,
    /// Whether the wallet still holds the signing request. Use
    /// [`WalletDb::pq_payment_envelope`] to read it.
    pub envelope_retained: bool,
    /// SHA-256 of the stored signing request, when retained.
    pub envelope_digest: Option<[u8; 32]>,
    /// Whether signed transaction bytes are stored. The wallet stores them only after
    /// verifying a signed reply, but this flag reports their presence: historical or damaged
    /// rows are not verified again here. See `txid`.
    pub signed: bool,
    /// SHA-256 of the signed envelope that [`WalletDb::store_signed_pq_transparent_payment`]
    /// stored first, as the wallet received it. If the caller completed proving before
    /// storing, this is not the digest of an external signer's original reply.
    pub stored_signed_envelope_digest: Option<[u8; 32]>,
    /// SHA-256 of the exact stored signed transaction bytes the wallet returns for broadcast.
    pub signed_tx_digest: Option<[u8; 32]>,
    /// The signed transaction's id, only when the stored bytes are exactly one NU8 v7
    /// transaction with nothing after it. `None` for unsigned, malformed or other-version
    /// bytes.
    pub txid: Option<TxId>,
    /// The block whose Ironwood tree anchors the payment's note witnesses.
    pub ironwood_anchor_height: Option<BlockHeight>,
    /// Consensus outpoints the payment reserves.
    pub reserved_outpoints: usize,
    /// Ironwood notes locked to the payment.
    pub locked_notes: usize,
    /// Whether the payment's reservation is current at the wallet's next block, by the same
    /// rule that releases expired payments. `None` when the chain tip is unknown.
    pub hold_active: Option<bool>,
}

/// The funding transactions the wallet retains for a saved payment's reserved coins.
///
/// The evidence is identity-checked only: each transaction's id matches the reserved
/// outpoint's txid. It does not show that the reserved output exists or that its value,
/// script or commitment match the signing request. Before signing, check the request
/// against these transactions with [`pczt::v3::Pczt::verify_spent_coins`], which
/// [`WalletDb::store_signed_pq_transparent_payment`] repeats when storing the reply.
#[derive(Debug)]
pub struct PqPaymentFunding {
    /// One transaction per distinct funding txid.
    pub transactions: Vec<Transaction>,
    /// Reserved outpoints whose funding transaction the wallet does not hold.
    pub missing: Vec<OutPoint>,
}

/// The stored bytes' transaction id, if they are exactly one NU8 v7 transaction.
pub(super) fn strict_v7_txid(raw: &[u8]) -> Option<TxId> {
    let mut bytes = raw;
    let tx = Transaction::read(&mut bytes, BranchId::Nu8).ok()?;
    (bytes.is_empty() && tx.version() == TxVersion::V7 && tx.consensus_branch_id() == BranchId::Nu8)
        .then(|| tx.txid())
}

/// The page's columns. `:target_height` may be NULL when the chain tip is unknown.
fn summary_select() -> String {
    format!(
        "SELECT p.id, a.uuid, p.expiry_height, p.envelope, p.signed_tx,
            p.signed_reply_digest, p.ironwood_anchor_height,
            (SELECT count(*) FROM transparent_outpoint_reservations r WHERE r.proposal_id = p.id),
            CASE WHEN :target_height IS NULL THEN NULL ELSE ({}) END
         FROM pq_transparent_proposals p JOIN accounts a ON a.id = p.account_id",
        wallet::transparent_reservations::active_reservation()
    )
}

/// Reads summaries for the rows `query` selects, counting the page's note locks in one pass.
fn summaries(
    conn: &Connection,
    query: &str,
    params: &[(&str, &dyn rusqlite::ToSql)],
) -> Result<Vec<PqPaymentSummary>, SqliteClientError> {
    let mut statement = conn.prepare_cached(query)?;
    let mut rows = statement.query(params)?;
    let mut page = Vec::new();
    while let Some(row) = rows.next()? {
        let expiry: u32 = row.get(2)?;
        let envelope: Vec<u8> = row.get(3)?;
        let signed_tx: Option<Vec<u8>> = row.get(4)?;
        let digest = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
        page.push(PqPaymentSummary {
            id: row.get(0)?,
            account: AccountUuid::from_uuid(row.get(1)?),
            expiry_height: (expiry != 0).then(|| BlockHeight::from_u32(expiry)),
            envelope_retained: !envelope.is_empty(),
            envelope_digest: (!envelope.is_empty()).then(|| digest(&envelope)),
            signed: signed_tx.is_some(),
            stored_signed_envelope_digest: row.get(5)?,
            signed_tx_digest: signed_tx.as_deref().map(digest),
            txid: signed_tx.as_deref().and_then(strict_v7_txid),
            ironwood_anchor_height: row.get::<_, Option<u32>>(6)?.map(BlockHeight::from_u32),
            reserved_outpoints: row.get(7)?,
            locked_notes: 0,
            hold_active: row.get(8)?,
        });
    }
    if page.is_empty() {
        return Ok(page);
    }
    // One pass over the note table for the whole page: every payment's lock owner starts with
    // the same prefix and ends with the payment's id.
    let mut locks = conn.prepare_cached(
        "SELECT lock_owner, count(*) FROM ironwood_received_notes
         WHERE substr(lock_owner, 1, 16) = ?1 GROUP BY lock_owner",
    )?;
    let mut rows = locks.query([&super::proposals::LOCK_OWNER_PREFIX[..]])?;
    while let Some(row) = rows.next()? {
        let owner: Vec<u8> = row.get(0)?;
        let count: usize = row.get(1)?;
        if let Some(summary) = page
            .iter_mut()
            .find(|s| super::proposals::lock_owner(s.id).as_bytes()[..] == owner[..])
        {
            summary.locked_notes = count;
        }
    }
    Ok(page)
}

/// The wallet's next block height, through the wallet's own helper.
fn next_target(conn: &Connection) -> Result<Option<u32>, SqliteClientError> {
    Ok(wallet::mempool_height(conn)?.map(|target| u32::from(BlockHeight::from(target))))
}

impl<C: Borrow<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Lists saved payments in ascending id order, starting after `after`, at most `limit` of
    /// them (reduced to [`MAX_PQ_PAYMENT_PAGE`]), optionally only those of `account`. Pass the
    /// last returned id as `after` to read the next page. Signed, expired and historical
    /// payments are all included; nothing here depends on the payment still being signable at
    /// the current height.
    ///
    /// Each call reads one database snapshot, starting one when necessary and reusing an
    /// enclosing transaction. Pages read by separate autocommit calls can reflect different
    /// states; read every page inside one caller-owned transaction, such as
    /// [`WalletDb::transactionally`], when they must agree.
    pub fn list_pq_payments(
        &self,
        account: Option<AccountUuid>,
        after: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<PqPaymentSummary>, SqliteClientError> {
        let limit = limit.min(MAX_PQ_PAYMENT_PAGE);
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            let target = next_target(conn)?;
            let account = account.map(|a| a.expose_uuid());
            let filter = if account.is_some() {
                " AND a.uuid = :account"
            } else {
                ""
            };
            let mut params: Vec<(&str, &dyn rusqlite::ToSql)> =
                vec![(":target_height", &target), (":limit", &limit)];
            if let Some(account) = account.as_ref() {
                params.push((":account", account));
            }
            // A continuation page seeks the primary key directly.
            let query = match after.as_ref() {
                Some(after) => {
                    params.push((":after", after));
                    format!(
                        "{} WHERE p.id > :after{filter} ORDER BY p.id LIMIT :limit",
                        summary_select()
                    )
                }
                None => format!(
                    "{} WHERE 1{filter} ORDER BY p.id LIMIT :limit",
                    summary_select()
                ),
            };
            summaries(conn, &query, &params)
        })
    }

    /// Returns one saved payment, or `None` if the wallet has no payment with this id. Reads
    /// one snapshot, as [`Self::list_pq_payments`] does.
    pub fn get_pq_payment(&self, id: Uuid) -> Result<Option<PqPaymentSummary>, SqliteClientError> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            let target = next_target(conn)?;
            Ok(summaries(
                conn,
                &format!("{} WHERE p.id = :id", summary_select()),
                &[(":target_height", &target), (":id", &id)],
            )?
            .pop())
        })
    }

    /// Returns the saved signing request, in a container that does not print it. It is
    /// sensitive: an Ironwood-funded request holds the account's full viewing key. `None` if
    /// the payment is unknown or its request was discarded.
    pub fn pq_payment_envelope(
        &self,
        id: Uuid,
    ) -> Result<Option<SecretVec<u8>>, SqliteClientError> {
        Ok(self
            .conn
            .borrow()
            .query_row(
                "SELECT envelope FROM pq_transparent_proposals WHERE id = ?1 AND length(envelope) > 0",
                [id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?
            .map(SecretVec::new))
    }

    /// Returns the retained funding transactions of the coins a saved payment reserves, so
    /// a signer can authenticate them without the network. The coins are reserved, so
    /// [`WalletDb::spendable_pq_transparent_coins`] no longer lists them. A payment that
    /// spends Ironwood notes reserves no coins and needs no funding.
    ///
    /// Each transaction comes from PQ discovery's indexed copy, or else from the wallet's own
    /// stored copy, mined or not (a rewind keeps the bytes), loaded as the wallet loads any
    /// stored transaction. The result is identity-checked evidence only; see
    /// [`PqPaymentFunding`]. Reads one snapshot.
    pub fn pq_payment_funding(&self, id: Uuid) -> Result<PqPaymentFunding, SqliteClientError> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            let known: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM pq_transparent_proposals WHERE id = ?1)",
                [id],
                |row| row.get(0),
            )?;
            if !known {
                return Err(PqTransparentWalletError::UnknownPayment.into());
            }
            let outpoints = conn
                .prepare_cached(
                    "SELECT txid, output_index FROM transparent_outpoint_reservations
                     WHERE proposal_id = ?1 ORDER BY txid, output_index",
                )?
                .query_map([id], |row| {
                    Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, u32>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut transactions: Vec<Transaction> = Vec::new();
            let mut missing = Vec::new();
            for (txid, index) in outpoints {
                if transactions.iter().any(|tx| tx.txid().as_ref() == &txid) {
                    continue;
                }
                match retained_funding(conn, &self.params, &txid)? {
                    Some(tx) => transactions.push(tx),
                    None => missing.push(OutPoint::new(txid, index)),
                }
            }
            Ok(PqPaymentFunding {
                transactions,
                missing,
            })
        })
    }
}

/// PQ discovery's indexed copy first, then the wallet's stored copy through the wallet's own
/// transaction loader. A stored copy whose id differs from the outpoint's is damage.
fn retained_funding<P: Parameters>(
    conn: &Connection,
    params: &P,
    txid: &[u8; 32],
) -> Result<Option<Transaction>, SqliteClientError> {
    let indexed: Option<Vec<u8>> = conn
        .query_row(
            "SELECT raw FROM pq_transparent_transactions WHERE txid = ?1",
            [txid],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(raw) = indexed {
        return coins::read_funding(&raw, txid).map(Some);
    }
    match wallet::get_transaction(conn, params, TxId::from_bytes(*txid))? {
        Some((_, tx)) if tx.txid().as_ref() == txid => Ok(Some(tx)),
        Some(_) => Err(invalid(
            "stored funding transaction does not match its outpoint",
        )),
        None => Ok(None),
    }
}

/// What final broadcast admission validated, handed to the caller's extension closure
/// before the wallet commits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqBroadcastAdmission {
    /// The saved payment.
    pub id: Uuid,
    /// The id of the signed transaction.
    pub txid: TxId,
    /// SHA-256 of the exact bytes that are returned for broadcast.
    pub tx_digest: [u8; 32],
    /// The index tip the network checks observed.
    pub tip: BlockId,
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// [`WalletDb::pq_transparent_payment_for_broadcast_with`], with its final step sharing
    /// one wallet transaction with the caller's extension writes.
    ///
    /// The index evidence (server info, and the tip read before and after the candidate and
    /// legacy funding checks) is gathered outside any wallet transaction by the same code as
    /// the method without an extension. Then one transaction rechecks the transparent policy
    /// generation and runs the same final candidate check, which revalidates the payment,
    /// sender discovery against the observed tip, funding, and Ironwood notes and anchor,
    /// and records the spend and pending change. `record` then receives the extension handle
    /// and what was admitted, for example to record a submission attempt. The signed bytes
    /// are returned only after that transaction commits. If any step fails, `record`
    /// included, nothing is recorded.
    pub async fn pq_transparent_payment_for_broadcast_with_extension<F, A, E>(
        &mut self,
        id: Uuid,
        client: &mut impl PqIndex,
        record: F,
    ) -> Result<(Vec<u8>, A), E>
    where
        F: FnOnce(&ExtensionTransaction<'_>, &PqBroadcastAdmission) -> Result<A, E>,
        E: From<SqliteClientError> + From<rusqlite::Error>,
    {
        self.pq_transparent_payment_for_broadcast_with_policy(
            id,
            client,
            PqSenderDiscovery::Complete,
            record,
        )
        .await
    }

    /// [`Self::pq_transparent_payment_for_broadcast_with_extension`] under a sender-discovery
    /// policy. See [`PqSenderDiscovery::IronwoodOnly`]. Pass `|_, _| Ok(())` as `record` to
    /// write nothing else.
    pub async fn pq_transparent_payment_for_broadcast_with_policy<F, A, E>(
        &mut self,
        id: Uuid,
        client: &mut impl PqIndex,
        discovery: PqSenderDiscovery,
        record: F,
    ) -> Result<(Vec<u8>, A), E>
    where
        F: FnOnce(&ExtensionTransaction<'_>, &PqBroadcastAdmission) -> Result<A, E>,
        E: From<SqliteClientError> + From<rusqlite::Error>,
    {
        let narrowed = discovery.narrowed();
        let (tip, generation) = self.broadcast_evidence(id, client, narrowed).await?;
        self.commit_broadcast(id, &tip, generation, narrowed, record)
    }

    /// The final, transactional step of broadcast admission.
    pub(super) fn commit_broadcast<F, A, E>(
        &mut self,
        id: Uuid,
        tip: &BlockId,
        generation: Option<u64>,
        narrowed: bool,
        record: F,
    ) -> Result<(Vec<u8>, A), E>
    where
        F: FnOnce(&ExtensionTransaction<'_>, &PqBroadcastAdmission) -> Result<A, E>,
        E: From<SqliteClientError> + From<rusqlite::Error>,
    {
        self.transactionally_with_extension(|db, ext| {
            // Another wallet handle may have changed the policy while the RPCs were in flight.
            if let Some(generation) = generation {
                super::discovery::check_public_dispatch(db.conn.0, generation)?;
            }
            let (_, raw) = db.broadcast_candidate_within(id, tip, true, narrowed)?;
            let tx = Transaction::read(raw.as_slice(), BranchId::Nu8)
                .map_err(SqliteClientError::from)?;
            let admission = PqBroadcastAdmission {
                id,
                txid: tx.txid(),
                tx_digest: Sha256::digest(&raw).into(),
                tip: tip.clone(),
            };
            let recorded = record(ext, &admission)?;
            Ok((raw, recorded))
        })
    }
}

/// How much of the sender's PQ transparent discovery a payment must have completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqSenderDiscovery {
    /// Complete discovery of the sending account at the indexed tip, as the methods without a
    /// policy require.
    Complete,
    /// Complete discovery only if the payment has legacy or PQ transparent inputs, or an
    /// output paying one of the sending account's own PQ keys. Otherwise, for a payment that
    /// spends Ironwood notes with Ironwood change, the indexed tip is still bound to the
    /// wallet's chain tip and the destination, note ownership, note locks and anchor are
    /// checked as usual, but the account needs no PQ coverage, nor any PQ account state.
    /// Broadcast admission of such a payment sends the index only server-info and
    /// latest-block requests, so it also needs no public discovery authority.
    IronwoodOnly,
}

impl PqSenderDiscovery {
    fn narrowed(self) -> bool {
        matches!(self, PqSenderDiscovery::IronwoodOnly)
    }
}

impl<C: BorrowMut<Connection>, P: Parameters + Clone, CL, R> WalletDb<C, P, CL, R> {
    /// [`WalletDb::propose_ironwood_payment`] under a sender-discovery policy. See
    /// [`PqSenderDiscovery::IronwoodOnly`]. The returned proving request contains the
    /// account's full viewing key.
    #[cfg(feature = "orchard")]
    #[allow(clippy::too_many_arguments)]
    pub fn propose_ironwood_payment_with_policy(
        &mut self,
        account: AccountUuid,
        indexed_tip: &BlockId,
        recipient: &Destination,
        amount: PaymentAmount,
        confirmations: ConfirmationsPolicy,
        rule: &FeeRule,
        discovery: PqSenderDiscovery,
    ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
        super::notes::check_ironwood_recipient(recipient)?;
        self.transactionally(|db| {
            db.propose_ironwood_payment_within(
                account,
                indexed_tip,
                recipient,
                amount,
                confirmations,
                rule,
                discovery.narrowed(),
            )
        })
    }
}
