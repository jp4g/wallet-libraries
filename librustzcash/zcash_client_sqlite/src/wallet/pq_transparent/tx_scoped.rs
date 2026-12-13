//! Entry points for applications that compose PQ transparent payments with their own
//! records in one wallet transaction, and read-only inspection of saved payments.
//!
//! Each `*_in_tx` method runs the same selection, witness, expiry, locking and reservation
//! code as its self-committing counterpart, but inside a transaction the caller opened with
//! [`WalletDb::transactionally_with_extension`]. Nothing is committed until the caller's
//! closure returns `Ok`, so an extension write that fails after the engine reserved inputs
//! rolls the reservation back too.

use std::borrow::Borrow;

use rusqlite::{Connection, OptionalExtension, named_params, params};
use sha2::{Digest, Sha256};
use transparent::bundle::OutPoint;
use uuid::Uuid;
use zcash_client_backend::{
    data_api::wallet::ConfirmationsPolicy,
    pq_transparent::payment::{Destination, PaymentAmount, QuotedPayment, SelectedCoin},
    proto::service::BlockId,
};
use zcash_primitives::transaction::{Transaction, fees::zip317::FeeRule};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, BranchId, Parameters},
};

use super::{coins, invalid};
use crate::{
    AccountUuid, SqlTransaction, WalletDb,
    error::{PqTransparentWalletError, SqliteClientError},
    wallet,
};

impl<P: Parameters + Clone, CL, R> WalletDb<SqlTransaction<'_>, &P, CL, R> {
    /// [`WalletDb::propose_ironwood_payment`] inside the caller's wallet transaction.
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
        self.propose_ironwood_payment_within(
            account,
            indexed_tip,
            recipient,
            amount,
            confirmations,
            rule,
        )
    }

    /// [`WalletDb::propose_pq_transparent_spend`] inside the caller's wallet transaction.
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
    /// transaction. Do expensive proving before opening the transaction.
    pub fn store_signed_pq_transparent_payment_in_tx(
        &mut self,
        id: Uuid,
        signed_envelope: &[u8],
        funding: &[Transaction],
    ) -> Result<(), SqliteClientError> {
        self.store_signed_pq_transparent_payment_within(id, signed_envelope, funding)
    }

    /// [`WalletDb::cancel_pq_transparent_payment`] inside the caller's wallet transaction,
    /// with the same caveats about signing requests that left the wallet.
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
    /// Whether a verified signed transaction is stored.
    pub signed: bool,
    /// SHA-256 of the signer's verified reply, when one was stored.
    pub signed_reply_digest: Option<[u8; 32]>,
    /// SHA-256 of the exact signed transaction bytes the wallet returns for broadcast.
    pub signed_tx_digest: Option<[u8; 32]>,
    /// The signed transaction's id, when its bytes parse as an NU8 transaction.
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
#[derive(Debug)]
pub struct PqPaymentFunding {
    /// One transaction per distinct funding txid, identity-checked against that txid.
    pub transactions: Vec<Transaction>,
    /// Reserved outpoints whose funding transaction the wallet does not hold.
    pub missing: Vec<OutPoint>,
}

const SUMMARY_COLUMNS: &str = "p.id, a.uuid, p.expiry_height, p.envelope, p.signed_tx,
    p.signed_reply_digest, p.ironwood_anchor_height,
    (SELECT count(*) FROM transparent_outpoint_reservations r WHERE r.proposal_id = p.id)";

fn summary(
    conn: &Connection,
    target: Option<BlockHeight>,
    row: &rusqlite::Row<'_>,
) -> Result<PqPaymentSummary, SqliteClientError> {
    let id: Uuid = row.get(0)?;
    let expiry: u32 = row.get(2)?;
    let envelope: Vec<u8> = row.get(3)?;
    let signed_tx: Option<Vec<u8>> = row.get(4)?;
    let digest = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
    let locked_notes = conn.query_row(
        "SELECT count(*) FROM ironwood_received_notes WHERE lock_owner = ?1",
        [super::proposals::lock_owner(id).as_bytes()],
        |row| row.get(0),
    )?;
    let hold_active = target
        .map(|target| {
            conn.query_row(
                &format!(
                    "SELECT {} FROM pq_transparent_proposals p WHERE p.id = :id",
                    wallet::transparent_reservations::active_reservation()
                ),
                named_params![":id": id, ":target_height": u32::from(target)],
                |row| row.get(0),
            )
        })
        .transpose()?;
    Ok(PqPaymentSummary {
        id,
        account: AccountUuid::from_uuid(row.get(1)?),
        expiry_height: (expiry != 0).then(|| BlockHeight::from_u32(expiry)),
        envelope_retained: !envelope.is_empty(),
        envelope_digest: (!envelope.is_empty()).then(|| digest(&envelope)),
        signed: signed_tx.is_some(),
        signed_reply_digest: row.get(5)?,
        signed_tx_digest: signed_tx.as_deref().map(digest),
        txid: signed_tx
            .as_deref()
            .and_then(|raw| Transaction::read(raw, BranchId::Nu8).ok())
            .map(|tx| tx.txid()),
        ironwood_anchor_height: row.get::<_, Option<u32>>(6)?.map(BlockHeight::from_u32),
        reserved_outpoints: row.get(7)?,
        locked_notes,
        hold_active,
    })
}

fn next_target(conn: &Connection) -> Result<Option<BlockHeight>, SqliteClientError> {
    Ok(wallet::chain_tip_height(conn)?
        .and_then(|tip| u32::from(tip).checked_add(1).map(BlockHeight::from_u32)))
}

impl<C: Borrow<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Lists saved payments in ascending id order, starting after `after`, at most `limit`
    /// of them, optionally only those of `account`. Pass the last returned id as `after` to
    /// read the next page. Signed, expired and historical payments are all included; nothing
    /// here depends on the payment still being signable at the current height.
    pub fn list_pq_payments(
        &self,
        account: Option<AccountUuid>,
        after: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<PqPaymentSummary>, SqliteClientError> {
        let conn = self.conn.borrow();
        let target = next_target(conn)?;
        let mut query = conn.prepare_cached(&format!(
            "SELECT {SUMMARY_COLUMNS} FROM pq_transparent_proposals p
             JOIN accounts a ON a.id = p.account_id
             WHERE (:account IS NULL OR a.uuid = :account) AND (:after IS NULL OR p.id > :after)
             ORDER BY p.id LIMIT :limit"
        ))?;
        let mut rows = query.query(named_params![
            ":account": account.map(|a| a.expose_uuid()),
            ":after": after,
            ":limit": limit,
        ])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            result.push(summary(conn, target, row)?);
        }
        Ok(result)
    }

    /// Returns one saved payment, or `None` if the wallet has no payment with this id.
    pub fn get_pq_payment(&self, id: Uuid) -> Result<Option<PqPaymentSummary>, SqliteClientError> {
        let conn = self.conn.borrow();
        let target = next_target(conn)?;
        let mut query = conn.prepare_cached(&format!(
            "SELECT {SUMMARY_COLUMNS} FROM pq_transparent_proposals p
             JOIN accounts a ON a.id = p.account_id WHERE p.id = ?1"
        ))?;
        let mut rows = query.query([id])?;
        rows.next()?
            .map(|row| summary(conn, target, row))
            .transpose()
    }

    /// Returns the saved signing request. It is sensitive: an Ironwood-funded request holds
    /// the account's full viewing key. `None` if the payment is unknown or its request was
    /// discarded.
    pub fn pq_payment_envelope(&self, id: Uuid) -> Result<Option<Vec<u8>>, SqliteClientError> {
        Ok(self
            .conn
            .borrow()
            .query_row(
                "SELECT envelope FROM pq_transparent_proposals WHERE id = ?1 AND length(envelope) > 0",
                [id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Returns the retained funding transactions of the coins a saved payment reserves, so
    /// a signer can authenticate them without the network. The coins are reserved, so
    /// [`WalletDb::spendable_pq_transparent_coins`] no longer lists them. A payment that
    /// spends Ironwood notes reserves no coins and needs no funding.
    pub fn pq_payment_funding(&self, id: Uuid) -> Result<PqPaymentFunding, SqliteClientError> {
        let conn = self.conn.borrow();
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
            match self.retained_funding(conn, &txid)? {
                Some(tx) => transactions.push(tx),
                None => missing.push(OutPoint::new(txid, index)),
            }
        }
        Ok(PqPaymentFunding {
            transactions,
            missing,
        })
    }

    /// PQ discovery's indexed copy first, then the ordinary wallet's mined copy.
    fn retained_funding(
        &self,
        conn: &Connection,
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
        let stored: Option<(Vec<u8>, u32)> = conn
            .query_row(
                "SELECT raw, mined_height FROM transactions
                 WHERE txid = ?1 AND raw IS NOT NULL AND mined_height IS NOT NULL",
                params![txid],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((raw, mined)) = stored else {
            return Ok(None);
        };
        let branch = BranchId::for_height(&self.params, BlockHeight::from_u32(mined));
        let mut bytes = raw.as_slice();
        let tx = Transaction::read(&mut bytes, branch)?;
        if !bytes.is_empty() || tx.txid().as_ref() != txid {
            return Err(invalid(
                "stored funding transaction does not match its outpoint",
            ));
        }
        Ok(Some(tx))
    }
}
