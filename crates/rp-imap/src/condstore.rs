//! CONDSTORE and QRESYNC (RFC 7162).
//!
//! Every message row carries the account-wide sequence of its last change
//! as its mod-sequence, and every mailbox the highest one it has seen
//! (`docs/plan.md` 3). That is all CONDSTORE needs. QRESYNC adds VANISHED,
//! which comes from the mailbox's tombstones.
//!
//! A session starts with neither enabled. CONDSTORE turns on with the first
//! command that uses it (RFC 7162 3.1); QRESYNC only with ENABLE, and it
//! implies CONDSTORE. Once on, they change what this session sends:
//! CONDSTORE adds MODSEQ to FETCH responses that carry flags and
//! HIGHESTMODSEQ to the tagged OK of commands that expunge, and, because
//! this server offers QRESYNC, UID to the FETCH responses of STORE and of a
//! FETCH that sets \Seen (RFC 7162 3.2.4; unsolicited ones carry it in every
//! session); QRESYNC reports removals as VANISHED instead of EXPUNGE.

use crate::{Session, row_flags};
use rp_core::{Seq, Uid};
use rp_imap_wire::{Bound, NumSet, encode};
use rp_mail::MessageRow;

/// Client mod-sequences are unsigned 63-bit values; ours are `i64`.
pub(crate) fn to_seq(value: u64) -> Seq {
    Seq::try_from(value).unwrap_or(Seq::MAX)
}

/// `value` as a mod-sequence-value, which RFC 7162 requires to be positive.
pub(crate) fn modseq(value: Seq) -> Seq {
    value.max(1)
}

/// A UID set for ascending, distinct `uids`, with runs as ranges.
pub(crate) fn uid_ranges(uids: &[Uid]) -> String {
    let mut runs: Vec<(Uid, Uid)> = Vec::new();
    for &uid in uids {
        match runs.last_mut() {
            Some(run) if run.1.checked_add(1) == Some(uid) => run.1 = uid,
            _ => runs.push((uid, uid)),
        }
    }
    range_list(&runs)
}

/// A UID set for ascending, disjoint `ranges`.
fn range_list(ranges: &[(Uid, Uid)]) -> String {
    let mut out = String::new();
    for &(start, end) in ranges {
        if !out.is_empty() {
            out.push(',');
        }
        if start == end {
            out.push_str(&start.to_string());
        } else {
            out.push_str(&format!("{start}:{end}"));
        }
    }
    out
}

/// The UIDs of `known`, with `*` as `largest`, up to `upper`, that are not
/// in `present` (ascending), as ascending ranges: the fallback VANISHED
/// answer when tombstones are no longer complete. It may name UIDs the
/// client never saw, which RFC 7162 3.2.5.2 and 5.1 allow. It is worked
/// out range by range, so a set such as `1:4294967295` costs no more than
/// `1:2`.
fn gaps(present: &[Uid], upper: Uid, largest: Uid, known: &NumSet) -> Vec<(Uid, Uid)> {
    let resolve = |bound| match bound {
        Bound::Value(value) => value,
        Bound::Star => largest,
    };
    let mut wanted: Vec<(Uid, Uid)> = known
        .0
        .iter()
        .map(|&(a, b)| {
            let (a, b) = (resolve(a), resolve(b));
            (a.min(b).max(1), a.max(b).min(upper))
        })
        .filter(|(start, end)| start <= end)
        .collect();
    wanted.sort_unstable();
    let mut merged: Vec<(Uid, Uid)> = Vec::new();
    for (start, end) in wanted {
        match merged.last_mut() {
            Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let mut gone = Vec::new();
    let mut i = 0;
    for (start, end) in merged {
        // The first UID of the range not yet ruled in or out, if any.
        let mut next = Some(start);
        while let Some(&uid) = present.get(i)
            && uid <= end
        {
            i += 1;
            let Some(from) = next else { break };
            if uid < from {
                continue;
            }
            if uid > from {
                gone.push((from, uid - 1));
            }
            next = uid.checked_add(1).filter(|&after| after <= end);
        }
        if let Some(from) = next {
            gone.push((from, end));
        }
    }
    gone
}

/// The UIDs a QRESYNC client asks about: `set`, or with none given (a
/// SELECT without known UIDs, RFC 7162 3.2.5) every UID up to `largest`,
/// which is none when the session knows of no UID at all. `1:*` there
/// would be `1:0`, and so name UID 1, which the client never saw.
fn known_set(set: Option<&NumSet>, largest: Uid) -> NumSet {
    match set {
        Some(set) => set.clone(),
        None if largest == 0 => NumSet(Vec::new()),
        None => NumSet(vec![(Bound::Value(1), Bound::Star)]),
    }
}

impl Session {
    /// Turns CONDSTORE on. If a mailbox is selected and it was off, the
    /// client has not been told the mailbox's HIGHESTMODSEQ by a SELECT that
    /// asked for it, so it is told now (RFC 7162 3.1).
    pub(crate) async fn enable_condstore(&mut self) -> anyhow::Result<()> {
        if self.condstore {
            return Ok(());
        }
        self.condstore = true;
        if self.selected.is_some() {
            let highest = self.highest_modseq().await?;
            self.line(&format!("* OK [HIGHESTMODSEQ {highest}] highest"))
                .await?;
        }
        Ok(())
    }

    /// The selected mailbox's HIGHESTMODSEQ, read now.
    pub(crate) async fn highest_modseq(&mut self) -> anyhow::Result<Seq> {
        let account = self.account()?;
        let Some(selected) = self.selected.as_ref() else {
            return Ok(1);
        };
        let id = selected.mailbox.id;
        let fresh = self
            .mail
            .mailboxes(account.id)
            .await?
            .into_iter()
            .find(|mailbox| mailbox.id == id);
        let highest = match fresh {
            Some(mailbox) => mailbox.highest_modseq,
            None => selected.mailbox.highest_modseq,
        };
        Ok(modseq(highest))
    }

    /// The response code for the tagged OK of a command that expunged, if
    /// CONDSTORE is on: `[HIGHESTMODSEQ n] `, or nothing.
    pub(crate) async fn highest_code(&mut self) -> anyhow::Result<String> {
        if !self.condstore {
            return Ok(String::new());
        }
        let highest = self.highest_modseq().await?;
        Ok(format!("[HIGHESTMODSEQ {highest}] "))
    }

    /// ENABLE (RFC 5161). CONDSTORE, QRESYNC and, when announced,
    /// IMAP4rev2 are known; others are ignored, as the RFC asks. ENABLED
    /// lists what this command turned on.
    pub(crate) async fn enable(
        &mut self,
        tag: String,
        capabilities: Vec<String>,
    ) -> anyhow::Result<()> {
        let mut enabled = Vec::new();
        for capability in capabilities {
            match capability.as_str() {
                "CONDSTORE" if !self.condstore => {
                    self.enable_condstore().await?;
                    enabled.push(capability);
                }
                "QRESYNC" if !self.qresync => {
                    self.qresync = true;
                    self.enable_condstore().await?;
                    enabled.push(capability);
                }
                // The decoder upper-cases the name; ENABLED names it as
                // RFC 9051 does. From the next command on, mailbox names
                // are UTF-8 both ways (5.1), and `\Recent` is gone: none
                // is claimed or shown, and the messages this session had
                // as recent are not shown as such any more.
                "IMAP4REV2" if self.config.imap4rev2 && !self.rev2 => {
                    self.rev2 = true;
                    self.decoder.utf8_names();
                    if let Some(selected) = self.selected.as_mut() {
                        selected.recent.clear();
                    }
                    enabled.push("IMAP4rev2".to_owned());
                }
                _ => {}
            }
        }
        let mut line = String::from("* ENABLED");
        for capability in &enabled {
            line.push(' ');
            line.push_str(capability);
        }
        self.line(&line).await?;
        self.ok(&tag, "ENABLE").await
    }

    /// `* VANISHED (EARLIER) ...` for UIDs in `set` that left the selected
    /// mailbox after `since`, or nothing if there are none.
    pub(crate) async fn vanished_earlier(
        &mut self,
        set: Option<&NumSet>,
        since: Seq,
    ) -> anyhow::Result<()> {
        let account = self.account()?;
        let Some(selected) = self.selected.as_ref() else {
            return Ok(());
        };
        let mailbox = selected.mailbox.id;
        // `*` is the largest UID this session knows was given out (the last
        // in its view, or below the UIDNEXT it read), so that `1:*` also
        // covers messages expunged after the last one now present. As for
        // every UID set, it means what the session was shown: a UID given
        // out and expunged since was never announced to the client.
        let largest = selected
            .mailbox
            .uid_next
            .saturating_sub(1)
            .max(selected.largest_uid());
        let set = known_set(set, largest);
        let present: Vec<Uid> = selected.rows.iter().map(|row| row.uid).collect();
        // Another session may have deleted the selected mailbox, and its
        // tombstones with it. Its history is then as unknown as when old
        // tombstones were purged, and is answered the same way, rather
        // than ending the session without a reply (RFC 7162 3.2.6: the
        // server "MUST behave as if it was requested to report all
        // expunged messages from the provided UID set parameter"). A
        // deleted mailbox has no UIDNEXT to stop at: UIDs given out after
        // this session last looked went with it too, so every UID the
        // client named is gone. UIDs still in the session's view are left
        // to the VANISHED that removes them from it, as in a mailbox that
        // still exists: VANISHED (EARLIER) does not lower the message
        // count (RFC 7162 3.2.10).
        let (history, upper) = match self.mail.vanished(account.id, mailbox, since).await {
            Ok(history) => (history, largest),
            Err(error) if error.is_not_found() => (None, Uid::MAX),
            Err(error) => return Err(error.into()),
        };
        let gone = match history {
            Some(uids) => uid_ranges(
                &uids
                    .into_iter()
                    .filter(|&uid| set.contains(uid, largest))
                    // A message that came back under the same UID cannot
                    // happen (UIDs are never reused), but the session's
                    // view is what the client is told about, so it wins.
                    .filter(|uid| present.binary_search(uid).is_err())
                    .collect::<Vec<_>>(),
            ),
            None => range_list(&gaps(&present, upper, largest, &set)),
        };
        if gone.is_empty() {
            return Ok(());
        }
        self.line(&format!("* VANISHED (EARLIER) {gone}")).await
    }

    /// A FETCH response telling the client of a message's new flags, or
    /// with `flags` false of its new mod-sequence only (STORE .SILENT under
    /// CONDSTORE, RFC 7162 3.1.3). It carries the UID with `uid`, which
    /// unsolicited responses and answers to UID commands need (RFC 9051
    /// 7.5.2, 6.4.9), and always once CONDSTORE is on: RFC 7162 3.2.4 asks a
    /// server that offers QRESYNC, as this one does, for "both UID and
    /// mod-sequence data in all subsequent untagged FETCH responses",
    /// STORE's included, after any CONDSTORE enabling command, whether or
    /// not the client enabled QRESYNC.
    pub(crate) fn flag_fetch(
        &self,
        index: usize,
        row: &MessageRow,
        flags: bool,
        uid: bool,
    ) -> String {
        let mut items = Vec::new();
        if uid || self.condstore {
            items.push(format!("UID {}", row.uid));
        }
        if flags {
            let list = encode::flag_list_with(&row_flags(row), self.is_recent(row.uid));
            items.push(format!("FLAGS {list}"));
        }
        if self.condstore {
            items.push(format!("MODSEQ ({})", modseq(row.modseq)));
        }
        format!("* {} FETCH ({})", index + 1, items.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_ranges_collapse_runs() {
        assert_eq!(uid_ranges(&[]), "");
        assert_eq!(uid_ranges(&[4]), "4");
        assert_eq!(uid_ranges(&[1, 2, 3, 7, 9, 10]), "1:3,7,9:10");
    }

    #[test]
    fn gaps_are_the_uids_not_present_up_to_the_bound() {
        let all = NumSet(vec![(Bound::Value(1), Bound::Star)]);
        assert_eq!(gaps(&[2, 5], 6, 6, &all), vec![(1, 1), (3, 4), (6, 6)]);
        assert_eq!(gaps(&[], 0, 0, &all), Vec::<(Uid, Uid)>::new());
        let some = NumSet(vec![(Bound::Value(3), Bound::Value(4))]);
        assert_eq!(gaps(&[2, 5], 6, 6, &some), vec![(3, 4)]);
        // Past the bound, and the whole UID space without iterating it.
        let wide = NumSet(vec![(Bound::Value(Uid::MAX), Bound::Value(1))]);
        assert_eq!(gaps(&[1, 2], 2, 2, &wide), Vec::<(Uid, Uid)>::new());
        assert_eq!(gaps(&[1, 2], Uid::MAX, 2, &wide), vec![(3, Uid::MAX)]);
        assert_eq!(
            gaps(&[1, Uid::MAX], Uid::MAX, 2, &wide),
            vec![(2, Uid::MAX - 1)]
        );
    }

    #[test]
    fn no_known_uids_in_a_mailbox_never_used_name_none() {
        // QRESYNC SELECT without known UIDs, in a mailbox that never gave
        // out a UID and was deleted meanwhile: nothing to report.
        assert_eq!(gaps(&[], Uid::MAX, 0, &known_set(None, 0)), vec![]);
        assert_eq!(gaps(&[], Uid::MAX, 2, &known_set(None, 2)), vec![(1, 2)]);
        // A set the client sent is its own, `1:*` included.
        let all = NumSet(vec![(Bound::Value(1), Bound::Star)]);
        assert_eq!(
            gaps(&[], Uid::MAX, 0, &known_set(Some(&all), 0)),
            vec![(1, 1)]
        );
    }

    /// `gaps` against the plain definition: every UID up to the bound that
    /// the set names and the view does not hold.
    #[test]
    fn gaps_match_a_uid_by_uid_check_on_random_sets() {
        let mut seed: u64 = 0x5eed_7162;
        let mut next = |below: u32| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % u64::from(below)) as u32
        };
        for _ in 0..2000 {
            let top = 1 + next(40);
            let present: Vec<Uid> = (1..=top).filter(|_| next(3) == 0).collect();
            let largest = present.last().copied().unwrap_or(0).max(next(top + 1));
            let upper = if next(2) == 0 { largest } else { top + 5 };
            let bound = |pick: u32| {
                if pick == 0 {
                    Bound::Star
                } else {
                    Bound::Value(pick)
                }
            };
            let set = NumSet(
                (0..1 + next(4))
                    .map(|_| (bound(next(top + 6)), bound(next(top + 6))))
                    .collect(),
            );
            let expected: Vec<Uid> = (1..=upper)
                .filter(|&uid| set.contains(uid, largest) && !present.contains(&uid))
                .collect();
            let got: Vec<Uid> = gaps(&present, upper, largest, &set)
                .into_iter()
                .flat_map(|(start, end)| start..=end)
                .collect();
            assert_eq!(got, expected, "{present:?} {upper} {largest} {set:?}");
            let ranges = gaps(&present, upper, largest, &set);
            assert!(
                ranges.windows(2).all(|w| w[0].1.saturating_add(1) < w[1].0),
                "{ranges:?}"
            );
        }
    }

    #[test]
    fn modseqs_are_positive_and_fit() {
        assert_eq!(modseq(0), 1);
        assert_eq!(to_seq(u64::MAX), Seq::MAX);
        assert_eq!(to_seq(42), 42);
    }
}
