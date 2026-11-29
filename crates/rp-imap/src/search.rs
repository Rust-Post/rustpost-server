use crate::Session;
use rp_core::flags;
use rp_imap_wire::SearchKey;
use rp_mail::MessageRow;

struct Context {
    seq: u32,
    largest_seq: u32,
    largest_uid: u32,
}

fn has(row: &MessageRow, flag: i64) -> bool {
    row.sys_flags & flag != 0
}

/// `$seen` and the other system names are flags here too, as in STORE.
fn has_keyword(row: &MessageRow, keyword: &str) -> bool {
    match rp_mail::keyword::system_flag(keyword) {
        Some(flag) => has(row, flag),
        None => row.keywords.iter().any(|k| k == keyword),
    }
}

fn matches(key: &SearchKey, row: &MessageRow, ctx: &Context) -> bool {
    match key {
        SearchKey::All | SearchKey::Unsupported => true,
        SearchKey::Answered => has(row, flags::ANSWERED),
        SearchKey::Deleted => row.deleted,
        SearchKey::Draft => has(row, flags::DRAFT),
        SearchKey::Flagged => has(row, flags::FLAGGED),
        SearchKey::Seen => has(row, flags::SEEN),
        SearchKey::Unanswered => !has(row, flags::ANSWERED),
        SearchKey::Undeleted => !row.deleted,
        SearchKey::Undraft => !has(row, flags::DRAFT),
        SearchKey::Unflagged => !has(row, flags::FLAGGED),
        SearchKey::Unseen => !has(row, flags::SEEN),
        SearchKey::Keyword(keyword) => has_keyword(row, keyword),
        SearchKey::Unkeyword(keyword) => !has_keyword(row, keyword),
        SearchKey::Larger(size) => row.size > u64::from(*size),
        SearchKey::Smaller(size) => row.size < u64::from(*size),
        SearchKey::Before(day) => row.internal_date.div_euclid(86_400) < *day,
        SearchKey::On(day) => row.internal_date.div_euclid(86_400) == *day,
        SearchKey::Since(day) => row.internal_date.div_euclid(86_400) >= *day,
        SearchKey::New | SearchKey::Recent => false,
        SearchKey::Old => true,
        SearchKey::Seq(set) => set.contains(ctx.seq, ctx.largest_seq),
        SearchKey::Uid(set) => set.contains(row.uid, ctx.largest_uid),
        SearchKey::And(keys) => keys.iter().all(|k| matches(k, row, ctx)),
        SearchKey::Or(a, b) => matches(a, row, ctx) || matches(b, row, ctx),
        SearchKey::Not(inner) => !matches(inner, row, ctx),
    }
}

fn unsupported(key: &SearchKey) -> bool {
    match key {
        SearchKey::Unsupported => true,
        SearchKey::And(keys) => keys.iter().any(unsupported),
        SearchKey::Or(a, b) => unsupported(a) || unsupported(b),
        SearchKey::Not(inner) => unsupported(inner),
        _ => false,
    }
}

impl Session {
    pub(crate) async fn search(
        &mut self,
        tag: String,
        keys: Vec<SearchKey>,
        uid: bool,
    ) -> anyhow::Result<()> {
        // Refusing is honest: answering with a guess would hide real mail.
        if keys.iter().any(unsupported) {
            return self
                .send(format!("{tag} NO [CANNOT] search key not supported yet\r\n").as_bytes())
                .await;
        }
        let Some(selected) = self.selected.as_ref() else {
            return self
                .send(format!("{tag} BAD no mailbox selected\r\n").as_bytes())
                .await;
        };
        let largest_seq = selected.rows.len() as u32;
        let largest_uid = selected.largest_uid();
        let mut line = String::from("* SEARCH");
        for (i, row) in selected.rows.iter().enumerate() {
            let seq = i as u32 + 1;
            let ctx = Context {
                seq,
                largest_seq,
                largest_uid,
            };
            if keys.iter().all(|key| matches(key, row, &ctx)) {
                let value = if uid { row.uid } else { seq };
                line.push_str(&format!(" {value}"));
            }
        }
        line.push_str("\r\n");
        self.send(line.as_bytes()).await?;
        self.ok(&tag, "SEARCH").await
    }
}
