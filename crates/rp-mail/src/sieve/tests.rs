//! Tests of the filter module: scripts, policy and out of office against
//! PostgreSQL, and the plan table-driven from hand-made outcomes (the
//! interpreter's own behaviour is `rp-sieve`'s to test).

use super::plan::{HeaderFacts, build_plan, test_input};
use super::*;
use crate::Mail;
use rp_blob::FsBlobStore;
use rp_sieve::{Action, Outcome, VacationAction};
use rp_store::Mailbox;
use std::sync::Arc;

mod rate_model;

async fn mail() -> (tempfile::TempDir, Mail, Account) {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let ana = mail
        .create_user(
            org,
            "ana@example.org",
            "Ana",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    (dir, mail, ana)
}

fn put(name: &str, content: &str, activate: bool) -> PutScript {
    PutScript {
        id: None,
        name: Some(name.into()),
        content: Some(content.into()),
        activate,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn scripts_are_checked_named_and_activated() {
    let (_dir, mail, ana) = mail().await;
    let (meta, warnings) = mail
        .put_script(&ana, put("rules", "keep;\n", true))
        .await
        .unwrap()
        .unwrap();
    assert!(meta.is_active && warnings.is_empty());
    assert_eq!(
        mail.script(&ana, meta.id).await.unwrap().content,
        "keep;\r\n"
    );
    assert_eq!(meta.size, 7);

    let refused = |r: std::result::Result<_, ScriptRefusal>| r.err().unwrap();
    let taken = mail
        .put_script(&ana, put("rules", "keep;", false))
        .await
        .unwrap();
    assert_eq!(
        refused(taken),
        ScriptRefusal::NameTaken { existing: meta.id }
    );
    let bad = mail
        .put_script(&ana, put("a\u{2028}b", "keep;", false))
        .await
        .unwrap();
    assert_eq!(refused(bad), ScriptRefusal::InvalidName);
    let empty = mail
        .put_script(&ana, put("e", "  \r\n", false))
        .await
        .unwrap();
    assert!(matches!(refused(empty), ScriptRefusal::Invalid(_)));
    let big = "#".repeat(70_000);
    let large = mail
        .put_script(&ana, put("big", &big, false))
        .await
        .unwrap();
    assert_eq!(refused(large), ScriptRefusal::TooLarge);
    assert_eq!(
        mail.script_space(&ana, "x", 70_000).await.unwrap(),
        Err(ScriptRefusal::TooLarge)
    );
    assert_eq!(mail.script_space(&ana, "x", 10).await.unwrap(), Ok(()));

    let renamed = mail
        .rename_script(&ana, meta.id, "mine")
        .await
        .unwrap()
        .unwrap();
    assert!(renamed.is_active && renamed.modseq == meta.modseq);
    assert_eq!(
        mail.delete_script(&ana, meta.id).await.unwrap(),
        Err(ScriptRefusal::IsActive)
    );
    mail.activate_script(&ana, None).await.unwrap().unwrap();
    mail.delete_script(&ana, meta.id).await.unwrap().unwrap();
    assert!(mail.scripts(&ana).await.unwrap().is_empty());
    assert!(mail.script(&ana, meta.id).await.unwrap_err().is_not_found());
    assert!(mail.script_state(&ana).await.unwrap() > 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_comes_from_server_domain_and_suspension() {
    let (_dir, mail, ana) = mail().await;
    let policy = mail.filter_policy(&ana).await.unwrap();
    assert!(policy.enabled && policy.vacation && policy.suspended.is_none());
    assert_eq!(
        (policy.redirect, policy.max_redirects_per_message),
        (RedirectPolicy::Any, 4)
    );

    let change = SieveSettingsChange {
        redirect: Some("sideways".into()),
        max_scripts: Some(0),
        ..Default::default()
    };
    let Err(AdminError::Invalid(errors)) = mail.update_sieve_settings(change).await else {
        panic!("expected validation errors");
    };
    assert_eq!(errors.len(), 2);
    let change = SieveSettingsChange {
        redirect: Some("local".into()),
        ..Default::default()
    };
    assert_eq!(
        mail.update_sieve_settings(change).await.unwrap().redirect,
        RedirectPolicy::Local
    );
    let domain = DomainSieveChange {
        vacation: Some(Some(false)),
        redirect: Some(Some("off".into())),
        ..Default::default()
    };
    let saved = mail
        .update_domain_sieve_settings("example.org", domain)
        .await
        .unwrap();
    assert_eq!(saved.effective.redirect, RedirectPolicy::Off);
    assert!(!saved.effective.vacation);
    let policy = mail.filter_policy(&ana).await.unwrap();
    assert_eq!(policy.redirects_per_message(), 0);
    assert!(!policy.extensions.names().contains(&"vacation"));
    assert!(matches!(
        mail.domain_sieve_settings("nope.test").await,
        Err(AdminError::NotFound)
    ));

    mail.suspend_filters(&ana, ana.id, Some("forwarding loop".into()))
        .await
        .unwrap();
    let policy = mail.filter_policy(&ana).await.unwrap();
    assert_eq!(
        policy.suspended.as_ref().unwrap().reason.as_deref(),
        Some("forwarding loop")
    );
    assert_eq!(
        mail.put_script(&ana, put("x", "keep;", false))
            .await
            .unwrap(),
        Err(ScriptRefusal::Disabled)
    );
    let view = mail.user_filters(ana.id).await.unwrap();
    assert!(view.suspension.is_some() && view.active.is_none());
    let long = Some("x".repeat(201));
    assert!(matches!(
        mail.suspend_filters(&ana, ana.id, long).await,
        Err(AdminError::Invalid(_))
    ));
    mail.suspend_filters(&ana, ana.id, None).await.unwrap();
    assert!(mail.filter_policy(&ana).await.unwrap().suspended.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn out_of_office_is_validated() {
    let (_dir, mail, ana) = mail().await;
    let none = mail.vacation_response(&ana).await.unwrap();
    assert!(!none.is_enabled && none.modseq == 0 && none.reply_interval_days == 7);
    let bad = |change| {
        let (mail, ana) = (mail.clone(), ana.clone());
        async move {
            mail.set_vacation_response(&ana, change)
                .await
                .unwrap()
                .unwrap_err()
        }
    };
    let dates = VacationChange {
        from_date: Some(Some(200)),
        to_date: Some(Some(100)),
        ..Default::default()
    };
    assert_eq!(bad(dates).await, VacationRefusal::InvalidProperty("toDate"));
    let subject = VacationChange {
        subject: Some(Some("a\r\nBcc: x".into())),
        ..Default::default()
    };
    assert_eq!(
        bad(subject).await,
        VacationRefusal::InvalidProperty("subject")
    );
    let days = VacationChange {
        reply_interval_days: Some(31),
        ..Default::default()
    };
    assert_eq!(
        bad(days).await,
        VacationRefusal::InvalidProperty("replyIntervalDays")
    );
    let ok = VacationChange {
        is_enabled: Some(true),
        subject: Some(Some("Away".into())),
        ..Default::default()
    };
    let saved = mail.set_vacation_response(&ana, ok).await.unwrap().unwrap();
    assert!(saved.is_enabled && saved.modseq > 0);
    assert_eq!(mail.vacation_state(&ana).await.unwrap(), saved.modseq);
}

// --- the plan, from hand-made outcomes ---------------------------------

fn mailbox(id: i64, name: &str, role: Option<&str>) -> Mailbox {
    Mailbox {
        id,
        parent_id: None,
        name: name.into(),
        role: role.map(str::to_owned),
        uidvalidity: 1,
        uid_next: 1,
        highest_modseq: 1,
        total: 0,
        unseen: 0,
        subscribed: true,
    }
}

fn mailboxes() -> Vec<Mailbox> {
    vec![
        mailbox(1, "INBOX", Some("inbox")),
        mailbox(2, "Junk", Some("junk")),
        mailbox(3, "Trash", Some("trash")),
        mailbox(4, "Work", None),
        mailbox(5, "Archive", Some("archive")),
    ]
}

fn account() -> Account {
    Account {
        id: rp_core::AccountId::generate(),
        org_id: rp_core::OrgId::generate(),
        login: "ana@example.org".into(),
        display_name: "Ana".into(),
    }
}

fn policy() -> FilterPolicy {
    FilterPolicy {
        enabled: true,
        managesieve: true,
        max_script_bytes: 65536,
        max_scripts: 20,
        redirect: RedirectPolicy::Any,
        max_redirects_per_message: 2,
        max_redirects_per_day: 100,
        vacation: true,
        suspended: None,
        extensions: rp_sieve::Extensions::ALL,
    }
}

fn outcome(actions: Vec<Action>, keep: bool) -> Outcome {
    Outcome {
        actions,
        implicit_keep: keep.then(Vec::new),
        error: None,
        steps: 3,
    }
}

fn fileinto(name: &str, flags: &[&str]) -> Action {
    Action::FileInto {
        mailbox: name.into(),
        mailbox_id: None,
        special_use: None,
        create: false,
        copy: false,
        flags: flags.iter().map(|f| f.to_string()).collect(),
    }
}

fn redirect(address: &str, copy: bool) -> Action {
    Action::Redirect {
        address: address.into(),
        copy,
    }
}

fn targets(plan: &DeliveryPlan) -> Vec<(TargetMailbox, i64, Vec<String>)> {
    plan.targets
        .iter()
        .map(|t| {
            (
                t.mailbox.clone(),
                t.keywords.sys_flags,
                t.keywords.keywords.clone(),
            )
        })
        .collect()
}

const TO_ANA: &[u8] = b"From: eva@remote.test\r\nTo: ana@example.org\r\n\
    Subject: Hola\r\nMessage-ID: <1@remote.test>\r\n\r\nx\r\n";

struct Case {
    account: Account,
    policy: FilterPolicy,
    mailboxes: Vec<Mailbox>,
    addresses: Vec<String>,
    facts: HeaderFacts,
    vacation: rp_store::sieve::VacationRecord,
}

impl Case {
    fn new(raw: &[u8]) -> Self {
        Self {
            account: account(),
            policy: policy(),
            mailboxes: mailboxes(),
            addresses: vec!["ana@example.org".into(), "sales@example.org".into()],
            facts: HeaderFacts::of(raw),
            vacation: rp_store::sieve::VacationRecord::default(),
        }
    }

    fn plan<'s>(
        &'s self,
        edit: impl FnOnce(&mut plan::PlanInput<'s>),
        outcome: Option<&Outcome>,
    ) -> DeliveryPlan {
        let mut input = test_input(
            &self.account,
            &self.policy,
            &self.mailboxes,
            &self.addresses,
            &self.facts,
            &self.vacation,
        );
        edit(&mut input);
        build_plan(&input, outcome)
    }
}

#[test]
fn every_action_maps_to_targets_and_keywords() {
    let case = Case::new(TO_ANA);
    // keep, implicit keep
    let plan = case.plan(|_| {}, Some(&outcome(vec![], true)));
    assert_eq!(targets(&plan), [(TargetMailbox::Id(1), 0, vec![])]);
    // fileinto with flags; system flags become bits, \Deleted is dropped
    let actions = vec![fileinto(
        "Work",
        &["\\Seen", "\\Deleted", "Project-X", "$Junk"],
    )];
    let plan = case.plan(|_| {}, Some(&outcome(actions, false)));
    assert_eq!(
        targets(&plan),
        [(
            TargetMailbox::Id(4),
            rp_core::flags::SEEN,
            vec!["$junk".into(), "project-x".into()]
        )]
    );
    // by mailbox id first, then special use, then name; INBOX in any case
    let by_id = Action::FileInto {
        mailbox: "Nowhere".into(),
        mailbox_id: Some("M5".into()),
        special_use: None,
        create: false,
        copy: true,
        flags: vec![],
    };
    let by_use = Action::FileInto {
        mailbox: "Papelera".into(),
        mailbox_id: Some("M99".into()),
        special_use: Some("\\Trash".into()),
        create: false,
        copy: false,
        flags: vec![],
    };
    let plan = case.plan(
        |_| {},
        Some(&outcome(vec![by_id, by_use, fileinto("inbox", &[])], false)),
    );
    let ids: Vec<_> = targets(&plan).into_iter().map(|t| t.0).collect();
    assert_eq!(
        ids,
        [
            TargetMailbox::Id(5),
            TargetMailbox::Id(3),
            TargetMailbox::Id(1)
        ]
    );
    // a missing folder goes to the default with a note; :create makes it
    let plan = case.plan(|_| {}, Some(&outcome(vec![fileinto("Gone", &[])], false)));
    assert_eq!(targets(&plan)[0].0, TargetMailbox::Id(1));
    assert_eq!(plan.notes, [Note::MissingMailbox]);
    let create = |name: &str| Action::FileInto {
        mailbox: name.into(),
        mailbox_id: None,
        special_use: None,
        create: true,
        copy: false,
        flags: vec![],
    };
    let plan = case.plan(|_| {}, Some(&outcome(vec![create("New/Sub"); 6], false)));
    assert_eq!(targets(&plan)[0].0, TargetMailbox::Create("New/Sub".into()));
    let five: Vec<_> = (0..5).map(|i| create(&format!("N{i}"))).collect();
    let plan = case.plan(|_| {}, Some(&outcome(five, false)));
    assert_eq!(plan.notes, [Note::CreateLimit]);
    // discard stores nothing
    let plan = case.plan(|_| {}, Some(&outcome(vec![Action::Discard], false)));
    assert!(plan.is_discard());
    // one email per keyword set: same flags share an email
    let plan = case.plan(
        |_| {},
        Some(&outcome(
            vec![
                fileinto("Work", &["\\Seen"]),
                fileinto("Archive", &["\\Seen"]),
            ],
            true,
        )),
    );
    assert_eq!(plan.targets.len(), 3);
}

#[test]
fn junk_rules_follow_the_table() {
    let mut case = Case::new(TO_ANA);
    let junk = |input: &mut plan::PlanInput<'_>| input.junk = true;
    // keep → Junk with $junk
    let plan = case.plan(junk, Some(&outcome(vec![], true)));
    assert_eq!(
        targets(&plan),
        [(TargetMailbox::Id(2), 0, vec!["$junk".into()])]
    );
    // fileinto without spamtest → Junk, note junk_kept
    let plan = case.plan(
        junk,
        Some(&outcome(vec![fileinto("Work", &["\\Flagged"])], false)),
    );
    assert_eq!(
        targets(&plan),
        [(
            TargetMailbox::Id(2),
            rp_core::flags::FLAGGED,
            vec!["$junk".into()]
        )]
    );
    assert_eq!(plan.notes, [Note::JunkKept]);
    // fileinto Trash and discard are honoured
    let plan = case.plan(junk, Some(&outcome(vec![fileinto("Trash", &[])], false)));
    assert_eq!(targets(&plan)[0].0, TargetMailbox::Id(3));
    let plan = case.plan(junk, Some(&outcome(vec![Action::Discard], false)));
    assert!(plan.is_discard());
    // redirect never, and it does not cancel the keep
    let plan = case.plan(
        junk,
        Some(&outcome(vec![redirect("bo@else.test", false)], false)),
    );
    assert!(plan.redirects.is_empty());
    assert_eq!(plan.notes, [Note::RedirectJunk]);
    assert_eq!(targets(&plan)[0].0, TargetMailbox::Id(2));
    // with require "spamtest" the folder is trusted, still marked
    let with_spamtest = |input: &mut plan::PlanInput<'_>| {
        input.junk = true;
        input.script = Some((7, 7, "rules".into(), true, 0));
    };
    let plan = case.plan(
        with_spamtest,
        Some(&outcome(vec![fileinto("Work", &[])], false)),
    );
    assert_eq!(
        targets(&plan),
        [(TargetMailbox::Id(4), 0, vec!["$junk".into()])]
    );
    // never an automatic reply
    case.vacation.is_enabled = true;
    let plan = case.plan(junk, Some(&outcome(vec![], true)));
    assert!(plan.reply.is_none());
    assert_eq!(plan.reply_declined.unwrap().reason, Some("spam"));
}

#[test]
fn redirect_policy_limits_and_loops() {
    let mut case = Case::new(TO_ANA);
    let three = vec![
        redirect("a@else.test", false),
        redirect("A@else.test", false),
        redirect("b@else.test", false),
        redirect("c@else.test", false),
    ];
    let plan = case.plan(|_| {}, Some(&outcome(three.clone(), false)));
    assert_eq!(plan.redirects, ["a@else.test", "b@else.test"]);
    assert_eq!(plan.notes, [Note::RedirectLimit]);
    assert!(plan.targets.is_empty());
    assert_eq!(
        plan.redirect_fallback.as_ref().unwrap().mailbox,
        TargetMailbox::Id(1)
    );
    assert_eq!(plan.redirect_from, "ana@example.org");
    // null sender and DSNs never redirect; the keep comes back
    let plan = case.plan(
        |i| i.envelope_from = "",
        Some(&outcome(three.clone(), false)),
    );
    assert!(plan.redirects.is_empty());
    assert_eq!(targets(&plan)[0].0, TargetMailbox::Id(1));
    let plan = case.plan(
        |i| i.source = InboundSource::Dsn,
        Some(&outcome(three.clone(), false)),
    );
    assert!(plan.redirects.is_empty());
    // local policy
    case.policy.redirect = RedirectPolicy::Local;
    let locals = ["bo@example.org".to_owned()];
    let actions = vec![
        redirect("bo@example.org", true),
        redirect("x@else.test", true),
    ];
    let plan = case.plan(|i| i.local_targets = &locals, Some(&outcome(actions, true)));
    assert_eq!(plan.redirects, ["bo@example.org"]);
    assert_eq!(plan.notes, [Note::RedirectPolicy]);
    case.policy.redirect = RedirectPolicy::Off;
    let plan = case.plan(
        |_| {},
        Some(&outcome(vec![redirect("bo@example.org", false)], false)),
    );
    assert!(plan.redirects.is_empty() && plan.targets.len() == 1);

    // A Delivered-To naming this account is a loop: an error, kept.
    case.policy.redirect = RedirectPolicy::Any;
    let looped = Case {
        facts: HeaderFacts::of(b"Delivered-To: sales@example.org\r\nTo: ana@example.org\r\n\r\nx"),
        ..Case::new(TO_ANA)
    };
    let actions = vec![redirect("bo@else.test", false), fileinto("Work", &[])];
    let plan = looped.plan(|_| {}, Some(&outcome(actions.clone(), false)));
    assert_eq!(
        plan.error.as_ref().unwrap().code,
        rp_sieve::RuntimeCode::Loop
    );
    assert!(plan.redirects.is_empty());
    assert_eq!(targets(&plan), [(TargetMailbox::Id(1), 0, vec![])]);
    let ten = "Delivered-To: x@else.test\r\n".repeat(10) + "\r\n";
    let many = Case {
        facts: HeaderFacts::of(ten.as_bytes()),
        ..Case::new(TO_ANA)
    };
    assert!(
        many.plan(|_| {}, Some(&outcome(actions, false)))
            .error
            .is_some()
    );
}

#[test]
fn runtime_errors_keep_the_message_and_out_of_office_still_runs() {
    let mut case = Case::new(TO_ANA);
    case.vacation.is_enabled = true;
    case.vacation.modseq = 9;
    let failed = Outcome {
        actions: vec![],
        implicit_keep: Some(vec![]),
        error: Some(rp_sieve::RuntimeError {
            line: 4,
            column: 9,
            code: rp_sieve::RuntimeCode::Budget,
            message: "too many steps".into(),
        }),
        steps: 100_000,
    };
    let plan = case.plan(|_| {}, Some(&failed));
    assert_eq!(targets(&plan), [(TargetMailbox::Id(1), 0, vec![])]);
    assert_eq!(
        plan.error_text().as_deref(),
        Some("line 4, column 9: too many steps")
    );
    let reply = plan.reply.unwrap();
    assert_eq!(reply.source, ReplySource::VacationResponse);
    assert_eq!(reply.subject, "Auto: Hola");
    assert_eq!(reply.body, DEFAULT_VACATION_BODY);
    assert_eq!(reply.in_reply_to.as_deref(), Some("1@remote.test"));
}

#[test]
fn reject_and_skipped_plans() {
    let case = Case::new(TO_ANA);
    let reject = Action::Reject {
        reason: "Not here\r\nX: y".into(),
        extended: true,
    };
    let plan = case.plan(|_| {}, Some(&outcome(vec![reject.clone()], false)));
    assert!(plan.targets.is_empty());
    assert_eq!(plan.reject.as_ref().unwrap().smtp_text(), "Not here X: y");
    let accented = Reject {
        reason: "Não".into(),
        extended: false,
    };
    assert_eq!(
        accented.smtp_text(),
        "message refused by the recipient's filter"
    );
    // a DSN cannot be refused: it is a discard
    let plan = case.plan(
        |i| i.source = InboundSource::Dsn,
        Some(&outcome(vec![reject], false)),
    );
    assert!(plan.is_discard());
    // filters off: the default destination, skipped with the reason
    let plan = case.plan(|i| i.skip = Some(Note::Disabled), None);
    assert!(plan.skipped);
    assert_eq!(plan.notes, [Note::Disabled]);
    assert_eq!(targets(&plan)[0].0, TargetMailbox::Id(1));
}

fn vacation_action(addresses: &[&str]) -> VacationAction {
    VacationAction {
        interval_seconds: 86_400,
        subject: None,
        from: Some("Sales <sales@example.org>".into()),
        addresses: addresses.iter().map(|a| a.to_string()).collect(),
        mime: false,
        reason: "Gone fishing".into(),
        identity: [7; 32],
    }
}

#[test]
fn responder_conditions_have_their_codes() {
    let declined = |raw: &[u8], edit: &dyn Fn(&mut plan::PlanInput<'_>)| {
        let mut case = Case::new(raw);
        case.vacation.is_enabled = true;
        let plan = case.plan(|i| edit(i), Some(&outcome(vec![], true)));
        plan.reply_declined.and_then(|d| d.reason)
    };
    let none = |_: &mut plan::PlanInput<'_>| {};
    assert_eq!(declined(TO_ANA, &none), None);
    assert_eq!(
        declined(TO_ANA, &|i| i.envelope_from = ""),
        Some("null_sender")
    );
    assert_eq!(
        declined(TO_ANA, &|i| i.envelope_from = "Sales@example.org"),
        Some("own_address")
    );
    let auto = b"Auto-Submitted: auto-replied\r\nTo: ana@example.org\r\n\r\nx";
    assert_eq!(declined(auto, &none), Some("auto_submitted"));
    let not_auto = b"Auto-Submitted: no\r\nTo: ana@example.org\r\n\r\nx";
    assert_eq!(declined(not_auto, &none), None);
    let list = b"List-Id: <news.example.net>\r\nTo: ana@example.org\r\n\r\nx";
    assert_eq!(declined(list, &none), Some("list"));
    let bulk = b"Precedence: bulk\r\nTo: ana@example.org\r\n\r\nx";
    assert_eq!(declined(bulk, &none), Some("bulk"));
    for sender in [
        "noreply@x.test",
        "owner-list@x.test",
        "list-request@x.test",
        "MAILER-DAEMON@x.test",
    ] {
        assert_eq!(
            declined(TO_ANA, &|i| i.envelope_from = sender),
            Some("automated_sender")
        );
    }
    let bcc_only = b"To: team@else.test\r\n\r\nx";
    assert_eq!(declined(bcc_only, &none), Some("not_addressed"));
    let discard = {
        let mut case = Case::new(TO_ANA);
        case.vacation.is_enabled = true;
        case.plan(|_| {}, Some(&outcome(vec![Action::Discard], false)))
    };
    assert_eq!(discard.reply_declined.unwrap().reason, Some("not_stored"));

    // Out of office only within its period.
    let mut case = Case::new(TO_ANA);
    case.vacation.is_enabled = true;
    case.vacation.from_date = Some(1_900_000_000);
    assert!(
        case.plan(|_| {}, Some(&outcome(vec![], true)))
            .reply
            .is_none()
    );

    // A script's vacation: its own :addresses count, :from must be ours, and
    // out of office does not answer a second time.
    let mut case = Case::new(b"To: shop@else.test\r\nSubject: Q\r\n\r\nx");
    case.vacation.is_enabled = true;
    let action = Action::Vacation(vacation_action(&["shop@else.test"]));
    let plan = case.plan(|_| {}, Some(&outcome(vec![action], true)));
    let reply = plan.reply.unwrap();
    assert_eq!(reply.source, ReplySource::Script);
    assert_eq!(
        (reply.from.as_str(), reply.body.as_str()),
        ("sales@example.org", "Gone fishing")
    );
    assert_eq!(reply.tracking_key, plan::script_reply_key(7, &[7; 32]));
    let mut forged = vacation_action(&["shop@else.test"]);
    forged.from = Some("boss@else.test".into());
    let plan = case.plan(|_| {}, Some(&outcome(vec![Action::Vacation(forged)], true)));
    assert_eq!(plan.reply.unwrap().from, "ana@example.org");
    // vacation off by policy: neither replies
    case.policy.vacation = false;
    let action = Action::Vacation(vacation_action(&["shop@else.test"]));
    assert!(
        case.plan(|_| {}, Some(&outcome(vec![action], true)))
            .reply
            .is_none()
    );
}

#[test]
fn a_bad_mime_reason_is_an_atomic_error() {
    let case = Case::new(TO_ANA);
    let mut action = vacation_action(&[]);
    action.mime = true;
    action.reason = "Subjéct: x\r\n\r\nbody".into();
    let plan = case.plan(
        |_| {},
        Some(&outcome(
            vec![Action::Vacation(action), fileinto("Work", &[])],
            false,
        )),
    );
    assert!(plan.error.is_some() && plan.reply.is_none());
    assert_eq!(targets(&plan), [(TargetMailbox::Id(1), 0, vec![])]);
}

/// RFC 5490 3.2: failing to create the mailbox `:create` names is an
/// error. A name the server will not create (organize.rs) cannot be, so it
/// is a runtime error at once, atomic like the others. A mailbox that
/// already has the name, made before the rule, still takes the message.
#[test]
fn creating_a_name_the_server_refuses_is_an_atomic_error() {
    let mut case = Case::new(TO_ANA);
    let create = |name: &str| Action::FileInto {
        mailbox: name.into(),
        mailbox_id: None,
        special_use: None,
        create: true,
        copy: false,
        flags: vec![],
    };
    let long = "x".repeat(256);
    for name in [
        "Cafe\u{301}",
        "Work/Cafe\u{301}",
        "\u{feff}x",
        "x\u{2028}",
        "u\u{378}",
        long.as_str(),
        // Blank to `str::trim`, and refused all the same: U+2028 and
        // U+2029 are not Net-Unicode, U+2000 is not NFC.
        "\u{2028}",
        "\u{2029}",
        " \u{2028}\u{2029} ",
        "\u{2000}",
    ] {
        let actions = vec![
            redirect("bo@else.test", true),
            create("Fine"),
            create(name),
            fileinto("Work", &[]),
        ];
        let plan = case.plan(|_| {}, Some(&outcome(actions, false)));
        let error = plan.error.as_ref().unwrap_or_else(|| panic!("{name:?}"));
        assert_eq!(error.code, rp_sieve::RuntimeCode::BadMailboxName);
        assert!(plan.error_text().unwrap().contains("not a valid"));
        assert_eq!(targets(&plan), [(TargetMailbox::Id(1), 0, vec![])]);
        assert!(plan.redirects.is_empty() && plan.notes.is_empty());
    }
    // Past the limits too: the name is refused, not merely left uncreated.
    let mut actions: Vec<_> = (0..4).map(|i| create(&format!("N{i}"))).collect();
    actions.push(create("Cafe\u{301}"));
    let plan = case.plan(|_| {}, Some(&outcome(actions, false)));
    let error = plan.error.as_ref().expect("past the per-message limit");
    assert_eq!(error.code, rp_sieve::RuntimeCode::BadMailboxName);
    assert_eq!(targets(&plan), [(TargetMailbox::Id(1), 0, vec![])]);
    let mut full = Case::new(TO_ANA);
    full.mailboxes
        .extend((100..1100).map(|id| mailbox(id, &format!("F{id}"), None)));
    for name in ["Cafe\u{301}", "\u{2028}"] {
        let actions = vec![redirect("bo@else.test", true), create(name)];
        let plan = full.plan(|_| {}, Some(&outcome(actions, false)));
        let error = plan.error.as_ref().unwrap_or_else(|| panic!("{name:?}"));
        assert_eq!(error.code, rp_sieve::RuntimeCode::BadMailboxName);
        assert!(plan.redirects.is_empty() && plan.notes.is_empty());
    }
    let plan = full.plan(|_| {}, Some(&outcome(vec![create("Fine")], false)));
    assert!(plan.error.is_none(), "{:?}", plan.error);
    assert_eq!(plan.notes, [Note::CreateLimit]);
    // A blank name the rule takes is still not created, and not an error.
    for name in [" ", "\u{3000}", " \u{a0} "] {
        let plan = case.plan(|_| {}, Some(&outcome(vec![create(name)], false)));
        assert!(plan.error.is_none(), "{name:?}: {:?}", plan.error);
        assert_eq!(plan.notes, [Note::CreateLimit], "{name:?}");
        assert_eq!(targets(&plan), [(TargetMailbox::Id(1), 0, vec![])]);
    }
    // Junk stays in Junk, so nothing is created and nothing fails.
    let junk = |i: &mut plan::PlanInput<'_>| i.junk = true;
    let plan = case.plan(junk, Some(&outcome(vec![create("Cafe\u{301}")], false)));
    assert!(plan.error.is_none(), "{:?}", plan.error);
    assert_eq!(plan.notes, [Note::JunkKept]);

    case.mailboxes.push(mailbox(6, "Cafe\u{301}", None));
    let actions = vec![create("Cafe\u{301}"), fileinto("Work", &[])];
    let plan = case.plan(|_| {}, Some(&outcome(actions, false)));
    assert!(plan.error.is_none(), "{:?}", plan.error);
    let ids: Vec<_> = targets(&plan).into_iter().map(|t| t.0).collect();
    assert_eq!(ids, [TargetMailbox::Id(6), TargetMailbox::Id(4)]);
}

#[test]
fn calendar_mail_filed_elsewhere_still_reaches_imip() {
    let case = Case::new(TO_ANA);
    let cal = |i: &mut plan::PlanInput<'_>| i.has_calendar_part = true;
    assert!(
        case.plan(cal, Some(&outcome(vec![fileinto("Work", &[])], false)))
            .imip
    );
    assert!(
        !case
            .plan(cal, Some(&outcome(vec![fileinto("Trash", &[])], false)))
            .imip
    );
    let junk = |i: &mut plan::PlanInput<'_>| {
        i.has_calendar_part = true;
        i.junk = true;
    };
    assert!(!case.plan(junk, Some(&outcome(vec![], true))).imip);
}

#[test]
fn compiled_scripts_are_cached_by_version() {
    let cache = Cache::new();
    let account = rp_core::AccountId::generate();
    let compile = || {
        rp_sieve::compile(
            "keep;",
            rp_sieve::Extensions::ALL,
            &rp_sieve::CompileLimits::DEFAULT,
        )
        .map(|c| c.script)
    };
    let a = cache.get_or_compile((account, 1, 1), compile).unwrap();
    let b = cache
        .get_or_compile((account, 1, 1), || -> std::result::Result<_, ()> {
            panic!()
        })
        .unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    cache.get_or_compile((account, 1, 2), compile).unwrap();
    assert_eq!(cache.len(), 2);
}

// --- delivery with real scripts, against PostgreSQL --------------------

fn inbound<'a>(raw: &'a [u8], from: &'a str, rcpt: &'a str) -> Inbound<'a> {
    Inbound {
        raw: Arc::new(raw.to_vec()),
        envelope_from: from,
        rcpt,
        source: InboundSource::Smtp,
        verdict: None,
        trace: None,
    }
}

/// Files under `dir`, at any depth.
fn files(dir: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|e| {
            let path = e.path();
            if path.is_dir() { files(&path) } else { 1 }
        })
        .sum()
}

async fn activate(mail: &Mail, account: &Account, script: &str) -> ScriptMeta {
    let name = format!("rules{}", mail.scripts(account).await.unwrap().len());
    let (meta, _) = mail
        .put_script(account, put(&name, script, true))
        .await
        .unwrap()
        .unwrap();
    meta
}

async fn folder(mail: &Mail, account: &Account, name: &str) -> (u32, Vec<rp_store::MessageRow>) {
    let mailbox = mail.mailbox(account.id, name).await.unwrap().unwrap();
    (
        mailbox.total,
        mail.messages(account.id, mailbox.id).await.unwrap(),
    )
}

const NEWS: &[u8] = b"From: news@list.example\r\nTo: ana@example.org\r\n\
    List-Id: <news.list.example>\r\nSubject: Weekly\r\nMessage-ID: <n1@list.example>\r\n\r\nNews\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn a_script_files_flags_and_creates_folders() {
    let (_dir, mail, ana) = mail().await;
    let work = mail
        .create_mailbox_path(ana.id, "Lists", true)
        .await
        .unwrap();
    let script = format!(
        "require [\"copy\", \"fileinto\", \"imap4flags\", \"mailbox\", \"mailboxid\"];\r\n\
         if header :contains \"list-id\" \"news.list.example\" {{\r\n\
         \x20   addflag \"\\\\Seen\";\r\n\
         \x20   fileinto :mailboxid \"M{}\" \"Elsewhere\";\r\n\
         \x20   fileinto :create :copy \"Archive/2026\";\r\n\
         \x20   stop;\r\n}}\r\n",
        work.id
    );
    let meta = activate(&mail, &ana, &script).await;
    assert!(!meta.generated);
    let outcome = mail
        .deliver_inbound(&ana, &inbound(NEWS, "news@list.example", "ana@example.org"))
        .await
        .unwrap();
    assert_eq!(outcome.trace.result, "filed");
    assert_eq!(
        outcome.stored.len(),
        1,
        "same flags: one email in two folders"
    );
    let (total, rows) = folder(&mail, &ana, "Lists").await;
    assert_eq!(total, 1);
    assert_eq!(
        rows[0].sys_flags & rp_core::flags::SEEN,
        rp_core::flags::SEEN
    );
    assert_eq!(folder(&mail, &ana, "Archive/2026").await.0, 1);
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 0);

    // The warning for a folder that does not exist, with its position.
    let check = mail
        .check_script(
            &ana,
            "require \"fileinto\";\r\nfileinto \"Archiv/2026\";\r\n",
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(check[0].code, rp_sieve::Code::UnknownMailbox);
    assert_eq!(check[0].line, 2);
    let errors = mail
        .check_script(
            &ana,
            "if header :contains \"subject\" \"x\" { filein \"Work\"; }",
        )
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(errors[0].code, rp_sieve::Code::UnknownCommand);
}

/// A `fileinto :create` of a name the server will not create fails the
/// script, as RFC 5490 3.2 asks: the message is kept, nothing else the
/// script asked for is done, and the error is recorded and the user told
/// (RFC 5228 2.10.6).
#[tokio::test(flavor = "multi_thread")]
async fn creating_a_refused_name_fails_the_script() {
    let (_dir, mail, ana) = mail().await;
    activate(
        &mail,
        &ana,
        "require [\"fileinto\", \"mailbox\"];\r\n\
         fileinto :create \"Lists\";\r\n\
         fileinto :create \"Cafe\u{301}\";\r\n",
    )
    .await;
    let before = mail.mailboxes(ana.id).await.unwrap().len();
    let outcome = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert_eq!(outcome.trace.result, "error");
    let error = outcome.trace.error.clone().unwrap();
    assert!(error.contains("not a valid"), "{error}");
    let script = &mail.scripts(&ana).await.unwrap()[0];
    assert_eq!(script.error_count, 1);
    assert_eq!(script.last_error.as_deref(), Some(error.as_str()));
    // The message and the notice of the error; no mailbox was made.
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 2);
    assert_eq!(mail.mailboxes(ana.id).await.unwrap().len(), before);
}

/// docs/quota.md 1, rule 6: the server's notice of a script error is
/// stored even in a full mailbox, as the inbound message it is about.
#[tokio::test(flavor = "multi_thread")]
async fn the_error_notice_reaches_a_full_mailbox() {
    let (_dir, mail, ana) = mail().await;
    activate(
        &mail,
        &ana,
        "require [\"fileinto\", \"mailbox\"];\r\nfileinto :create \"Cafe\u{301}\";\r\n",
    )
    .await;
    let update = crate::admin::UserUpdate {
        quota_bytes: Some(Some(0)),
        ..Default::default()
    };
    mail.update_user(None, ana.id, update).await.unwrap();
    let outcome = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert_eq!(outcome.trace.result, "error");
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 2);
}

/// Rule 5: local mail is refused whole when it does not fit, filters and
/// all; inbound SMTP mail is not (rule 4 decided at RCPT).
#[tokio::test(flavor = "multi_thread")]
async fn local_mail_meets_the_quota_and_inbound_mail_does_not() {
    let (dir, mail, ana) = mail().await;
    let update = crate::admin::UserUpdate {
        quota_bytes: Some(Some(10)),
        ..Default::default()
    };
    mail.update_user(None, ana.id, update).await.unwrap();
    let local = Inbound {
        source: InboundSource::Local,
        ..inbound(TO_ANA, "eva@example.org", "ana@example.org")
    };
    let error = mail.deliver_inbound(&ana, &local).await.unwrap_err();
    assert_eq!(error.refusal(), Some(rp_store::Refusal::OverQuota));
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 0);
    // Rule 3: no bytes written for it either, nor for a refused APPEND.
    assert_eq!(files(&dir.path().join("blobs")), 0);
    let inbox = mail.mailbox(ana.id, "INBOX").await.unwrap().unwrap();
    let raw = Arc::new(b"Subject: x\r\n\r\nmore than ten octets\r\n".to_vec());
    let error = mail.append(&ana, inbox.id, raw, 0, None).await.unwrap_err();
    assert_eq!(error.refusal(), Some(rp_store::Refusal::OverQuota));
    assert_eq!(files(&dir.path().join("blobs")), 0);
    let dsn = Inbound {
        source: InboundSource::Dsn,
        ..inbound(TO_ANA, "", "ana@example.org")
    };
    mail.deliver_inbound(&ana, &dsn).await.unwrap();
    mail.deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 2);
}

/// The store decides, not the check before the bytes are written: a
/// filter that files local mail twice with different flags stores two
/// copies, which the check for one copy lets through and the store
/// refuses whole (rules 2, 3 and 5).
#[tokio::test(flavor = "multi_thread")]
async fn the_store_refuses_local_copies_that_do_not_fit_together() {
    let (_dir, mail, ana) = mail().await;
    activate(
        &mail,
        &ana,
        "require [\"fileinto\", \"imap4flags\", \"mailbox\"];\r\n\
         fileinto :create :flags \"\\\\Flagged\" \"A\";\r\n\
         fileinto :create :flags \"$x\" \"B\";\r\n",
    )
    .await;
    let size = TO_ANA.len() as u64;
    let update = crate::admin::UserUpdate {
        quota_bytes: Some(Some(size * 3 / 2)),
        ..Default::default()
    };
    mail.update_user(None, ana.id, update).await.unwrap();
    let local = Inbound {
        source: InboundSource::Local,
        ..inbound(TO_ANA, "eva@example.org", "ana@example.org")
    };
    let error = mail.deliver_inbound(&ana, &local).await.unwrap_err();
    assert_eq!(error.refusal(), Some(rp_store::Refusal::OverQuota));
    assert_eq!(mail.quota(ana.id).await.unwrap().used, 0);
}

/// Rules 2 and 5 refuse a write: local mail that a full account's
/// filter discards or only redirects stores nothing, so it goes through.
#[tokio::test(flavor = "multi_thread")]
async fn local_mail_that_stores_nothing_needs_no_room() {
    let (_dir, mail, ana) = mail().await;
    let update = crate::admin::UserUpdate {
        quota_bytes: Some(Some(0)),
        ..Default::default()
    };
    mail.update_user(None, ana.id, update).await.unwrap();
    let local = Inbound {
        source: InboundSource::Local,
        ..inbound(TO_ANA, "eva@example.org", "ana@example.org")
    };
    activate(&mail, &ana, "redirect \"bo@else.test\";\r\n").await;
    let outcome = mail.deliver_inbound(&ana, &local).await.unwrap();
    assert_eq!(outcome.queue_ids.len(), 1, "the redirect went out");
    activate(&mail, &ana, "discard;\r\n").await;
    let outcome = mail.deliver_inbound(&ana, &local).await.unwrap();
    assert!(outcome.discarded);
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn out_of_office_replies_once_per_sender() {
    let (_dir, mail, ana) = mail().await;
    let on = VacationChange {
        is_enabled: Some(true),
        text_body: Some(Some("On holiday".into())),
        ..Default::default()
    };
    mail.set_vacation_response(&ana, on).await.unwrap().unwrap();
    let first = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    let reply = first.trace.autoreply.clone().unwrap();
    assert!(reply.sent, "{reply:?}");
    let queued = mail
        .queued_message(&first.queue_ids[0])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(queued.mail_from, "");
    let raw = String::from_utf8(mail.queued_message_raw(&queued).await.unwrap()).unwrap();
    assert!(raw.contains("Auto-Submitted: auto-replied"));
    assert!(raw.contains("In-Reply-To: <1@remote.test>"));
    assert!(raw.contains("On holiday"));
    let rcpts = mail.queued_recipients(&queued.id).await.unwrap();
    assert_eq!(rcpts[0].rcpt, "eva@remote.test");

    let second = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert_eq!(second.trace.autoreply.unwrap().reason, Some("recent"));
    let list = mail
        .deliver_inbound(&ana, &inbound(NEWS, "news@list.example", "ana@example.org"))
        .await
        .unwrap();
    assert_eq!(list.trace.autoreply.unwrap().reason, Some("list"));
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_carry_delivered_to_and_loops_stop() {
    let (_dir, mail, ana) = mail().await;
    activate(&mail, &ana, "redirect \"bo@else.test\";\r\n").await;
    let outcome = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert!(outcome.discarded);
    let (to, id) = outcome.trace.redirected.clone().unwrap();
    assert_eq!(to, ["bo@else.test"]);
    let queued = mail.queued_message(&id).await.unwrap().unwrap();
    assert_eq!(queued.mail_from, "ana@example.org");
    let raw = String::from_utf8(mail.queued_message_raw(&queued).await.unwrap()).unwrap();
    assert!(raw.contains("Delivered-To: ana@example.org\r\n"), "{raw}");
    assert!(raw.contains("(RustPost filter)"));
    assert!(raw.ends_with("Subject: Hola\r\nMessage-ID: <1@remote.test>\r\n\r\nx\r\n"));

    // Back again: a loop, kept, recorded, and one notice stored.
    let looped = [b"Delivered-To: ana@example.org\r\n".as_slice(), TO_ANA].concat();
    for _ in 0..2 {
        let outcome = mail
            .deliver_inbound(
                &ana,
                &inbound(&looped, "eva@remote.test", "ana@example.org"),
            )
            .await
            .unwrap();
        assert_eq!(outcome.trace.result, "error");
        assert!(outcome.trace.redirected.is_none());
    }
    let script = &mail.scripts(&ana).await.unwrap()[0];
    assert_eq!(script.error_count, 2);
    assert!(script.last_error.as_deref().unwrap().contains("loop"));
    // Two kept messages and one notice.
    let (total, _) = folder(&mail, &ana, "INBOX").await;
    assert_eq!(total, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn reject_discard_and_local_rules() {
    let (_dir, mail, ana) = mail().await;
    activate(
        &mail,
        &ana,
        "require \"ereject\";\r\nereject \"No thanks\";\r\n",
    )
    .await;
    let plan = mail
        .plan_delivery(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert_eq!(plan.reject.as_ref().unwrap().smtp_text(), "No thanks");
    assert!(plan.reject.as_ref().unwrap().extended);
    // An unverified sender gets no notice.
    let outcome = mail
        .execute_delivery(
            &ana,
            &inbound(TO_ANA, "eva@remote.test", "ana@example.org"),
            plan,
        )
        .await
        .unwrap();
    assert!(outcome.rejected.is_some() && outcome.queue_ids.is_empty());
    // A verified one does (the mixed case of section 3.7).
    let verified = SpamVerdict {
        junk: false,
        spamtest: 1,
        spamtest_text: "score=0.0 required=5.0".into(),
        sender_verified: true,
    };
    let mut message = inbound(TO_ANA, "eva@remote.test", "ana@example.org");
    message.verdict = Some(&verified);
    let outcome = mail.deliver_inbound(&ana, &message).await.unwrap();
    assert_eq!(
        outcome.trace.notice,
        Some(("ereject", "eva@remote.test".to_owned()))
    );
    let notice = mail
        .queued_message(&outcome.queue_ids[0])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(notice.mail_from, "");
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 0);

    activate(&mail, &ana, "discard;\r\n").await;
    let outcome = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert!(outcome.discarded && outcome.trace.result == "discarded");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_moves_matching_messages() {
    let (_dir, mail, ana) = mail().await;
    let news = mail
        .create_mailbox_path(ana.id, "News", true)
        .await
        .unwrap();
    for raw in [NEWS, TO_ANA, NEWS] {
        mail.deliver(&ana, Arc::new(raw.to_vec())).await.unwrap();
    }
    let inbox = mail.mailbox(ana.id, "INBOX").await.unwrap().unwrap();
    let script = format!(
        "require [\"fileinto\", \"imap4flags\", \"mailboxid\"];\r\n\
         if header :contains \"List-Id\" \"news.list.example\" {{\r\n\
         \x20   addflag \"\\\\Seen\";\r\n\
         \x20   fileinto :mailboxid \"M{}\" \"News\";\r\n}}\r\n",
        news.id
    );
    let refused = mail
        .start_run(&ana, inbox.id, "x", "redirect \"a@b.test\";")
        .await
        .unwrap()
        .unwrap_err();
    let RunRefusal::Invalid(diagnostics) = refused else {
        panic!("{refused:?}")
    };
    assert_eq!(diagnostics[0].code, rp_sieve::Code::NotAllowedInRun);
    let run = mail
        .start_run(&ana, inbox.id, "News", &script)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.state, RunState::Queued);
    assert_eq!(
        mail.start_run(&ana, inbox.id, "News", &script)
            .await
            .unwrap(),
        Err(RunRefusal::Busy)
    );
    assert_eq!(mail.run_sieve_jobs("node").await.unwrap(), 1);
    let done = mail.run(&ana, run.id).await.unwrap().unwrap();
    assert_eq!(
        (done.state, done.total, done.processed, done.matched),
        (RunState::Done, 3, 3, 2)
    );
    let (total, rows) = folder(&mail, &ana, "News").await;
    assert_eq!(total, 2);
    assert!(rows.iter().all(|r| r.sys_flags & rp_core::flags::SEEN != 0));
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 1);
    assert_eq!(mail.runs(&ana).await.unwrap().len(), 1);
    assert!(mail.cancel_run(&ana, run.id).await.unwrap());
    assert!(mail.runs(&ana).await.unwrap().is_empty());
    assert_eq!(mail.purge_sieve("node", unix_now()).await.unwrap(), 0);
}

/// Rule 7 of docs/virtual-folders.md: a filter files nothing into the
/// notes folder, by name, by `:create` under it, or by id. The message
/// goes where the default goes, and the delivery does not fail.
#[tokio::test(flavor = "multi_thread")]
async fn filters_file_nothing_into_the_notes_folder() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let ana = mail
        .create_user(
            org,
            "ana@example.org",
            "Ana",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    store
        .insert_grant(ana.id, "https://c.example/c.json", "Claude", "g")
        .await;
    let author = crate::note::NoteAuthor {
        grant_id: "g",
        client_id: "https://c.example/c.json",
        client_name: "Claude",
    };
    let input = crate::note::NoteInput {
        kind: "note".into(),
        title: "t".into(),
        body: "b".into(),
        ..Default::default()
    };
    let crate::note::NoteWritten::Written { mailbox_id, .. } =
        mail.write_note(&ana, author, input, 1).await.unwrap()
    else {
        panic!("not written");
    };
    for action in [
        "fileinto \"IA\";".to_owned(),
        "fileinto :create \"IA\";".to_owned(),
        "fileinto :create \"IA/Lists\";".to_owned(),
        format!("fileinto :mailboxid \"M{mailbox_id}\" \"IA\";"),
    ] {
        let script = format!("require [\"fileinto\", \"mailbox\", \"mailboxid\"];\r\n{action}\r\n");
        activate(&mail, &ana, &script).await;
        let before = folder(&mail, &ana, "INBOX").await.0;
        mail.deliver_inbound(&ana, &inbound(NEWS, "news@list.example", "ana@example.org"))
            .await
            .unwrap_or_else(|error| panic!("{action}: {error}"));
        assert_eq!(folder(&mail, &ana, "INBOX").await.0, before + 1, "{action}");
        assert_eq!(folder(&mail, &ana, "IA").await.0, 1, "{action}");
        assert!(
            mail.mailbox(ana.id, "IA/Lists").await.unwrap().is_none(),
            "{action}"
        );
    }

    // A run on a folder: the copy into IA is left out, the rest is done.
    let news = mail
        .create_mailbox_path(ana.id, "News", true)
        .await
        .unwrap();
    let inbox = mail.mailbox(ana.id, "INBOX").await.unwrap().unwrap();
    let script = "require [\"fileinto\", \"copy\"];\r\n\
                  fileinto :copy \"IA\";\r\nfileinto \"News\";\r\n";
    mail.start_run(&ana, inbox.id, "Into IA", script)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mail.run_sieve_jobs("node").await.unwrap(), 1);
    assert_eq!(folder(&mail, &ana, "IA").await.0, 1);
    assert_eq!(folder(&mail, &ana, "News").await.0, 4);
    assert_eq!(news.total, 0);
}

const PROGRAM: &[u8] = b"From: eva@remote.test\r\nTo: ana@example.org\r\n\
    Subject: Tool\r\nMessage-ID: <2@remote.test>\r\nMIME-Version: 1.0\r\n\
    Content-Type: multipart/mixed; boundary=b\r\n\r\n\
    --b\r\nContent-Type: text/plain\r\n\r\nhere\r\n\
    --b\r\nContent-Type: application/octet-stream; name=\"run.exe\"\r\n\r\nMZ\r\n--b--\r\n";

/// Lets programs through example.org, or not.
async fn allow_programs(mail: &Mail, allow: bool) {
    let revision = mail
        .attachment_policy("example.org")
        .await
        .unwrap()
        .revision;
    mail.update_attachment_policy(
        "example.org",
        crate::attachments::AttachmentPolicyChange {
            enabled: true,
            use_defaults: !allow,
            extensions: if allow {
                vec!["pdf".into()]
            } else {
                Vec::new()
            },
            block_encrypted: false,
            expected_revision: revision,
            save_id: None,
        },
    )
    .await
    .unwrap();
}

/// docs/attachments.md rule 6: an automatic reply is checked under the
/// policy of the address it is sent from, though its envelope sender is
/// null; refused, it is not sent, and the trace says why.
#[tokio::test(flavor = "multi_thread")]
async fn a_mime_vacation_reply_is_checked_under_its_from_address() {
    let (_dir, mail, ana) = mail().await;
    activate(
        &mail,
        &ana,
        "require \"vacation\";\r\n\
         vacation :mime text:\r\n\
         Content-Type: multipart/mixed; boundary=b\r\n\
         \r\n\
         --b\r\n\
         Content-Type: application/octet-stream; name=\"run.exe\"\r\n\
         \r\n\
         MZ\r\n\
         --b--\r\n\
         .\r\n;\r\n",
    )
    .await;
    let outcome = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    let reply = outcome.trace.autoreply.clone().unwrap();
    assert!(!reply.sent, "{reply:?}");
    assert_eq!(reply.reason, Some("attachment"));
    assert!(outcome.queue_ids.is_empty());
    // The message itself is kept.
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 1);
    // ana's domain lets programs through: the same reply goes.
    allow_programs(&mail, true).await;
    let other = b"From: luis@remote.test\r\nTo: ana@example.org\r\n\
        Subject: Hola\r\nMessage-ID: <3@remote.test>\r\n\r\nx\r\n";
    let outcome = mail
        .deliver_inbound(&ana, &inbound(other, "luis@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert!(outcome.trace.autoreply.unwrap().sent);
    let queued = mail
        .queued_message(&outcome.queue_ids[0])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(queued.mail_from, "");
    let raw = String::from_utf8(mail.queued_message_raw(&queued).await.unwrap()).unwrap();
    assert!(raw.contains("name=\"run.exe\""), "{raw}");
}

/// docs/attachments.md rule 6: a redirect's copy is checked under the
/// policy of the address that received the message; refused, the message
/// is kept instead, with a note.
#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_is_checked_under_the_receiving_address() {
    let (_dir, mail, ana) = mail().await;
    activate(&mail, &ana, "redirect \"bo@else.test\";\r\n").await;
    let outcome = mail
        .deliver_inbound(
            &ana,
            &inbound(PROGRAM, "eva@remote.test", "ana@example.org"),
        )
        .await
        .unwrap();
    assert!(outcome.trace.redirected.is_none());
    assert!(outcome.queue_ids.is_empty());
    assert!(
        outcome.trace.notes.contains(&"redirect_attachment"),
        "{:?}",
        outcome.trace.notes
    );
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 1);
    // The trace says where it was kept.
    let kept: Vec<&str> = outcome
        .trace
        .mailboxes
        .iter()
        .map(|m| m.0.as_str())
        .collect();
    assert_eq!(kept, ["INBOX"]);
    // A refused copy costs nothing of the rate: the next redirect goes.
    allow_programs(&mail, true).await;
    let outcome = mail
        .deliver_inbound(
            &ana,
            &inbound(PROGRAM, "eva@remote.test", "ana@example.org"),
        )
        .await
        .unwrap();
    let (to, id) = outcome.trace.redirected.clone().unwrap();
    assert_eq!(to, ["bo@else.test"]);
    let queued = mail.queued_message(&id).await.unwrap().unwrap();
    let raw = String::from_utf8(mail.queued_message_raw(&queued).await.unwrap()).unwrap();
    assert!(raw.contains("name=\"run.exe\""), "{raw}");
}

/// A mail with a sending rate of one, and its store.
async fn mail_with_rate_of_one() -> (
    tempfile::TempDir,
    Mail,
    Account,
    Arc<rp_store_postgres::PostgresStore>,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let policy = crate::OutboundPolicy {
        limiter: Arc::new(crate::MemoryRateLimiter::new(
            1,
            std::time::Duration::from_secs(3600),
        )),
        ..crate::OutboundPolicy::default()
    };
    let mail = Mail::new(store.clone(), Arc::new(blobs)).with_outbound_policy(policy);
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let ana = mail
        .create_user(
            org,
            "ana@example.org",
            "Ana",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    (dir, mail, ana, store)
}

/// Redirects take from the account's sending rate: past it, the message
/// is kept with a note.
#[tokio::test(flavor = "multi_thread")]
async fn redirects_are_rate_limited() {
    let (_dir, mail, ana, _store) = mail_with_rate_of_one().await;
    activate(&mail, &ana, "redirect \"bo@else.test\";\r\n").await;
    let first = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert!(first.trace.redirected.is_some());
    let second = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert!(second.trace.redirected.is_none());
    assert!(
        second.trace.notes.contains(&"redirect_limit"),
        "{:?}",
        second.trace.notes
    );
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 1);
}

/// docs/quota.md 1, rule 3 with RateCharge rule 3: a local delivery the
/// store refuses for room (two copies with different flags do not fit,
/// though one did when it was read before) wrote nothing, its redirect
/// either: the redirect's rate goes back, and the next one goes.
#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_refused_with_its_delivery_for_room_gives_its_rate_back() {
    let (_dir, mail, ana, _store) = mail_with_rate_of_one().await;
    activate(
        &mail,
        &ana,
        "require [\"copy\", \"imap4flags\", \"fileinto\", \"mailbox\"];\r\n\
         redirect :copy \"bo@else.test\";\r\nkeep;\r\n\
         fileinto :create :flags \"\\\\Seen\" \"Kept\";\r\n",
    )
    .await;
    let used = mail.quota(ana.id).await.unwrap().used;
    let size = TO_ANA.len() as u64;
    let limit = |bytes: Option<u64>| crate::admin::UserUpdate {
        quota_bytes: Some(bytes),
        ..Default::default()
    };
    mail.update_user(None, ana.id, limit(Some(used + size + size / 2)))
        .await
        .unwrap();
    let local = Inbound {
        source: InboundSource::Local,
        ..inbound(TO_ANA, "eva@example.org", "ana@example.org")
    };
    let error = mail.deliver_inbound(&ana, &local).await.unwrap_err();
    assert_eq!(error.refusal(), Some(rp_store::Refusal::OverQuota));
    assert_eq!(folder(&mail, &ana, "INBOX").await.0, 0);
    // With room again, the redirect goes: the refused one took nothing.
    mail.update_user(None, ana.id, limit(None)).await.unwrap();
    let again = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert!(again.trace.redirected.is_some(), "{:?}", again.trace.notes);
}

/// Files under `dir`, the blob store's among them.
fn files_in(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                files_in(&entry.path())
            } else {
                1
            }
        })
        .sum()
}

/// docs/quota.md 1, rule 3: a plan that only redirects, whose redirect is
/// refused (here by the rate), keeps the message instead; when that copy
/// does not fit, the delivery waits and its bytes are not written, as
/// for any filing (review of #42).
#[tokio::test(flavor = "multi_thread")]
async fn a_fallback_copy_that_does_not_fit_writes_no_bytes() {
    let (dir, mail, ana, _store) = mail_with_rate_of_one().await;
    activate(&mail, &ana, "redirect \"bo@else.test\";\r\n").await;
    // The redirect takes the rate.
    let first = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert!(first.trace.redirected.is_some(), "{:?}", first.trace.notes);
    let used = mail.quota(ana.id).await.unwrap().used;
    let limit = |bytes: Option<u64>| crate::admin::UserUpdate {
        quota_bytes: Some(bytes),
        ..Default::default()
    };
    mail.update_user(None, ana.id, limit(Some(used)))
        .await
        .unwrap();
    let files = files_in(dir.path());
    // Bytes of their own: no blob written before has them.
    let other = [TO_ANA, b"y\r\n"].concat();
    let local = Inbound {
        source: InboundSource::Local,
        ..inbound(&other, "eva@example.org", "ana@example.org")
    };
    let error = mail.deliver_inbound(&ana, &local).await.unwrap_err();
    assert_eq!(error.refusal(), Some(rp_store::Refusal::OverQuota));
    assert_eq!(files_in(dir.path()), files);
    // With room, the copy is kept.
    mail.update_user(None, ana.id, limit(None)).await.unwrap();
    let kept = mail.deliver_inbound(&ana, &local).await.unwrap();
    assert_eq!(kept.stored.len(), 1, "{:?}", kept.trace.notes);
    assert!(kept.trace.notes.contains(&"redirect_limit"));
}

/// A redirect whose delivery fails once its write was sent keeps what it
/// took from the rate: the write may have committed (RateCharge rule 2).
/// Tried again, the redirect is past the rate.
#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_keeps_its_rate_when_the_delivery_fails() {
    let (_dir, mail, ana, store) = mail_with_rate_of_one().await;
    activate(&mail, &ana, "redirect \"bo@else.test\";\r\n").await;
    store
        .execute_sql(
            "CREATE FUNCTION refuse_queue() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN RAISE EXCEPTION 'injected failure'; END $$; \
             CREATE TRIGGER refuse_queue BEFORE INSERT ON queue_message \
             FOR EACH ROW EXECUTE FUNCTION refuse_queue();",
        )
        .await;
    assert!(
        mail.deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
            .await
            .is_err()
    );
    store
        .execute_sql("DROP TRIGGER refuse_queue ON queue_message")
        .await;
    let again = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert!(again.trace.redirected.is_none());
    assert!(
        again.trace.notes.contains(&"redirect_limit"),
        "{:?}",
        again.trace.notes
    );
}

/// A redirect the transaction did not write (the daily limit) gives back
/// what it took from the rate (RateCharge rule 3).
#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_past_the_daily_limit_gives_its_rate_back() {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let limiter = Arc::new(crate::MemoryRateLimiter::new(
        2,
        std::time::Duration::from_secs(3600),
    ));
    let policy = crate::OutboundPolicy {
        limiter: limiter.clone(),
        ..crate::OutboundPolicy::default()
    };
    let mail = Mail::new(
        Arc::new(store),
        Arc::new(FsBlobStore::new(dir.path().join("b"))),
    )
    .with_outbound_policy(policy);
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let ana = mail
        .create_user(
            org,
            "ana@example.org",
            "Ana",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    mail.update_sieve_settings(SieveSettingsChange {
        max_redirects_per_day: Some(1),
        ..Default::default()
    })
    .await
    .unwrap();
    activate(&mail, &ana, "redirect \"bo@else.test\";\r\n").await;
    for expected in [None, Some("redirect_daily_limit")] {
        let outcome = mail
            .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
            .await
            .unwrap();
        assert_eq!(outcome.trace.redirected.is_none(), expected.is_some());
        if let Some(note) = expected {
            assert!(
                outcome.trace.notes.contains(&note),
                "{:?}",
                outcome.trace.notes
            );
        }
    }
    // One send of the two is left: the second redirect gave its back.
    use crate::RateLimiter;
    assert!(limiter.try_acquire(&ana.id.to_string(), 1));
}

/// docs/sieve.md: a redirect's copy is checked before the rate is taken.
/// A refused copy is noted `redirect_attachment` even past the rate, and
/// costs nothing of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_redirect_is_checked_before_the_rate() {
    let (_dir, mail, ana, _store) = mail_with_rate_of_one().await;
    activate(&mail, &ana, "redirect \"bo@else.test\";\r\n").await;
    // Refused with the rate free: it stays free.
    let refused = mail
        .deliver_inbound(
            &ana,
            &inbound(PROGRAM, "eva@remote.test", "ana@example.org"),
        )
        .await
        .unwrap();
    assert!(
        refused.trace.notes.contains(&"redirect_attachment"),
        "{:?}",
        refused.trace.notes
    );
    let first = mail
        .deliver_inbound(&ana, &inbound(TO_ANA, "eva@remote.test", "ana@example.org"))
        .await
        .unwrap();
    assert!(first.trace.redirected.is_some(), "{:?}", first.trace.notes);
    // Refused past the rate: still noted as refused.
    let refused = mail
        .deliver_inbound(
            &ana,
            &inbound(PROGRAM, "eva@remote.test", "ana@example.org"),
        )
        .await
        .unwrap();
    assert!(refused.trace.redirected.is_none());
    assert_eq!(refused.trace.notes, ["redirect_attachment"]);
}
