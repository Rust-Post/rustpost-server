//! The iMIP email for one outbox row (RFC 6047; docs/calendar.md section
//! 6.8): one message per recipient, with the iTIP object both as the
//! `text/calendar` alternative and as an `invite.ics` attachment.

use super::{apply, ical as ic, wording};
use rp_ical::IcalObject;
use rp_mime::{Attachment, Body, Mailbox, Message};

pub(crate) struct Party {
    pub name: Option<String>,
    pub address: String,
}

/// The display name the iTIP object gives `address`, if any.
pub(crate) fn name_in(itip: &IcalObject, address: &str) -> Option<String> {
    ic::events(itip).find_map(|event| {
        event
            .lines
            .iter()
            .filter(|line| line.name == "ORGANIZER" || line.name == "ATTENDEE")
            .find(|line| ic::address(line).as_deref() == Some(address))
            .and_then(|line| ic::param(line, "CN"))
            .filter(|cn| !cn.trim().is_empty())
            .map(str::to_owned)
    })
}

pub(crate) fn build(method: &str, itip: &IcalObject, from: Party, to: Party, now: i64) -> Vec<u8> {
    let updated = method == "REQUEST" && ic::events(itip).any(|event| ic::sequence(event) > 0);
    let replier = apply::replier(itip);
    let replier_name = replier.as_ref().map(|(address, partstat)| {
        let name = name_in(itip, address).unwrap_or_else(|| address.clone());
        (name, partstat.clone())
    });
    let replier = replier_name
        .as_ref()
        .map(|(name, partstat)| (name.as_str(), partstat.as_str()));
    let subject = wording::subject(method, itip, updated, replier.map(|(_, p)| p));
    let text = wording::text(method, itip, replier);
    let html = wording::html(method, itip, replier);
    let calendar = itip.to_text();
    let domain = rp_core::domain_of(&from.address)
        .unwrap_or("localhost")
        .to_owned();
    let seed = uuid::Uuid::new_v4().simple().to_string();
    let body = Body::Multipart {
        subtype: "mixed",
        parts: vec![
            Body::Multipart {
                subtype: "alternative",
                parts: vec![
                    Body::Text { html: false, text },
                    Body::Text {
                        html: true,
                        text: html,
                    },
                    Body::Calendar {
                        method: method.to_owned(),
                        text: calendar.clone(),
                    },
                ],
            },
            Body::Attachment(Attachment {
                media_type: "application/ics".into(),
                charset: None,
                name: Some("invite.ics".into()),
                inline: false,
                cid: None,
                bytes: calendar.into_bytes(),
            }),
        ],
    };
    let message = Message {
        from: vec![Mailbox {
            name: from.name,
            email: from.address,
        }],
        sender: None,
        to: vec![Mailbox {
            name: to.name,
            email: to.address,
        }],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: Some(subject),
        date: rp_mime::date_rfc5322(now),
        message_id: format!("{}@{domain}", uuid::Uuid::new_v4().simple()),
        in_reply_to: Vec::new(),
        references: Vec::new(),
        body,
        boundary_seed: seed,
    };
    rp_mime::build(&message)
}
