//! What happened to one recipient in one attempt.

use rp_smtp_wire::Reply;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Success,
    /// Try again later (4xx, network trouble, our own transient errors).
    Temporary,
    /// Give up and tell the sender (5xx, nonexistent domains, policy).
    Permanent,
}

/// 2xx and 3xx are success, 4xx temporary, 5xx permanent (RFC 5321,
/// section 4.2.1). Anything else is a broken server: try again.
pub fn classify(code: u16) -> Class {
    match code {
        200..=399 => Class::Success,
        500..=599 => Class::Permanent,
        _ => Class::Temporary,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub class: Class,
    /// RFC 3463 status, such as `5.1.1`, for the DSN.
    pub status: String,
    /// The remote reply, or our own reason in the same shape.
    pub detail: String,
    /// The host that answered, when one did.
    pub remote_mta: Option<String>,
    /// Whether `detail` is a reply from a remote SMTP server.
    pub smtp: bool,
}

impl Outcome {
    /// Our own verdict, written like an SMTP reply so traces read alike.
    pub fn local(class: Class, status: &str, text: &str) -> Self {
        let code = match class {
            Class::Success => 250,
            Class::Temporary => 451,
            Class::Permanent => 550,
        };
        Self {
            class,
            status: status.to_owned(),
            detail: format!("{code} {status} {text}"),
            remote_mta: None,
            smtp: false,
        }
    }

    pub fn temporary(status: &str, text: &str) -> Self {
        Self::local(Class::Temporary, status, text)
    }

    pub fn permanent(status: &str, text: &str) -> Self {
        Self::local(Class::Permanent, status, text)
    }

    pub fn from_reply(reply: &Reply, host: &str) -> Self {
        let class = classify(reply.code);
        let status = match reply.enhanced() {
            Some((c, s, d)) => format!("{c}.{s}.{d}"),
            None => match class {
                Class::Success => "2.0.0".into(),
                Class::Temporary => "4.0.0".into(),
                Class::Permanent => "5.0.0".into(),
            },
        };
        Self {
            class,
            status,
            detail: reply.summary(),
            remote_mta: Some(host.to_owned()),
            smtp: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(code: u16, text: &str) -> Reply {
        Reply {
            code,
            lines: vec![text.into()],
        }
    }

    #[test]
    fn classifies_by_reply_class() {
        assert_eq!(classify(250), Class::Success);
        assert_eq!(classify(354), Class::Success);
        assert_eq!(classify(421), Class::Temporary);
        assert_eq!(classify(452), Class::Temporary);
        assert_eq!(classify(550), Class::Permanent);
        assert_eq!(classify(554), Class::Permanent);
        assert_eq!(classify(199), Class::Temporary);
        assert_eq!(classify(600), Class::Temporary);
    }

    #[test]
    fn status_comes_from_the_enhanced_code_when_present() {
        let o = Outcome::from_reply(&reply(550, "5.1.1 no such user"), "mx.test");
        assert_eq!((o.class, o.status.as_str()), (Class::Permanent, "5.1.1"));
        assert_eq!(o.detail, "550 5.1.1 no such user");
        assert_eq!(o.remote_mta.as_deref(), Some("mx.test"));

        let o = Outcome::from_reply(&reply(451, "greylisted"), "mx.test");
        assert_eq!((o.class, o.status.as_str()), (Class::Temporary, "4.0.0"));
        let o = Outcome::from_reply(&reply(554, "rejected"), "mx.test");
        assert_eq!(o.status, "5.0.0");
    }

    #[test]
    fn local_outcomes_read_like_replies() {
        let o = Outcome::permanent("5.1.10", "domain accepts no mail (null MX)");
        assert_eq!(o.detail, "550 5.1.10 domain accepts no mail (null MX)");
        assert!(!o.smtp);
    }
}
