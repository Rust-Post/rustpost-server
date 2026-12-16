//! Built-in lists: free mail providers, URL shorteners, the brands that
//! are protected by default, and the English and Spanish phrases the
//! heuristics look for (docs/spam-engine.md 5). Administrators can change
//! the domain lists; the phrase lists are built in.
//!
//! Phrases are matched with Aho–Corasick, by whole words, over text
//! [`fold`]ed the same way as the phrases themselves: lower case, accents
//! stripped, apostrophes dropped, hyphens and runs of white space turned
//! into one space. The `normalized` form also undoes the usual disguises:
//! zero-width characters, leetspeak (`fr33`, `v1agra`, `c@sh`) and letters
//! spaced or dotted apart (`f r e e`, `v.i.a.g.r.a`).

use crate::settings::Brand;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

/// Mail providers anyone can get an address at.
pub const FREE_MAIL: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "hotmail.es",
    "live.com",
    "msn.com",
    "yahoo.com",
    "yahoo.es",
    "ymail.com",
    "aol.com",
    "icloud.com",
    "me.com",
    "mail.com",
    "gmx.com",
    "gmx.net",
    "gmx.de",
    "web.de",
    "proton.me",
    "protonmail.com",
    "zoho.com",
    "yandex.com",
    "yandex.ru",
    "mail.ru",
    "qq.com",
    "163.com",
    "terra.com.br",
    "bol.com.br",
    "libero.it",
    "orange.fr",
    "laposte.net",
    "t-online.de",
];

/// URL shorteners and redirect services.
pub const SHORTENERS: &[&str] = &[
    "bit.ly",
    "bitly.com",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
    "t.ly",
    "tiny.cc",
    "s.id",
    "v.gd",
    "lnkd.in",
    "qrco.de",
    "bl.ink",
    "short.io",
];

/// Brands phishers imitate most, with the registrable domains that are
/// really theirs.
pub fn default_brands() -> Vec<Brand> {
    let brand = |name: &str, domains: &[&str]| Brand {
        name: name.to_owned(),
        domains: domains.iter().map(|d| (*d).to_owned()).collect(),
    };
    vec![
        brand("PayPal", &["paypal.com", "paypal.me", "paypalobjects.com"]),
        brand(
            "Microsoft",
            &[
                "microsoft.com",
                "live.com",
                "outlook.com",
                "office.com",
                "microsoftonline.com",
                "office365.com",
                "sharepoint.com",
                "onedrive.com",
                "windows.net",
            ],
        ),
        brand("Apple", &["apple.com", "icloud.com", "me.com"]),
        brand(
            "Google",
            &[
                "google.com",
                "gmail.com",
                "googlemail.com",
                "youtube.com",
                "google.es",
            ],
        ),
        brand(
            "Amazon",
            &[
                "amazon.com",
                "amazon.es",
                "amazon.co.uk",
                "amazon.de",
                "amazon.fr",
                "amazon.it",
                "amazonaws.com",
                "amazon.com.mx",
            ],
        ),
        brand("Netflix", &["netflix.com"]),
        brand(
            "Facebook",
            &["facebook.com", "facebookmail.com", "fb.com", "meta.com"],
        ),
        brand("Instagram", &["instagram.com"]),
        brand("WhatsApp", &["whatsapp.com", "whatsapp.net"]),
        brand("LinkedIn", &["linkedin.com", "licdn.com"]),
        brand("DHL", &["dhl.com", "dhl.de", "dhl.es"]),
        brand("FedEx", &["fedex.com"]),
        brand("UPS", &["ups.com"]),
        brand("Correos", &["correos.es", "correos.com"]),
        brand("DocuSign", &["docusign.com", "docusign.net"]),
        brand("Dropbox", &["dropbox.com", "dropboxmail.com"]),
        brand("Adobe", &["adobe.com"]),
        brand(
            "Santander",
            &["santander.com", "bancosantander.es", "santander.co.uk"],
        ),
        brand("BBVA", &["bbva.com", "bbva.es", "bbva.mx"]),
        brand("CaixaBank", &["caixabank.es", "caixabank.com"]),
        brand("Bankinter", &["bankinter.com"]),
        brand(
            "Agencia Tributaria",
            &["agenciatributaria.es", "agenciatributaria.gob.es"],
        ),
        brand(
            "Mercado Libre",
            &[
                "mercadolibre.com",
                "mercadolibre.com.mx",
                "mercadolibre.com.ar",
                "mercadopago.com",
            ],
        ),
        brand("Binance", &["binance.com"]),
        brand("Coinbase", &["coinbase.com"]),
        brand("Steam", &["steampowered.com", "steamcommunity.com"]),
    ]
}

/// The phrase lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum List {
    /// Money, prizes, loans, investments.
    Financial,
    /// Asking for passwords, account or payment details.
    Credential,
    /// Pressing for immediate action.
    Urgency,
    /// Threatening to suspend or close an account.
    Threat,
    /// Words spammers disguise; for `OBFUSCATED_WORDS`.
    Spam,
}

pub const FINANCIAL: &[&str] = &[
    // English
    "you have won",
    "you have been selected",
    "you are a winner",
    "claim your prize",
    "claim your reward",
    "cash prize",
    "lottery winner",
    "winning ticket",
    "million dollars",
    "million usd",
    "million euros",
    "investment opportunity",
    "guaranteed return",
    "guaranteed income",
    "guaranteed profit",
    "double your money",
    "make money fast",
    "earn money from home",
    "earn extra cash",
    "extra income",
    "no credit check",
    "loan approved",
    "low interest loan",
    "instant loan",
    "pre approved",
    "debt relief",
    "consolidate your debt",
    "crypto investment",
    "bitcoin investment",
    "trading platform",
    "inheritance fund",
    "unclaimed funds",
    "next of kin",
    "beneficiary of the fund",
    "transfer the funds",
    "100% free",
    "risk free",
    "no strings attached",
    // Spanish
    "has ganado",
    "ha ganado",
    "usted ha sido seleccionado",
    "has sido seleccionado",
    "premio en efectivo",
    "reclame su premio",
    "reclama tu premio",
    "billete ganador",
    "ganador de la loteria",
    "millones de euros",
    "millones de dolares",
    "oportunidad de inversion",
    "inversion garantizada",
    "rentabilidad garantizada",
    "ingresos garantizados",
    "duplica tu dinero",
    "gana dinero",
    "gane dinero",
    "ganar dinero",
    "dinero rapido",
    "dinero facil",
    "prestamo personal",
    "prestamo rapido",
    "prestamo sin aval",
    "prestamo inmediato",
    "credito rapido",
    "sin aval",
    "sin comprobacion",
    "sin consultar asnef",
    "aprobacion inmediata",
    "intereses bajos",
    "fondos no reclamados",
    "herencia sin reclamar",
    "sin riesgo",
];

pub const CREDENTIAL: &[&str] = &[
    // English
    "verify your account",
    "confirm your account",
    "validate your account",
    "reactivate your account",
    "unlock your account",
    "restore your account",
    "verify your identity",
    "confirm your identity",
    "update your account information",
    "update your payment",
    "confirm your payment",
    "verify your payment",
    "update your billing",
    "confirm your billing",
    "verify your billing",
    "enter your password",
    "confirm your password",
    "verify your password",
    "provide your password",
    "your password will expire",
    "your password has expired",
    "login credentials",
    "sign in to verify",
    "log in to verify",
    "confirm your details",
    "verify your details",
    "update your details",
    "verify your information",
    "confirm your information",
    "enter your card details",
    "credit card number",
    "social security number",
    "mailbox quota",
    // Spanish
    "verifique su cuenta",
    "verifica tu cuenta",
    "confirme su cuenta",
    "confirma tu cuenta",
    "valide su cuenta",
    "valida tu cuenta",
    "reactive su cuenta",
    "reactiva tu cuenta",
    "verifique su identidad",
    "verifica tu identidad",
    "confirme su identidad",
    "confirma tu identidad",
    "actualice sus datos",
    "actualiza tus datos",
    "confirme sus datos",
    "confirma tus datos",
    "verifique sus datos",
    "verifica tus datos",
    "datos bancarios",
    "datos de su tarjeta",
    "datos de tu tarjeta",
    "numero de tarjeta",
    "introduzca su contrasena",
    "introduce tu contrasena",
    "su contrasena caducara",
    "tu contrasena caducara",
    "clave de firma",
    "tarjeta de coordenadas",
    "codigo de seguridad",
    "pin de su tarjeta",
];

pub const URGENCY: &[&str] = &[
    // English
    "act now",
    "act immediately",
    "respond immediately",
    "immediate action required",
    "immediate attention",
    "urgent action",
    "action required immediately",
    "within 24 hours",
    "within 48 hours",
    "within 12 hours",
    "expires today",
    "last chance",
    "final notice",
    "final warning",
    "final reminder",
    "limited time",
    "only today",
    "today only",
    "time is running out",
    "before it is too late",
    "dont delay",
    "do not delay",
    "hurry",
    // Spanish
    "actue ahora",
    "actua ahora",
    "accion inmediata",
    "de forma inmediata",
    "de inmediato",
    "inmediatamente",
    "urgente",
    "en las proximas 24 horas",
    "en las proximas 48 horas",
    "dentro de 24 horas",
    "dentro de 48 horas",
    "en un plazo de 24 horas",
    "en un plazo de 48 horas",
    "ultimo aviso",
    "ultima oportunidad",
    "aviso final",
    "tiempo limitado",
    "solo hoy",
    "no lo dejes pasar",
    "date prisa",
    "antes de que sea tarde",
];

pub const THREAT: &[&str] = &[
    // English
    "account will be suspended",
    "account has been suspended",
    "account will be closed",
    "account has been closed",
    "account will be locked",
    "account has been locked",
    "account has been limited",
    "account has been disabled",
    "account will be disabled",
    "account will be deactivated",
    "account will be terminated",
    "account is on hold",
    "suspend your account",
    "permanently suspended",
    "permanently deleted",
    "temporarily suspended",
    "temporarily locked",
    "unusual activity",
    "suspicious activity",
    "unauthorized access",
    "unauthorised access",
    "unusual sign in",
    "failure to comply",
    "failure to verify",
    "lose access",
    "loss of access",
    "legal action",
    // Spanish
    "cuenta sera suspendida",
    "cuenta ha sido suspendida",
    "cuenta sera bloqueada",
    "cuenta ha sido bloqueada",
    "cuenta sera cancelada",
    "cuenta ha sido cancelada",
    "cuenta sera desactivada",
    "cuenta ha sido desactivada",
    "cuenta bloqueada",
    "cuenta suspendida",
    "suspendida temporalmente",
    "bloqueada temporalmente",
    "actividad inusual",
    "actividad sospechosa",
    "acceso no autorizado",
    "perdera el acceso",
    "perderas el acceso",
    "cancelacion de su cuenta",
    "acciones legales",
];

/// Words spammers spell with symbols, digits or spaces. A plain match is
/// not a signal; a disguised one is.
pub const SPAM_WORDS: &[&str] = &[
    // English
    "viagra",
    "cialis",
    "levitra",
    "pharmacy",
    "pills",
    "casino",
    "lottery",
    "jackpot",
    "winner",
    "prize",
    "free",
    "cash",
    "money",
    "loan",
    "credit",
    "mortgage",
    "bitcoin",
    "crypto",
    "investment",
    "profit",
    "income",
    "sex",
    "porn",
    "nude",
    "penis",
    "enlargement",
    "replica",
    "rolex",
    "password",
    "account",
    "verify",
    "login",
    "bank",
    "paypal",
    "urgent",
    "offer",
    "discount",
    // Spanish
    "gratis",
    "dinero",
    "premio",
    "ganador",
    "prestamo",
    "credito",
    "hipoteca",
    "inversion",
    "ganancias",
    "loteria",
    "sexo",
    "adelgazar",
    "oferta",
    "descuento",
    "cuenta",
    "contrasena",
    "verificar",
    "banco",
    "urgente",
];

/// A text folded twice: `plain` only lower-cased and de-accented,
/// `normalized` with the disguises undone as well.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Folded {
    pub plain: String,
    pub normalized: String,
}

/// Characters that take no room: zero-width spaces and joiners, the word
/// joiner, the byte order mark, and the soft hyphen.
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
    )
}

/// Folds at most `max_bytes` of `text` (see the module's description).
/// Linear in the length of the text.
pub fn fold(text: &str, max_bytes: usize) -> Folded {
    let text = crate::url::cut(text, max_bytes);
    let plain = base(text, false);
    let stripped = base(text, true);
    Folded {
        plain,
        normalized: undisguise(&stripped),
    }
}

/// Lower case, accents and apostrophes gone, hyphens and white space one
/// space; invisible characters dropped when `drop_invisible`.
fn base(text: &str, drop_invisible: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut space = true;
    for c in text.nfkd() {
        for c in c.to_lowercase() {
            if is_combining_mark(c) || matches!(c, '\'' | '\u{2019}' | '`') {
                continue;
            }
            if drop_invisible && is_invisible(c) {
                continue;
            }
            if c.is_whitespace() || matches!(c, '-' | '_' | '\u{2010}' | '\u{2011}') {
                if !space {
                    out.push(' ');
                    space = true;
                }
                continue;
            }
            out.push(c);
            space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn leet(c: char) -> Option<char> {
    Some(match c {
        '0' => 'o',
        '1' => 'i',
        '3' => 'e',
        '4' => 'a',
        '5' => 's',
        '7' => 't',
        '@' => 'a',
        '$' => 's',
        _ => return None,
    })
}

/// Undoes leetspeak inside words and joins letters spaced or dotted apart.
fn undisguise(text: &str) -> String {
    let tokens: Vec<&str> = text.split(' ').collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < tokens.len() {
        // A run of single characters: "f r e e", "v 1 a g r a".
        let single = |t: &str| {
            let mut chars = t.chars();
            matches!((chars.next(), chars.next()), (Some(c), None) if c.is_alphabetic() || leet(c).is_some())
        };
        let mut end = i;
        while end < tokens.len() && single(tokens[end]) {
            end += 1;
        }
        let letters = tokens[i..end]
            .iter()
            .filter(|t| t.chars().all(char::is_alphabetic))
            .count();
        if end - i >= 3 && letters * 2 >= end - i {
            if !out.is_empty() {
                out.push(' ');
            }
            for token in &tokens[i..end] {
                out.extend(token.chars().map(|c| leet(c).unwrap_or(c)));
            }
            i = end;
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        word(tokens[i], &mut out);
        i += 1;
    }
    out
}

/// One space-free token, its disguises undone.
fn word(token: &str, out: &mut String) {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() > 30 || !chars.iter().any(|c| c.is_alphabetic()) {
        out.push_str(token);
        return;
    }
    // "v.i.a.g.r.a": single characters between dots.
    let dotted = chars.len() >= 5
        && chars.iter().enumerate().all(|(at, c)| {
            if at % 2 == 1 {
                *c == '.'
            } else {
                c.is_alphabetic() || leet(*c).is_some()
            }
        });
    if dotted {
        out.extend(chars.iter().step_by(2).map(|c| leet(*c).unwrap_or(*c)));
        return;
    }
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        if c == '@' || c == '$' {
            out.push(leet(c).unwrap_or(c));
            at += 1;
            continue;
        }
        if !c.is_ascii_digit() {
            out.push(c);
            at += 1;
            continue;
        }
        // A run of digits becomes letters only if every one of them maps
        // and it touches a letter: "fr33" yes, "24h" and "2024" no.
        let mut end = at;
        while end < chars.len() && chars[end].is_ascii_digit() {
            end += 1;
        }
        let maps = chars[at..end].iter().all(|c| leet(*c).is_some());
        let letter =
            |c: Option<&char>| c.is_some_and(|c| c.is_alphabetic() || *c == '@' || *c == '$');
        let touches =
            letter(at.checked_sub(1).and_then(|p| chars.get(p))) || letter(chars.get(end));
        for c in &chars[at..end] {
            out.push(if maps && touches {
                leet(*c).unwrap_or(*c)
            } else {
                *c
            });
        }
        at = end;
    }
}

/// An Aho–Corasick automaton over one folded phrase list.
struct Matcher {
    automaton: AhoCorasick,
    /// For each pattern, the phrase of the list it stands for.
    phrases: Vec<&'static str>,
}

impl Matcher {
    fn new(list: &'static [&'static str], variants: bool) -> Self {
        let mut patterns = Vec::new();
        let mut phrases = Vec::new();
        for phrase in list {
            let folded = base(phrase, true);
            // "1" folds to "i", so "c1alis" and "l0an" need an "i" variant
            // of every "l".
            if variants && folded.contains('l') {
                patterns.push(folded.replace('l', "i"));
                phrases.push(*phrase);
            }
            patterns.push(folded);
            phrases.push(*phrase);
        }
        let automaton = AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .build(&patterns)
            .expect("the built-in phrase lists compile");
        Self { automaton, phrases }
    }

    /// The distinct phrases found in `text` as whole words, in list order.
    fn find(&self, text: &str) -> Vec<&'static str> {
        let mut found = vec![false; self.phrases.len()];
        for m in self.automaton.find_overlapping_iter(text) {
            let before = text[..m.start()].chars().next_back();
            let after = text[m.end()..].chars().next();
            if before.is_some_and(char::is_alphanumeric) || after.is_some_and(char::is_alphanumeric)
            {
                continue;
            }
            found[m.pattern().as_usize()] = true;
        }
        let mut out: Vec<&'static str> = Vec::new();
        for (at, hit) in found.into_iter().enumerate() {
            if hit && !out.contains(&self.phrases[at]) {
                out.push(self.phrases[at]);
            }
        }
        out
    }
}

static FINANCIAL_MATCHER: LazyLock<Matcher> = LazyLock::new(|| Matcher::new(FINANCIAL, false));
static CREDENTIAL_MATCHER: LazyLock<Matcher> = LazyLock::new(|| Matcher::new(CREDENTIAL, false));
static URGENCY_MATCHER: LazyLock<Matcher> = LazyLock::new(|| Matcher::new(URGENCY, false));
static THREAT_MATCHER: LazyLock<Matcher> = LazyLock::new(|| Matcher::new(THREAT, false));
static SPAM_MATCHER: LazyLock<Matcher> = LazyLock::new(|| Matcher::new(SPAM_WORDS, true));

/// The distinct phrases of `list` in `folded` text (a [`Folded`] form),
/// by whole words.
pub fn find(list: List, folded: &str) -> Vec<&'static str> {
    let matcher: &Matcher = match list {
        List::Financial => &FINANCIAL_MATCHER,
        List::Credential => &CREDENTIAL_MATCHER,
        List::Urgency => &URGENCY_MATCHER,
        List::Threat => &THREAT_MATCHER,
        List::Spam => &SPAM_MATCHER,
    };
    matcher.find(folded)
}

/// Spam words that appear only once the disguises are undone.
pub fn disguised(folded: &Folded) -> Vec<&'static str> {
    let plain = find(List::Spam, &folded.plain);
    find(List::Spam, &folded.normalized)
        .into_iter()
        .filter(|word| !plain.contains(word))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_domains_are_valid_registrable_domains() {
        for domain in FREE_MAIL.iter().chain(SHORTENERS) {
            assert!(crate::url::normalize_domain(domain).is_some(), "{domain}");
        }
        for brand in default_brands() {
            for domain in &brand.domains {
                assert_eq!(
                    crate::url::registrable_domain(domain).as_deref(),
                    Some(domain.as_str()),
                    "{}",
                    brand.name
                );
            }
        }
    }

    fn folded(text: &str) -> Folded {
        fold(text, 1 << 20)
    }

    #[test]
    fn folding_lowers_strips_accents_and_joins_lines() {
        let f = folded("¡Préstamo  RÁPIDO!\nsin-aval, don\u{2019}t");
        assert_eq!(f.plain, "¡prestamo rapido! sin aval, dont");
        assert_eq!(f.plain, f.normalized);
        assert_eq!(folded("contraseña ﬁnal").plain, "contrasena final");
    }

    #[test]
    fn disguises_are_undone_only_in_the_normalized_form() {
        let f = folded("FR33 v1agra c@sh $ave l0an f r e e v.i.a.g.r.a v\u{200B}iagra");
        assert_eq!(
            f.normalized,
            "free viagra cash save loan free viagra viagra"
        );
        assert!(f.plain.contains("fr33"));
        let words = disguised(&f);
        for word in ["free", "viagra", "cash", "loan"] {
            assert!(words.contains(&word), "{word}: {words:?}");
        }
    }

    #[test]
    fn numbers_and_ordinary_text_stay_as_they_are() {
        for text in [
            "Meet at 10:30 on 2024-05-01, room 4B, 24h support, 100% sure",
            "a b c",
            "the free plan costs $0 and verify(x) returns 1",
            "U.S. office",
            "commit 5d3f1a7c0e1b2a3c4d5e6f708192a3b4c5d6e7f8",
            "Привет мир, καλημέρα, 你好",
        ] {
            let f = folded(text);
            assert!(disguised(&f).is_empty(), "{text}: {:?}", disguised(&f));
        }
        assert_eq!(folded("24h 2024").normalized, "24h 2024");
    }

    #[test]
    fn phrases_match_whole_words_in_both_languages() {
        let f = folded("Please VERIFY your account within 24 hours. Su cuenta será suspendida.");
        assert_eq!(
            find(List::Credential, &f.normalized),
            ["verify your account"]
        );
        assert_eq!(find(List::Urgency, &f.normalized), ["within 24 hours"]);
        assert_eq!(
            find(List::Threat, &f.normalized),
            ["cuenta sera suspendida"]
        );
        // Inside a longer word it is no match.
        let f = folded("unhurrying people; actuel ahora");
        assert!(find(List::Urgency, &f.normalized).is_empty());
        let f = folded("¡Has ganado! Préstamo rápido sin aval");
        assert_eq!(
            find(List::Financial, &f.normalized),
            ["has ganado", "prestamo rapido", "sin aval"]
        );
    }

    #[test]
    fn folding_is_bounded_and_linear() {
        let huge = "fr33 v 1 a g r a ".repeat(200_000);
        let started = std::time::Instant::now();
        let f = fold(&huge, 256 * 1024);
        assert!(f.plain.len() <= 256 * 1024);
        assert!(!disguised(&f).is_empty());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}
