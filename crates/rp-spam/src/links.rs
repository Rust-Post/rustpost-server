//! The URL analyzer (docs/spam-engine.md 5, "urls"): what the links of a
//! message say about it, without ever visiting one (rule 11).
//!
//! Rules it keeps:
//!
//! 1. It reads only the links of the shared view (at most `maxUrls`) and
//!    never waits on anything; the DNS lists are another analyzer
//!    ([`crate::url_lists`]).
//! 2. Hosts are deduplicated before the expensive checks, and the
//!    lookalike comparison looks at no more than [`MAX_LOOKALIKE`]
//!    registrable domains, so the work is bounded whatever the settings.
//! 3. Protected domains are the configured ones, the brands' domains and,
//!    when `phishing.includeLocalDomains`, the server's own. They are
//!    prepared once per settings revision and set of local domains.
//! 4. A protected domain is never its own lookalike, spoof or foreign
//!    sign-in page; a domain of one brand is never a mismatch for another
//!    domain of the same brand.
//! 5. Evidence is host names only (`Link::redacted` form), never paths or
//!    queries (rule 13).

use crate::catalog;
use crate::engine::{BoxFuture, Failure, Hit, Input, Kind, Output, SpamAnalyzer};
use crate::settings::Settings;
use crate::url::{Link, LinkSource, domain_in_text, parse_link, registrable_domain, to_unicode};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use unicode_normalization::UnicodeNormalization;

/// The most registrable domains compared with the protected ones per
/// message.
pub const MAX_LOOKALIKE: usize = 50;

/// The shortest protected label compared by edit distance.
pub const MIN_EDIT_LABEL: usize = 6;

/// Top-level domains phishers swap for one another (`paypal.net` for
/// `paypal.com`). Country codes are left out: brands own many of theirs.
const GENERIC_TLDS: &[&str] = &[
    "com", "net", "org", "info", "biz", "co", "io", "xyz", "top", "online", "site", "shop",
    "store", "club", "live", "app", "vip", "icu", "buzz", "support", "help", "services", "link",
    "click", "website", "tech", "cc",
];

/// Brand and protected labels too common as words to mean the brand in
/// someone else's host name.
const COMMON_LABELS: &[&str] = &[
    "live", "office", "windows", "apple", "steam", "meta", "outlook", "mail", "email", "home",
    "online", "secure", "login", "account", "service", "support", "example",
];

/// Query keys that carry where to go next.
const REDIRECT_KEYS: &[&str] = &[
    "url",
    "u",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "redir",
    "next",
    "target",
    "dest",
    "destination",
    "continue",
    "return",
    "returnurl",
    "return_url",
    "goto",
    "to",
    "link",
];

/// Path words of sign-in pages.
const LOGIN_WORDS: &[&str] = &[
    "login",
    "log-in",
    "signin",
    "sign-in",
    "logon",
    "verify",
    "verification",
    "account",
    "secure",
    "webscr",
    "wp-login",
    "iniciar-sesion",
    "acceder",
    "acceso",
];

pub struct Urls {
    prepared: Mutex<Option<(u64, Arc<Prepared>)>>,
}

/// The URL analyzer, for the engine.
pub fn urls() -> Arc<dyn SpamAnalyzer> {
    Arc::new(Urls::new())
}

impl Default for Urls {
    fn default() -> Self {
        Self::new()
    }
}

impl Urls {
    pub fn new() -> Self {
        Self {
            prepared: Mutex::new(None),
        }
    }

    /// The protected set for these settings, from the cache when the
    /// revision and the local domains are the same.
    fn prepared(&self, input: &Input) -> Arc<Prepared> {
        let mut hasher = DefaultHasher::new();
        input.revision.hash(&mut hasher);
        if input.settings.phishing.include_local_domains {
            input.local_domains.hash(&mut hasher);
        }
        let key = hasher.finish();
        if let Ok(cached) = self.prepared.lock()
            && let Some((at, prepared)) = cached.as_ref()
            && *at == key
        {
            return prepared.clone();
        }
        let prepared = Arc::new(Prepared::new(&input.settings, &input.local_domains));
        if let Ok(mut cached) = self.prepared.lock() {
            *cached = Some((key, prepared.clone()));
        }
        prepared
    }
}

impl SpamAnalyzer for Urls {
    fn name(&self) -> &'static str {
        catalog::URLS
    }

    fn kind(&self) -> Kind {
        Kind::Cpu
    }

    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        let prepared = self.prepared(input);
        Box::pin(std::future::ready(Ok(analyze(input, &prepared))))
    }
}

/// One protected domain, ready for comparison.
struct Protected {
    domain: String,
    /// The skeleton of its first label.
    label: Vec<char>,
    suffix: String,
}

/// What the settings make of the protected domains and the lists.
pub struct Prepared {
    protected: HashSet<String>,
    /// Skeleton of a protected domain → the domain.
    skeletons: HashMap<String, String>,
    entries: Vec<Protected>,
    /// Domain → the brands it belongs to.
    brand_of: HashMap<String, Vec<usize>>,
    /// Brand names and protected labels that must not appear in another
    /// host name.
    spoof_tokens: HashSet<String>,
    shorteners: HashSet<String>,
    blocklist: HashSet<String>,
    allowlist: HashSet<String>,
}

/// Domains as the settings allow them (`Bücher.example.`), in the form
/// links have: ASCII, lower case, no trailing dot.
fn lower_set<'a>(list: impl IntoIterator<Item = &'a String>) -> HashSet<String> {
    list.into_iter()
        .filter_map(|d| crate::url::normalize_domain(d))
        .collect()
}

/// `paypal.co.uk` → (`paypal`, `co.uk`).
fn split_registrable(domain: &str) -> (&str, &str) {
    domain.split_once('.').unwrap_or((domain, ""))
}

impl Prepared {
    pub fn new(settings: &Settings, local_domains: &[String]) -> Self {
        let phishing = &settings.phishing;
        let mut protected: BTreeSet<String> = BTreeSet::new();
        let mut brand_of: HashMap<String, Vec<usize>> = HashMap::new();
        let mut spoof_tokens = HashSet::new();
        let add = |domain: &str, protected: &mut BTreeSet<String>| {
            if let Some(reg) =
                crate::url::normalize_domain(domain).and_then(|domain| registrable_domain(&domain))
            {
                protected.insert(reg);
            }
        };
        for domain in &phishing.protected_domains {
            add(domain, &mut protected);
        }
        if phishing.include_local_domains {
            for domain in local_domains {
                add(domain, &mut protected);
            }
        }
        for (at, brand) in phishing.brands.iter().enumerate() {
            for domain in &brand.domains {
                add(domain, &mut protected);
                if let Some(domain) = crate::url::normalize_domain(domain) {
                    brand_of.entry(domain).or_default().push(at);
                }
            }
            let token: String = brand
                .name
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .map(|c| c.to_ascii_lowercase())
                .collect();
            spoof_tokens.insert(token);
        }
        let mut skeletons = HashMap::new();
        let mut entries = Vec::new();
        for domain in &protected {
            skeletons.insert(skeleton(&to_unicode(domain)), domain.clone());
            let (label, suffix) = split_registrable(domain);
            spoof_tokens.insert(label.to_owned());
            entries.push(Protected {
                domain: domain.clone(),
                label: skeleton(&to_unicode(label)).chars().collect(),
                suffix: suffix.to_owned(),
            });
        }
        spoof_tokens.retain(|t| t.len() >= 4 && !COMMON_LABELS.contains(&t.as_str()));
        Self {
            protected: protected.into_iter().collect(),
            skeletons,
            entries,
            brand_of,
            spoof_tokens,
            shorteners: lower_set(&settings.urls.shorteners),
            blocklist: lower_set(&settings.urls.blocklist),
            allowlist: lower_set(&settings.urls.allowlist),
        }
    }

    pub fn is_protected(&self, registrable: &str) -> bool {
        self.protected.contains(registrable)
    }

    fn same_brand(&self, a: &str, b: &str) -> bool {
        match (self.brand_of.get(a), self.brand_of.get(b)) {
            (Some(x), Some(y)) => x.iter().any(|i| y.contains(i)),
            _ => false,
        }
    }

    /// The protected domain `registrable` imitates, if any.
    pub fn lookalike(&self, registrable: &str) -> Option<&str> {
        if self.protected.contains(registrable) {
            return None;
        }
        let unicode = to_unicode(registrable);
        if let Some(domain) = self.skeletons.get(&skeleton(&unicode)) {
            return Some(domain);
        }
        let (label, suffix) = split_registrable(registrable);
        let label: Vec<char> = skeleton(&to_unicode(label)).chars().collect();
        let generic = |s: &str| GENERIC_TLDS.contains(&s);
        for entry in &self.entries {
            let n = entry.label.len();
            // One letter off a short name is too often another word
            // ("ample" and "apple"): short names count by skeleton alone.
            if n < MIN_EDIT_LABEL {
                continue;
            }
            let swap = suffix != entry.suffix;
            if swap && !(generic(suffix) && generic(&entry.suffix)) {
                continue;
            }
            let limit = if n >= 9 { 2 } else { 1 };
            if let Some(distance) = bounded_distance(&label, &entry.label, limit)
                && (distance > 0 || swap)
            {
                return Some(&entry.domain);
            }
        }
        None
    }

    /// A brand or protected label used in a host that is not theirs.
    fn spoofs(&self, link: &Link) -> Option<String> {
        let registrable = link.registrable.as_deref()?;
        if self.protected.contains(registrable) {
            return None;
        }
        let (_, suffix) = split_registrable(registrable);
        let left = link
            .host
            .strip_suffix(suffix)
            .map_or(link.host.as_str(), |h| h.trim_end_matches('.'));
        left.split('.')
            .flat_map(|label| std::iter::once(label).chain(label.split('-')))
            .find(|token| self.spoof_tokens.contains(*token))
            .map(str::to_owned)
    }

    fn listed(list: &HashSet<String>, link: &Link) -> bool {
        if list.is_empty() {
            return false;
        }
        // The host and every parent of it.
        let mut host = link.host.as_str();
        loop {
            if list.contains(host) {
                return true;
            }
            match host.split_once('.') {
                Some((_, parent)) if parent.contains('.') => host = parent,
                _ => return false,
            }
        }
    }
}

/// The TR39 skeleton of a domain, then NFKC, lower case, and the folds
/// phishers rely on: `rn`→`m`, `vv`→`w`, `0`→`o`, `1`→`l`.
pub fn skeleton(domain: &str) -> String {
    let raw: String = unicode_security::skeleton(crate::url::cut(domain, 253)).collect();
    let folded: String = raw
        .nfkc()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            c => c,
        })
        .collect();
    folded.replace("rn", "m").replace("vv", "w")
}

/// The edit distance of `a` and `b` if it is at most `limit`. Banded, so
/// O(limit × length).
pub fn bounded_distance(a: &[char], b: &[char], limit: usize) -> Option<usize> {
    if a.len().abs_diff(b.len()) > limit {
        return None;
    }
    let (n, m) = (a.len(), b.len());
    let wide = usize::MAX / 2;
    let mut previous: Vec<usize> = (0..=m).collect();
    let mut current = vec![wide; m + 1];
    for i in 1..=n {
        let low = i.saturating_sub(limit).max(1);
        let high = (i + limit).min(m);
        current.iter_mut().for_each(|v| *v = wide);
        current[0] = if i <= limit { i } else { wide };
        let mut best = current[0];
        for j in low..=high {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let value = (previous[j - 1] + cost)
                .min(previous[j] + 1)
                .min(current[j - 1] + 1);
            current[j] = value;
            best = best.min(value);
        }
        if best > limit {
            return None;
        }
        std::mem::swap(&mut previous, &mut current);
    }
    (previous[m] <= limit).then_some(previous[m])
}

/// Links a reader follows (not images).
fn clickable(link: &Link) -> bool {
    link.is_http() && link.source != LinkSource::Image
}

/// Collects up to ten distinct pieces of evidence per rule.
#[derive(Default)]
struct Found(Vec<(&'static str, &'static str, Vec<String>)>);

impl Found {
    fn add(&mut self, rule: &'static str, explanation: &'static str, evidence: String) {
        match self.0.iter_mut().find(|(r, _, _)| *r == rule) {
            Some((_, _, list)) => {
                if list.len() < 10 && !list.contains(&evidence) {
                    list.push(evidence);
                }
            }
            None => self.0.push((rule, explanation, vec![evidence])),
        }
    }

    fn hits(self) -> Vec<Hit> {
        self.0
            .into_iter()
            .map(|(rule, explanation, evidence)| Hit::new(rule, explanation).evidence(evidence))
            .collect()
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(hex) = text.get(i + 1..i + 3)
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The registrable domain of a URL carried in a redirect parameter, when
/// it is not the link's own.
fn redirect_target(link: &Link) -> Option<String> {
    for pair in link.query.split('&').take(64) {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if !REDIRECT_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
            continue;
        }
        let value = percent_decode(crate::url::cut(value, 2048));
        let lower = value.trim().to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            continue;
        }
        let target = parse_link(value.trim(), LinkSource::Other, None)?;
        let theirs = target.registrable.clone().unwrap_or(target.host.clone());
        if Some(&theirs) != link.registrable.as_ref() {
            return Some(theirs);
        }
    }
    None
}

/// Whether a path names a sign-in page.
fn login_path(path: &str) -> bool {
    path.to_ascii_lowercase()
        .split('/')
        .take(32)
        .map(|segment| segment.rsplit_once('.').map_or(segment, |(stem, _)| stem))
        .any(|segment| {
            LOGIN_WORDS.contains(&segment)
                || segment
                    .split(['-', '_'])
                    .any(|word| word != segment && LOGIN_WORDS.contains(&word))
        })
}

fn private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => {
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()
        }
        std::net::IpAddr::V6(ip) => ip.is_loopback() || ip.is_unspecified(),
    }
}

/// Runs every URL check over one message.
pub fn analyze(input: &Input, prepared: &Prepared) -> Output {
    let view = &input.view;
    let mut found = Found::default();
    let own = input
        .authenticated_domain
        .as_deref()
        .map(|d| registrable_domain(d).unwrap_or_else(|| d.to_ascii_lowercase()));
    let author = view
        .author()
        .and_then(|a| a.domain())
        .map(|d| registrable_domain(d).unwrap_or_else(|| d.to_ascii_lowercase()));

    // Rule 2: one pass over the links per host.
    let mut hosts: HashSet<&str> = HashSet::new();
    let mut registrables: Vec<&str> = Vec::new();
    let mut seen_registrable: HashSet<&str> = HashSet::new();
    for link in &view.links {
        let host_new = hosts.insert(link.host.as_str());
        let reg = link.registrable.as_deref();
        if let Some(reg) = reg
            && seen_registrable.insert(reg)
        {
            registrables.push(reg);
        }
        let shown = link.redacted();

        // Per link: anchor text naming another domain.
        if link.source == LinkSource::Anchor
            && let Some(text) = link.text.as_deref()
            && let Some(named) = domain_in_text(text)
        {
            let named_reg = registrable_domain(&named).unwrap_or_else(|| named.clone());
            let target = reg.map_or_else(|| link.host.clone(), str::to_owned);
            let differs = named_reg != target && named != link.host;
            let excused = prepared.same_brand(&named_reg, &target)
                // Click tracking in a bulk mailing rewrites every link;
                // only a protected name is worth the trouble there.
                || (view.is_bulk() && !prepared.is_protected(&named_reg));
            if differs && !excused {
                found.add(
                    "URL_HREF_MISMATCH",
                    "a link shows one domain and goes to another",
                    format!("{named} → {}", link.host),
                );
            }
        }
        if !host_new {
            continue;
        }
        if let Some(ip) = link.ip
            && !private_ip(ip)
        {
            found.add("URL_IP", "a link goes to a bare IP address", shown.clone());
        }
        if link.disguised_host {
            found.add(
                "URL_ENCODED_HOST",
                "a link's host is disguised",
                shown.clone(),
            );
        }
        if link.has_userinfo {
            found.add(
                "URL_CREDENTIALS",
                "a link carries a user name before the host",
                shown.clone(),
            );
        }
        let protected = reg.is_some_and(|r| prepared.is_protected(r));
        let allowed = Prepared::listed(&prepared.allowlist, link);
        if clickable(link) && link.subdomain_depth() >= 4 && !protected && !allowed {
            found.add(
                "URL_DEEP_SUBDOMAIN",
                "a link's host has many subdomain levels",
                shown.clone(),
            );
        }
        if link.host.split('.').any(|l| l.starts_with("xn--")) && !protected && !allowed {
            found.add(
                "URL_PUNYCODE",
                "a link goes to an internationalized domain",
                format!("{} ({})", link.host, link.host_unicode),
            );
        }
        if clickable(link)
            && !protected
            && !allowed
            && let Some(token) = prepared.spoofs(link)
        {
            found.add(
                "URL_BRAND_SPOOF",
                "a link puts a protected name in a domain that is not its own",
                format!("{} ({token})", link.host),
            );
        }
        let short = prepared.shorteners.contains(&link.host)
            || reg.is_some_and(|r| prepared.shorteners.contains(r));
        if clickable(link) && short {
            found.add(
                "URL_SHORTENER",
                "a link goes through a URL shortener",
                shown.clone(),
            );
        }
        if clickable(link)
            && let Some(target) = redirect_target(link)
        {
            found.add(
                "URL_REDIRECT_PARAM",
                "a link carries another site's URL as a parameter",
                format!("{} → {target}", link.host),
            );
        }
        if clickable(link)
            && !protected
            && !allowed
            && !reg.is_some_and(|r| own.as_deref() == Some(r))
            && login_path(&link.path)
        {
            found.add(
                "URL_LOGIN_PAGE",
                "a link goes to a sign-in page outside the sender's domain",
                shown.clone(),
            );
        }
        if Prepared::listed(&prepared.blocklist, link) {
            found.add(
                "URL_BLOCKLISTED",
                "a link goes to a domain on the local blocklist",
                shown.clone(),
            );
        }
    }

    // Lookalikes, on distinct registrable domains only, at most a bound.
    for reg in registrables.iter().take(MAX_LOOKALIKE) {
        let link_allowed = prepared.allowlist.contains(*reg);
        if !link_allowed && let Some(imitated) = prepared.lookalike(reg) {
            found.add(
                "URL_LOOKALIKE",
                "a link goes to a domain that imitates a protected one",
                format!("{reg} ~ {imitated}"),
            );
        }
    }

    let clickable_links: Vec<&Link> = view.links.iter().filter(|l| clickable(l)).collect();
    if input.authenticated()
        && !view.is_bulk()
        && clickable_links.len() >= 3
        && let Some(author) = &author
        && !clickable_links
            .iter()
            .any(|l| l.registrable.as_deref() == Some(author.as_str()))
    {
        found.add(
            "URL_SENDER_MISMATCH",
            "no link goes to the sender's own domain",
            author.clone(),
        );
    }
    let http: Vec<&Link> = view.links.iter().filter(|l| l.is_http()).collect();
    if !prepared.allowlist.is_empty()
        && !http.is_empty()
        && http
            .iter()
            .all(|l| Prepared::listed(&prepared.allowlist, l))
    {
        found.add(
            "URL_ALLOWLISTED",
            "every link goes to a domain on the local allowlist",
            format!("{} links", http.len()),
        );
    }
    Output {
        hits: found.hits(),
        ..Output::default()
    }
}

#[cfg(test)]
mod tests;
