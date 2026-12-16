//! A small HTML reader for spam analysis (docs/spam-engine.md 4).
//!
//! It is not a browser: it reads tags, attributes, text, comments and
//! character references in one linear pass, keeps a bounded stack of open
//! elements with the style that matters (is the text shown, how big, in
//! which colors), and records what the analyzers ask about. Malformed HTML
//! never fails; it is read as well as it can be.

use crate::url::{Link, LinkSource, extract_from_text, parse_link};

/// The deepest element nesting tracked; deeper elements inherit the style
/// of the deepest one tracked.
const MAX_STACK: usize = 256;
/// At most this many attributes are read per tag.
const MAX_ATTRS: usize = 64;

/// What the analyzers learn from one or more HTML parts.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HtmlFacts {
    /// Text a reader sees, with spaces between blocks.
    pub visible_text: String,
    /// Text present but not shown: `display:none`, `visibility:hidden`,
    /// zero size, zero opacity, the `hidden` attribute.
    pub hidden_text: String,
    /// Text in a font of size 0 or 1 (px, pt, or `<font size=1>`), shown.
    pub tiny_text: String,
    /// Text whose color is (nearly) its background's.
    pub same_color_text: String,
    /// Anchors and other links, in document order.
    pub links: Vec<Link>,
    pub images: usize,
    /// Images that are tracking pixels (1x1 or smaller).
    pub pixel_images: usize,
    /// Total declared image area, in square pixels, of images with sizes.
    pub image_area: u64,
    pub forms: usize,
    pub password_fields: usize,
    /// Text inputs of a form (`text`, `email`, `tel`, no type).
    pub input_fields: usize,
    pub scripts: usize,
    pub iframes: usize,
    /// Objects, embeds and applets.
    pub objects: usize,
    pub meta_refresh: bool,
    /// Character references that encode plain letters or digits
    /// (`&#x61;`), a way to hide words.
    pub encoded_letters: usize,
    /// Comments or empty tags inside a word (`fr<!-- -->ee`, `fr<b></b>ee`).
    pub split_words: usize,
    pub comments: usize,
    pub tags: usize,
    /// Bytes read; `truncated` when the input was cut.
    pub bytes: usize,
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Style {
    hidden: bool,
    tiny: bool,
    color: Option<Rgb>,
    background: Option<Rgb>,
}

impl Default for Style {
    fn default() -> Self {
        Self {
            hidden: false,
            tiny: false,
            color: Some(Rgb(0, 0, 0)),
            background: Some(Rgb(255, 255, 255)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rgb(u8, u8, u8);

impl Rgb {
    fn close_to(self, other: Rgb) -> bool {
        let d = |a: u8, b: u8| (i32::from(a) - i32::from(b)).abs();
        d(self.0, other.0) + d(self.1, other.1) + d(self.2, other.2) <= 24
    }
}

struct Open {
    name: String,
    style: Style,
}

/// Elements that never have content or an end tag.
fn is_void(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
            | "keygen"
    )
}

/// Elements whose text is not shown at all.
fn is_invisible(name: &str) -> bool {
    matches!(
        name,
        "head" | "title" | "script" | "style" | "template" | "noscript" | "object"
    )
}

fn is_block(name: &str) -> bool {
    matches!(
        name,
        "p" | "div"
            | "br"
            | "tr"
            | "td"
            | "th"
            | "li"
            | "ul"
            | "ol"
            | "table"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "blockquote"
            | "hr"
            | "section"
            | "article"
            | "header"
            | "footer"
            | "center"
            | "pre"
            | "form"
    )
}

/// Reads `html`, at most `max_bytes` of it.
pub fn analyze(html: &str, max_bytes: usize, max_links: usize) -> HtmlFacts {
    let mut reader = Reader::new(max_links);
    reader.read(html, max_bytes);
    reader.facts
}

/// Reads several parts into one set of facts.
pub fn analyze_parts<'a>(
    parts: impl IntoIterator<Item = &'a str>,
    max_bytes: usize,
    max_links: usize,
) -> HtmlFacts {
    let mut reader = Reader::new(max_links);
    let mut left = max_bytes;
    for part in parts {
        if left == 0 {
            reader.facts.truncated = true;
            break;
        }
        reader.read(part, left);
        left = left.saturating_sub(part.len());
        reader.reset_stack();
    }
    reader.facts
}

struct Reader {
    facts: HtmlFacts,
    stack: Vec<Open>,
    max_links: usize,
    /// The anchor being read: its href and the text seen so far.
    anchor: Option<(String, String)>,
    /// The last character written to any text was a letter, and nothing
    /// but markup came since: used for `split_words`.
    in_word: bool,
    markup_since_letter: bool,
    base: Option<String>,
    /// A `<style>` element was seen: classes may set backgrounds this
    /// reader does not know.
    stylesheet: bool,
}

impl Reader {
    fn new(max_links: usize) -> Self {
        Self {
            facts: HtmlFacts::default(),
            stack: Vec::new(),
            max_links,
            anchor: None,
            in_word: false,
            markup_since_letter: false,
            base: None,
            stylesheet: false,
        }
    }

    fn reset_stack(&mut self) {
        self.stack.clear();
        self.finish_anchor();
        self.space();
    }

    fn style(&self) -> Style {
        self.stack.last().map(|o| o.style).unwrap_or_default()
    }

    fn read(&mut self, html: &str, max_bytes: usize) {
        let html = if html.len() > max_bytes {
            self.facts.truncated = true;
            crate::url::cut(html, max_bytes)
        } else {
            html
        };
        self.facts.bytes += html.len();
        let bytes = html.as_bytes();
        let mut i = 0;
        let mut text_start = 0;
        while i < bytes.len() {
            if bytes[i] != b'<' {
                i += 1;
                continue;
            }
            let rest = &html[i..];
            // Not markup: "<" followed by something that cannot start a tag.
            let next = rest.as_bytes().get(1).copied().unwrap_or(b' ');
            if !(next.is_ascii_alphabetic() || next == b'/' || next == b'!' || next == b'?') {
                i += 1;
                continue;
            }
            self.text(&html[text_start..i]);
            if rest.starts_with("<!--") {
                let end = rest
                    .get(4..)
                    .and_then(|r| r.find("-->"))
                    .map_or(rest.len(), |e| e + 7);
                self.facts.comments += 1;
                self.markup();
                i += end;
            } else if next == b'!' || next == b'?' {
                let end = rest.find('>').map_or(rest.len(), |e| e + 1);
                i += end;
            } else {
                let (consumed, tag) = read_tag(rest);
                i += consumed;
                if let Some(tag) = tag {
                    self.facts.tags += 1;
                    self.markup();
                    if tag.end {
                        self.end_tag(&tag.name);
                    } else {
                        let raw_text =
                            matches!(tag.name.as_str(), "script" | "style" | "textarea" | "title");
                        self.start_tag(&tag);
                        if raw_text && !tag.self_closing {
                            // Everything up to the matching end tag is text of
                            // that element, never markup.
                            let close = format!("</{}", tag.name);
                            let body = &html[i..];
                            let end = find_ascii_ci(body, &close).unwrap_or(body.len());
                            if tag.name == "title" || tag.name == "textarea" {
                                self.text(&body[..end]);
                            }
                            i += end;
                        }
                    }
                }
            }
            text_start = i;
        }
        self.text(&html[text_start..]);
    }

    fn markup(&mut self) {
        if self.in_word {
            self.markup_since_letter = true;
        }
    }

    fn space(&mut self) {
        let text = &mut self.facts.visible_text;
        if !text.is_empty() && !text.ends_with(' ') {
            text.push(' ');
        }
        self.in_word = false;
        self.markup_since_letter = false;
    }

    fn text(&mut self, raw: &str) {
        if raw.is_empty() {
            return;
        }
        let style = self.style();
        let invisible = self.stack.iter().any(|o| is_invisible(&o.name));
        if invisible && !self.stack.iter().any(|o| o.name == "title") {
            return;
        }
        let (decoded, encoded_letters) = decode_entities(raw);
        self.facts.encoded_letters += encoded_letters;
        let collapsed = collapse_spaces(&decoded);
        if collapsed.trim().is_empty() {
            if !collapsed.is_empty() {
                self.space();
            }
            return;
        }
        if self.markup_since_letter
            && self.in_word
            && collapsed.chars().next().is_some_and(char::is_alphanumeric)
        {
            self.facts.split_words += 1;
        }
        let same_color =
            matches!((style.color, style.background), (Some(c), Some(b)) if c.close_to(b));
        let target = if style.hidden || invisible {
            &mut self.facts.hidden_text
        } else {
            if style.tiny {
                push_text(&mut self.facts.tiny_text, &collapsed);
            }
            if same_color {
                push_text(&mut self.facts.same_color_text, &collapsed);
            }
            &mut self.facts.visible_text
        };
        // Text glued to the previous text stays glued: "fr<b></b>ee" reads
        // "free".
        target.push_str(&collapsed);
        if let Some((_, text)) = &mut self.anchor
            && text.len() < 1024
        {
            text.push_str(&collapsed);
        }
        self.in_word = collapsed.chars().last().is_some_and(char::is_alphanumeric);
        self.markup_since_letter = false;
    }

    fn start_tag(&mut self, tag: &Tag) {
        let name = tag.name.as_str();
        if is_block(name) {
            self.space();
        }
        let parent = self.style();
        let mut style = parent;
        if tag.attr("hidden").is_some() {
            style.hidden = true;
        }
        if name == "style" {
            self.stylesheet = true;
        }
        // A background this reader cannot see (a class of a style sheet,
        // an image) makes the text's contrast unknown: never "same color".
        if (self.stylesheet && tag.attr("class").is_some()) || tag.attr("background").is_some() {
            style.background = None;
        }
        if let Some(bg) = tag.attr("bgcolor").and_then(parse_color) {
            style.background = Some(bg);
        }
        if name == "font" {
            if let Some(color) = tag.attr("color").and_then(parse_color) {
                style.color = Some(color);
            }
            if let Some(size) = tag.attr("size") {
                let size = size.trim();
                if size == "0" || size == "1" || size.starts_with('-') {
                    style.tiny = true;
                }
            }
        }
        if let Some(css) = tag.attr("style") {
            apply_css(css, &mut style);
        }
        match name {
            "a" | "area" => {
                self.finish_anchor();
                if let Some(href) = tag.attr("href") {
                    self.anchor = Some((href.to_owned(), String::new()));
                    if name == "area" {
                        self.finish_anchor();
                    }
                }
            }
            "img" => {
                self.facts.images += 1;
                let size = |n: &str| {
                    tag.attr(n)
                        .and_then(|v| v.trim().trim_end_matches("px").parse::<u32>().ok())
                };
                let (w, h) = (size("width"), size("height"));
                match (w, h) {
                    (Some(w), Some(h)) if w <= 1 || h <= 1 => self.facts.pixel_images += 1,
                    (Some(w), Some(h)) => {
                        self.facts.image_area += u64::from(w.min(4000)) * u64::from(h.min(4000));
                    }
                    _ => {}
                }
                if let Some(src) = tag.attr("src") {
                    self.link(src, LinkSource::Image, None);
                }
            }
            "form" => {
                self.facts.forms += 1;
                if let Some(action) = tag.attr("action") {
                    self.link(action, LinkSource::Form, None);
                }
            }
            "input" => {
                let kind = tag
                    .attr("type")
                    .unwrap_or("text")
                    .trim()
                    .to_ascii_lowercase();
                match kind.as_str() {
                    "password" => self.facts.password_fields += 1,
                    "text" | "email" | "tel" | "number" | "" => self.facts.input_fields += 1,
                    _ => {}
                }
            }
            "script" => self.facts.scripts += 1,
            "iframe" | "frame" => {
                self.facts.iframes += 1;
                if let Some(src) = tag.attr("src") {
                    self.link(src, LinkSource::Other, None);
                }
            }
            "object" | "embed" | "applet" => self.facts.objects += 1,
            "meta" => {
                let refresh = tag
                    .attr("http-equiv")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("refresh"));
                if refresh {
                    self.facts.meta_refresh = true;
                    if let Some(content) = tag.attr("content")
                        && let Some(at) = content.to_ascii_lowercase().find("url=")
                    {
                        let target = content[at + 4..].to_owned();
                        self.link(&target, LinkSource::Other, None);
                    }
                }
            }
            "base" => self.base = tag.attr("href").map(str::to_owned),
            _ => {}
        }
        if !is_void(name) && !tag.self_closing {
            if self.stack.len() >= MAX_STACK {
                // Too deep: further elements share the innermost style.
                return;
            }
            self.stack.push(Open {
                name: tag.name.clone(),
                style,
            });
        }
    }

    fn end_tag(&mut self, name: &str) {
        if name == "a" {
            self.finish_anchor();
        }
        if is_block(name) {
            self.space();
        }
        // Close up to the matching element, if it is open at all.
        if let Some(at) = self.stack.iter().rposition(|o| o.name == name) {
            self.stack.truncate(at);
        }
    }

    fn finish_anchor(&mut self) {
        if let Some((href, text)) = self.anchor.take() {
            let text = text.trim().to_owned();
            self.link(&href, LinkSource::Anchor, Some(text));
        }
    }

    fn link(&mut self, raw: &str, source: LinkSource, text: Option<String>) {
        if self.facts.links.len() >= self.max_links {
            return;
        }
        let (decoded, _) = decode_entities(raw);
        let decoded = decoded.trim();
        let absolute = match (&self.base, decoded.contains("://")) {
            (Some(base), false) if !decoded.is_empty() && !decoded.contains(':') => {
                format!(
                    "{}/{}",
                    base.trim_end_matches('/'),
                    decoded.trim_start_matches('/')
                )
            }
            _ => decoded.to_owned(),
        };
        if let Some(link) = parse_link(&absolute, source, text) {
            self.facts.links.push(link);
        }
    }
}

/// The finish: links written as text inside the HTML count too.
pub fn text_links(facts: &mut HtmlFacts, max_links: usize) {
    let mut found = Vec::new();
    extract_from_text(&facts.visible_text, max_links, &mut found);
    for link in found {
        if facts.links.len() >= max_links {
            break;
        }
        if !facts
            .links
            .iter()
            .any(|l| l.host == link.host && l.path == link.path)
        {
            facts.links.push(link);
        }
    }
}

fn push_text(target: &mut String, text: &str) {
    if target.len() < 64 * 1024 {
        if !target.is_empty() {
            target.push(' ');
        }
        target.push_str(text.trim());
    }
}

struct Tag {
    name: String,
    end: bool,
    self_closing: bool,
    attrs: Vec<(String, String)>,
}

impl Tag {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Reads one tag at the start of `rest` (which starts with `<`). Returns
/// the bytes consumed and the tag, if it was one.
fn read_tag(rest: &str) -> (usize, Option<Tag>) {
    let bytes = rest.as_bytes();
    let mut i = 1;
    let end = bytes.get(i) == Some(&b'/');
    if end {
        i += 1;
    }
    let name_start = i;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b':')
    {
        i += 1;
    }
    let name = rest[name_start..i].to_ascii_lowercase();
    if name.is_empty() {
        // "</ " or similar: skip to the next ">".
        let consumed = rest.find('>').map_or(rest.len(), |e| e + 1);
        return (consumed, None);
    }
    let mut attrs = Vec::new();
    let mut self_closing = false;
    loop {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            if bytes[i] == b'/' {
                self_closing = true;
            }
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'>' {
            i += 1;
            break;
        }
        self_closing = false;
        let attr_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'>' | b'/')
        {
            i += 1;
        }
        let attr_name = rest[attr_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let value_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = rest[value_start..i].to_owned();
                i = (i + 1).min(bytes.len());
            } else {
                let value_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                value = rest[value_start..i].to_owned();
            }
        }
        if attr_name.is_empty() {
            // A stray character: step over it.
            i += 1;
            while i < bytes.len() && !rest.is_char_boundary(i) {
                i += 1;
            }
            continue;
        }
        if attrs.len() < MAX_ATTRS {
            attrs.push((attr_name, value));
        }
    }
    (
        i,
        Some(Tag {
            name,
            end,
            self_closing,
            attrs,
        }),
    )
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&at| h[at..at + n.len()].eq_ignore_ascii_case(n))
}

fn collapse_spaces(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut space = false;
    for c in text.chars() {
        if c.is_whitespace() || c == '\u{a0}' {
            space = true;
        } else {
            if space {
                out.push(' ');
                space = false;
            }
            out.push(c);
        }
    }
    if space {
        out.push(' ');
    }
    out
}

/// Decodes character references. Returns the text and how many numeric
/// references encoded an ASCII letter or digit.
pub fn decode_entities(text: &str) -> (String, usize) {
    if !text.contains('&') {
        return (text.to_owned(), 0);
    }
    let mut out = String::with_capacity(text.len());
    let mut encoded = 0;
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest[1..]
            .char_indices()
            .take(32)
            .find(|(_, c)| !c.is_ascii_alphanumeric() && *c != '#')
            .map(|(i, _)| i + 1);
        let (name, consumed) = match end {
            Some(end) if rest.as_bytes().get(end) == Some(&b';') => (&rest[1..end], end + 1),
            Some(end) => (&rest[1..end], end),
            None if rest.len() <= 33 => (&rest[1..], rest.len()),
            None => ("", 1),
        };
        let decoded = if let Some(number) = name.strip_prefix('#') {
            let value = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => number.parse::<u32>().ok(),
            };
            value.and_then(char::from_u32).inspect(|c| {
                if c.is_ascii_alphanumeric() {
                    encoded += 1;
                }
            })
        } else {
            named_entity(name)
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[consumed..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    (out, encoded)
}

fn named_entity(name: &str) -> Option<char> {
    Some(match name {
        "amp" | "AMP" => '&',
        "lt" | "LT" => '<',
        "gt" | "GT" => '>',
        "quot" | "QUOT" => '"',
        "apos" => '\'',
        "nbsp" => '\u{a0}',
        "shy" => '\u{ad}',
        "zwj" => '\u{200d}',
        "zwnj" => '\u{200c}',
        "copy" => '©',
        "reg" => '®',
        "trade" => '™',
        "euro" => '€',
        "pound" => '£',
        "yen" => '¥',
        "cent" => '¢',
        "iexcl" => '¡',
        "iquest" => '¿',
        "laquo" => '«',
        "raquo" => '»',
        "middot" => '·',
        "hellip" => '…',
        "ndash" => '–',
        "mdash" => '—',
        "lsquo" => '‘',
        "rsquo" => '’',
        "ldquo" => '“',
        "rdquo" => '”',
        "bull" => '•',
        "aacute" => 'á',
        "eacute" => 'é',
        "iacute" => 'í',
        "oacute" => 'ó',
        "uacute" => 'ú',
        "Aacute" => 'Á',
        "Eacute" => 'É',
        "Iacute" => 'Í',
        "Oacute" => 'Ó',
        "Uacute" => 'Ú',
        "ntilde" => 'ñ',
        "Ntilde" => 'Ñ',
        "uuml" => 'ü',
        "Uuml" => 'Ü',
        "ccedil" => 'ç',
        "auml" => 'ä',
        "ouml" => 'ö',
        "szlig" => 'ß',
        "agrave" => 'à',
        "egrave" => 'è',
        _ => return None,
    })
}

/// Applies the declarations of an inline style that matter.
fn apply_css(css: &str, style: &mut Style) {
    let (css, _) = decode_entities(css);
    for declaration in css.split(';').take(64) {
        let Some((property, value)) = declaration.split_once(':') else {
            continue;
        };
        let property = property.trim().to_ascii_lowercase();
        let value = value
            .trim()
            .trim_end_matches("!important")
            .trim()
            .to_ascii_lowercase();
        match property.as_str() {
            "display" if value == "none" => style.hidden = true,
            "visibility" if value == "hidden" || value == "collapse" => style.hidden = true,
            "opacity" if value.parse::<f64>().is_ok_and(|o| o < 0.1) => style.hidden = true,
            "font-size" if css_size(&value).is_some_and(|s| s < 2.0) => style.tiny = true,
            "max-height" | "height" | "max-width" | "width"
                if css_size(&value).is_some_and(|s| s == 0.0) && css.contains("overflow") =>
            {
                style.hidden = true
            }
            "color" => {
                if let Some(color) = parse_color(&value) {
                    style.color = Some(color);
                }
            }
            "background-color" | "background" => {
                // `background` may list an image or several values; take the
                // first that is a color.
                if let Some(color) = value.split_whitespace().find_map(parse_color) {
                    style.background = Some(color);
                } else if property == "background-color" || value.contains("url(") {
                    style.background = None;
                }
            }
            "background-image" if value.contains("url(") => style.background = None,
            "text-indent" if css_size(&value).is_some_and(|s| s <= -999.0) => style.hidden = true,
            "position"
                if value == "absolute" && (css.contains("-9999") || css.contains("-999px")) =>
            {
                style.hidden = true
            }
            _ => {}
        }
    }
}

/// A CSS length in px (pt counted as px, em as 16 px); `None` for
/// percentages and keywords.
fn css_size(value: &str) -> Option<f64> {
    let value = value.trim();
    let (number, unit) = value
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == '+'))
        .map_or((value, ""), |at| (&value[..at], value[at..].trim()));
    let number: f64 = number.parse().ok()?;
    match unit {
        "" | "px" | "pt" => Some(number),
        "em" | "rem" => Some(number * 16.0),
        _ => None,
    }
}

fn parse_color(value: &str) -> Option<Rgb> {
    let value = value.trim().to_ascii_lowercase();
    if let Some(hex) = value.strip_prefix('#') {
        let digit = |s: &str| u8::from_str_radix(s, 16).ok();
        return match hex.len() {
            3 | 4 => {
                let c: Vec<u8> = hex
                    .chars()
                    .take(3)
                    .map(|c| {
                        let v = c.to_digit(16).unwrap_or(0) as u8;
                        v * 17
                    })
                    .collect();
                hex.chars()
                    .take(3)
                    .all(|c| c.is_ascii_hexdigit())
                    .then(|| Rgb(c[0], c[1], c[2]))
            }
            6 | 8 => Some(Rgb(
                digit(&hex[0..2])?,
                digit(&hex[2..4])?,
                digit(&hex[4..6])?,
            )),
            _ => None,
        };
    }
    if let Some(inner) = value
        .strip_prefix("rgb(")
        .or_else(|| value.strip_prefix("rgba("))
        .and_then(|v| v.strip_suffix(')'))
    {
        let parts: Vec<u8> = inner
            .split([',', ' ', '/'])
            .filter(|p| !p.is_empty())
            .take(3)
            .filter_map(|p| p.trim().parse::<f64>().ok())
            .map(|v| v.clamp(0.0, 255.0) as u8)
            .collect();
        return (parts.len() == 3).then(|| Rgb(parts[0], parts[1], parts[2]));
    }
    Some(match value.as_str() {
        "white" => Rgb(255, 255, 255),
        "black" => Rgb(0, 0, 0),
        "red" => Rgb(255, 0, 0),
        "green" => Rgb(0, 128, 0),
        "blue" => Rgb(0, 0, 255),
        "yellow" => Rgb(255, 255, 0),
        "gray" | "grey" => Rgb(128, 128, 128),
        "silver" => Rgb(192, 192, 192),
        "whitesmoke" => Rgb(245, 245, 245),
        "snow" => Rgb(255, 250, 250),
        "ivory" => Rgb(255, 255, 240),
        "navy" => Rgb(0, 0, 128),
        "orange" => Rgb(255, 165, 0),
        "purple" => Rgb(128, 0, 128),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(html: &str) -> HtmlFacts {
        analyze(html, 1 << 20, 100)
    }

    #[test]
    fn visible_text_skips_head_scripts_and_styles() {
        let f = facts(
            "<html><head><title>T</title><style>p{color:red}</style></head>\
             <body><p>Hello <b>world</b></p><script>var x='<p>no</p>';</script><div>Bye&nbsp;now</div></body></html>",
        );
        assert_eq!(f.visible_text.trim(), "Hello world Bye now");
        assert_eq!(f.scripts, 1);
        assert!(f.hidden_text.contains("T"));
    }

    #[test]
    fn hidden_tiny_and_same_color_text_are_separated() {
        let f = facts(
            "<div style=\"display:none\">buy cheap pills</div>\
             <span style='font-size:0px'>casino</span>\
             <font size=1>tiny</font>\
             <p style=\"color:#fff; background-color:#FFFFFF\">white on white</p>\
             <td bgcolor=black><font color=\"#000001\">dark</font></td>\
             <p hidden>attr</p><p>shown</p>",
        );
        assert!(f.hidden_text.contains("buy cheap pills"));
        assert!(f.hidden_text.contains("attr"));
        assert!(!f.visible_text.contains("pills"));
        assert!(f.tiny_text.contains("casino") && f.tiny_text.contains("tiny"));
        assert!(f.same_color_text.contains("white on white"));
        assert!(f.same_color_text.contains("dark"));
        assert!(f.visible_text.contains("shown"));
        assert!(!f.same_color_text.contains("shown"));
    }

    #[test]
    fn links_images_forms_and_inputs_are_collected() {
        let f = facts(
            "<a href=\"https://evil.example/login?x=1\">www.paypal.com</a>\
             <a href='mailto:x@y.z'>mail</a>\
             <img src=\"https://cdn.example/a.png\" width=600 height=400>\
             <img src=\"https://t.example/p.gif\" width=1 height=1>\
             <form action=\"https://collect.example/post\"><input type=email><input type=\"password\"></form>\
             <meta http-equiv=\"refresh\" content=\"0; url=https://jump.example/\">",
        );
        let anchors: Vec<_> = f
            .links
            .iter()
            .filter(|l| l.source == LinkSource::Anchor)
            .collect();
        assert_eq!(anchors.len(), 1);
        assert_eq!(anchors[0].host, "evil.example");
        assert_eq!(anchors[0].text.as_deref(), Some("www.paypal.com"));
        assert_eq!(f.images, 2);
        assert_eq!(f.pixel_images, 1);
        assert_eq!(f.image_area, 240_000);
        assert_eq!((f.forms, f.input_fields, f.password_fields), (1, 1, 1));
        assert!(f.meta_refresh);
        assert!(f.links.iter().any(|l| l.host == "jump.example"));
        assert!(f.links.iter().any(|l| l.source == LinkSource::Form));
    }

    #[test]
    fn obfuscation_is_counted() {
        let f = facts("<p>&#x46;&#82;&#69;&#x45; money fr<!-- x -->ee v<b></b>iagra</p>");
        assert_eq!(f.encoded_letters, 4);
        assert!(f.visible_text.contains("FREE money"));
        assert!(f.visible_text.contains("free viagra"), "{}", f.visible_text);
        assert_eq!(f.split_words, 2);
    }

    #[test]
    fn hostile_markup_never_fails_and_stays_bounded() {
        for html in [
            "<",
            "<a",
            "<a href=",
            "<a href=\"",
            "</",
            "<!--",
            "<div style=\"",
            "&#",
            "&#x110000;",
            "<p<p<p>",
            "<<<>>>",
            "<a href=https://x.example>t",
            "\u{0}<\u{feff}b>",
        ] {
            let _ = facts(html);
        }
        let deep = "<div>".repeat(10_000) + "deep";
        let f = facts(&deep);
        assert!(f.visible_text.contains("deep"));
        let big = "<p>x</p>".repeat(100_000);
        let f = analyze(&big, 1000, 10);
        assert!(f.truncated);
        assert!(f.bytes <= 1000);
        let links = "<a href=https://a.example>a</a>".repeat(500);
        assert_eq!(analyze(&links, 1 << 20, 10).links.len(), 10);
    }

    #[test]
    fn entities_decode() {
        assert_eq!(
            decode_entities("a&amp;b &lt;c&gt; &eacute;&#241;&#x41;&bogus; &").0,
            "a&b <c> éñA&bogus; &"
        );
    }
}
