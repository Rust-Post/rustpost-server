//! Built-in lists: free mail providers, URL shorteners and the brands that
//! are protected by default. Administrators can change all of them
//! (docs/spam-engine.md 5).

use crate::settings::Brand;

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
}
