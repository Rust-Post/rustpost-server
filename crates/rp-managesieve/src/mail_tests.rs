//! The session over the real `Mail` on a disposable PostgreSQL store: the
//! same commands as the client matrix, checked against what the mail
//! domain then holds.

use super::*;
use crate::tests::Client;
use rp_blob::FsBlobStore;
use rp_mail::Mail;

const ANA: &str = "ana@example.org";
fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| std::process::id().to_string());
    PASSWORD.as_str()
}

struct Server {
    _dir: tempfile::TempDir,
    mail: Mail,
    account: rp_mail::Account,
    addr: SocketAddr,
}

async fn start() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let account = mail
        .create_user(org, ANA, "Ana", test_password().into())
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::new();
    config.allow_plaintext_auth = true;
    tokio::spawn(serve(listener, mail.clone(), config));
    Server {
        _dir: dir,
        mail,
        account,
        addr,
    }
}

fn put(name: &str, script: &str) -> String {
    format!("PUTSCRIPT \"{name}\" {{{}+}}\r\n{script}", script.len())
}

#[tokio::test(flavor = "multi_thread")]
async fn capabilities_come_from_the_policy() {
    let server = start().await;
    let (mut client, greeting) = Client::connect(server.addr).await;
    let sieve = rp_sieve::Extensions::ALL.names().join(" ");
    assert!(
        greeting.contains(&format!("\"SIEVE\" \"{sieve}\"\r\n")),
        "{greeting}"
    );
    assert!(
        greeting.contains("\"MAXREDIRECTS\" \"4\"\r\n"),
        "{greeting}"
    );
    let plain = rp_identity::sasl::encode_plain(ANA, test_password());
    let reply = client
        .run(&format!("AUTHENTICATE \"PLAIN\" \"{plain}\""))
        .await;
    assert_eq!(reply, "OK\r\n");
    let caps = client.run("CAPABILITY").await;
    assert!(caps.contains(&format!("\"OWNER\" \"{ANA}\"\r\n")), "{caps}");
}

#[tokio::test(flavor = "multi_thread")]
async fn scripts_written_here_are_the_mail_domain_s() {
    let server = start().await;
    let mut client = Client::login(server.addr, ANA, test_password()).await;
    let script = "require \"fileinto\";\r\n# kept byte for byte\r\nkeep;\r\n";
    assert_eq!(client.run(&put("work", script)).await, "OK\r\n");
    assert_eq!(client.run("SETACTIVE \"work\"").await, "OK\r\n");
    assert_eq!(client.run("LISTSCRIPTS").await, "\"work\" ACTIVE\r\nOK\r\n");
    assert_eq!(
        client.run("GETSCRIPT \"work\"").await,
        format!("{{{}}}\r\n{script}\r\nOK\r\n", script.len())
    );

    let scripts = server.mail.scripts(&server.account).await.unwrap();
    assert_eq!(scripts.len(), 1);
    assert_eq!(scripts[0].name, "work");
    assert!(scripts[0].is_active);
    let stored = server
        .mail
        .script_by_name(&server.account, "work")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.content, script);

    // Replacing the active script keeps it active.
    assert_eq!(client.run(&put("work", "discard;\r\n")).await, "OK\r\n");
    assert_eq!(client.run("LISTSCRIPTS").await, "\"work\" ACTIVE\r\nOK\r\n");

    assert_eq!(client.run("RENAMESCRIPT \"work\" \"Work\"").await, "OK\r\n");
    assert_eq!(client.run(&put("other", "keep;\r\n")).await, "OK\r\n");
    assert_eq!(
        client.run("RENAMESCRIPT \"other\" \"Work\"").await,
        "NO (ALREADYEXISTS) \"A script with that name already exists\"\r\n"
    );
    assert_eq!(
        client.run("DELETESCRIPT \"Work\"").await,
        "NO (ACTIVE) \"You may not delete an active script\"\r\n"
    );
    assert_eq!(
        client.run("DELETESCRIPT \"nope\"").await,
        "NO (NONEXISTENT) \"There is no script with that name\"\r\n"
    );
    assert_eq!(client.run("SETACTIVE \"\"").await, "OK\r\n");
    assert_eq!(client.run("DELETESCRIPT \"Work\"").await, "OK\r\n");
    assert_eq!(client.run("LISTSCRIPTS").await, "\"other\"\r\nOK\r\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn quota_codes_follow_the_settings() {
    let server = start().await;
    let mut client = Client::login(server.addr, ANA, test_password()).await;
    assert_eq!(
        client.run("HAVESPACE \"a\" 65537").await,
        "NO (QUOTA/MAXSIZE) \"Scripts can be at most 65536 bytes\"\r\n"
    );
    for n in 0..20 {
        assert_eq!(client.run(&put(&format!("s{n}"), "keep;")).await, "OK\r\n");
    }
    assert_eq!(
        client.run("HAVESPACE \"s20\" 10").await,
        "NO (QUOTA/MAXSCRIPTS) \"At most 20 scripts\"\r\n"
    );
    assert_eq!(client.run("HAVESPACE \"s1\" 10").await, "OK\r\n");
    assert_eq!(
        client.run(&put("s20", "keep;")).await,
        "NO (QUOTA/MAXSCRIPTS) \"At most 20 scripts\"\r\n"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_passwords_and_unknown_logins_fail_alike() {
    let server = start().await;
    let (mut client, _) = Client::connect(server.addr).await;
    let wrong = format!("{}-wrong", std::process::id());
    for (user, password) in [
        (ANA, wrong.as_str()),
        ("nobody@example.org", test_password()),
    ] {
        let plain = rp_identity::sasl::encode_plain(user, password);
        assert_eq!(
            client
                .run(&format!("AUTHENTICATE \"PLAIN\" \"{plain}\""))
                .await,
            "NO \"Authentication failed\"\r\n"
        );
    }
}
