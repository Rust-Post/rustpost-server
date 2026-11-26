// `sqlx::migrate!` embeds the migrations at compile time, but stable Rust
// cannot tell Cargo about that directory, so a new migration file would
// otherwise not trigger a rebuild.
fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
