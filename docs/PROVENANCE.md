# Code provenance

RustMail must be able to show where its code came from.

## Stalwart

Stalwart is an excellent mail server and a direct competitor. Its server code
is available under the AGPL and our license would allow copying it, but we do
not. Parts of that repository are under a proprietary license, and a project
that borrows from it could not credibly claim to be independent.

- Do not copy, translate or port code from Stalwart's server repository.
- Do not read its source to work out how to implement something here.
- Do not use its tests. They are private by the project's own choice, and
  reconstructing them is not acceptable.
- Running a Stalwart binary as a black box, to compare behaviour against ours,
  is allowed.
- The libraries Stalwart publishes as separate crates, such as `mail-parser`
  and `mail-auth`, are allowed under their own licenses. They stay behind our
  wrapper crates.

`scripts/check_provenance.py` and `cargo deny check` enforce the dependency
side of this in CI. The rest depends on contributors.

## Other projects

Copying from AGPL-compatible projects is allowed with attribution. Say what you
copied and from where in the commit message, and keep the original notices.

## AI-assisted contributions

AI tools are allowed. The rules are the same as for any other code:

- You are responsible for what you submit, and you must be able to explain it.
  Your `Signed-off-by` covers it.
- Never point a tool at Stalwart's source, or ask it to reproduce it.
- Say in the pull request when a substantial part was generated.

Report suspected violations by opening an issue.
