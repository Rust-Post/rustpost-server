# Releasing

RustPost is two repositories and one product: a release is the same version,
and so the same `v` tag, in `rustpost-web` and `rustpost-server`. The server's
image contains the webmail and the admin console, so it is the only one people
install. Both repositories are tagged even if only one changed.

Images are published only by a release. A push to main runs CI and publishes
nothing.

## Versions

Versions follow [semantic versioning](https://semver.org):

| Version | Meaning |
|---|---|
| `0.1.0-alpha.1` | Alpha: features are missing and anything may change, the storage format included |
| `0.1.0-beta.1` | Beta: the features of the version are all there and any later version can be updated to without losing data |
| `0.1.0-rc.1` | Release candidate: becomes the release unless a serious bug turns up |
| `0.1.0` | Stable |

Only a stable version moves the image tag `latest`.

## Making a release

1. In `rustpost-server`, write the version in the files that carry it, and
   merge that as a pull request:

   ```sh
   git fetch origin
   git switch -c release/0.1.0-alpha.1 origin/main
   scripts/release.py prepare 0.1.0-alpha.1
   git add Cargo.toml Cargo.lock deploy
   git commit -sm "Release 0.1.0-alpha.1"
   ```

   Before the commit, write the version by hand in
   `deploy/helm/rustpost/README.md` too. That file is packed in the chart from
   the tagged commit, so a later change does not reach the release.

2. Wait until CI passes on main in both repositories.

3. Tag both, the web first:

   ```sh
   version=0.1.0-alpha.1
   for repo in ../web .; do
     git -C "$repo" fetch origin || break
     git -C "$repo" rev-parse -q --verify "refs/tags/v$version" ||
       git -C "$repo" tag -s "v$version" -m "RustPost $version" origin/main || break
     git -C "$repo" push origin "v$version" || break
   done
   ```

   This is the rustpost-server checkout, with rustpost-web's in `../web`. If a
   push fails, run the same again: it leaves a tag that exists as it is.

The tags do the rest. `rustpost-web` publishes its image and its GitHub
release; `rustpost-server` waits for that image, builds its own with it, signs
it and creates its GitHub release, with the Compose and Helm files that install
that version. It takes about fifteen minutes.

If a run fails because of something outside the code (a registry that did not
answer, CI that had not finished), use "Re-run failed jobs" in GitHub Actions.
If the commit itself is wrong, fix it on main and release the next version. A
published version is never replaced, and its tag never moves.

"Re-run all jobs" is not the same: it builds another image, which is refused once
the version has one, and then that release can no longer be finished. And do not
finish an older release after a newer one, which would move `latest` back.

Once both releases are out, update the documentation: the version in
`README.md` here, and in `rustpost-site`, whose guides download the files of one version
(`grep -rn '<previous version>' content src`). They link to the release's
files, so merge that after the release exists, not before.

Do not write the release on GitHub by hand: the workflow makes it, and fails if
one is already published.

## Testing main without a release

Run "Publish image" by hand in `rustpost-web`, which publishes main's head as
`edge`:

```sh
gh workflow run "Publish image" -R Rust-Post/rustpost-web
```

Once that finishes, do the same in `rustpost-server`, which takes in that web
build:

```sh
gh workflow run "Publish image" -R Rust-Post/rustpost-server
```

Nothing that people install should follow `edge`.
