# Branding

A server administrator can give the webmail and the admin console their own
name, colours and logos. There is one branding for the whole server: the
sign-in page cannot know a visitor's domain.

## What can be set

| Field | Meaning | Unset |
|---|---|---|
| `name` | Up to 60 characters: the pages' titles and the logo's text alternative | RustPost |
| `primaryColor` | `#rrggbb`: the colour both palettes (light and dark) are built from | RustPost's orange |
| `accentColor` | `#rrggbb`: selections and secondary parts | derived from the primary colour |
| `logo` | The logo on light backgrounds | the name, next to the icon |
| `logoDark` | The logo in the dark theme | `logo` on a light plate |
| `icon` | A square symbol: narrow screens and the browser's tab | `logo` on narrow screens; RustPost's symbol in the tab, and everywhere without a logo |

The apps do not paint with the chosen colours as they are. They take hue
from them and set the tones themselves (Material 3), so that text stays
readable whatever the administrator picks.

## Rules

1. A save replaces the texts whole and is refused (409 `branding.changed`)
   when somebody saved since the revision it was made from. Then nothing
   changes, images included.
2. Stored images are PNG, at most 256 KiB and 2048 pixels a side. The
   console converts SVG, JPEG and WebP in the browser before it uploads
   them. The server decodes each upload to its last row before it stores
   it, so a damaged file cannot replace a logo. It never stores or
   serves an SVG, which can carry script.
3. A page always loads. If the branding cannot be read within 2 seconds,
   the page goes out with RustPost's own look.
4. Page loads and images never take a database connection from the mail.
   Each node reads the branding over at most 2 connections of its own, on
   top of its 32, and PostgreSQL ends a read there after 1.5 seconds.

## How pages get it

The server writes the branding into `index.html`:

```html
<meta name="rustpost-branding" content="{&quot;name&quot;:&quot;Acme&quot;, …}" />
```

The JSON has the fields of the table that are set. An image is
`{ "url", "width", "height" }`. Because it is in the page, the first paint
already has the right colours and logo. `index.html` is never cached, so a
change shows the next time a page is loaded, on every node.

Images are at `/api/branding/{slot}/{hash}`, readable without a session
because the sign-in page shows them. `hash` is the SHA-256 of the image, so
the answer may be cached for good. An old hash gets the current image with
`no-store`.

## Storage

Migration 0037: one row in `branding`, and up to three in `branding_image`
with the bytes. They are in the database, not in blob storage, so that a
save is one transaction.

## Not covered

- The web app manifests (the name and icon of the installed app) stay
  RustPost's, and so does the first-run setup wizard.
- The footer that names RustPost and its licence stays on the sign-in page.
