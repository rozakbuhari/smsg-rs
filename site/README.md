# `smsg-rs` Website & Documentation (`site/`)

Built with **Astro 5 + Starlight**, **Pagefind** search, **Expressive Code**, `starlight-links-validator`, and lazy client-side **Mermaid** rendering (zero headless-browser / Playwright dependency in CI).

## Local Development

Requires Node.js `>= 22` (`v24.x` recommended) and `npm`.

```bash
cd site
npm ci
npm run dev
```

Open `http://localhost:4321` in your browser.

### Regenerate SMPP Status & TLV Reference

Whenever `crates/smsg-smpp/src/status.rs`, `crates/smsg-smpp/src/tlv.rs`, or `crates/smsg-engine/src/egress.rs` changes, refresh the auto-generated Starlight reference pages:

```bash
cd site
npm run gen:smpp
```

### Production Build & Link Validation

```bash
cd site
npm run build
npm run preview
```

`npm run build` outputs static HTML/CSS/JS/Pagefind assets to `site/dist/` and runs `starlight-links-validator` to catch broken internal links before deploy.

## Cloudflare Pages Deployment

You can deploy either via **Cloudflare Pages Git integration** or via the repository's **GitHub Actions workflow** (`.github/workflows/docs.yml`):

### Option A: Cloudflare Pages Direct Git Integration
- **Root directory:** `site`
- **Build command:** `npm ci && npm run build`
- **Build output directory:** `dist`
- **Environment variables:**
  - `NODE_VERSION=24`
  - `SITE_URL=https://<your-pages-domain>` *(optional; defaults to `https://smsg-rs.pages.dev`)*

### Option B: GitHub Actions (`docs.yml`)
Add the following repository secrets in GitHub Settings → Secrets and variables → Actions:
- `CLOUDFLARE_API_TOKEN` (Cloudflare Pages: Edit permission)
- `CLOUDFLARE_ACCOUNT_ID`
- Optional repository variables: `CF_PAGES_PROJECT` (defaults to `smsg-rs`), `SITE_URL` (defaults to `https://smsg-rs.pages.dev`)

PRs and forks without Cloudflare secrets still build and validate all internal links cleanly without failing.
