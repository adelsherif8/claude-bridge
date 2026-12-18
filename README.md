# Claude Bridge

REST API bridge for Claude Code on WordPress sites with no SSH access.

- Token-only or Token + Application Password auth
- WAF-safe base64 content transport
- Automatic updates from a private update server (shows in the WordPress Updates screen)

## Install

1. Download the latest zip from [Releases](https://github.com/adelsherif8/claude-bridge/releases).
2. WordPress admin → Plugins → Add New → Upload Plugin.
3. Activate, then go to **Settings → Claude Bridge**.
4. Copy the token. Auto-updates are enabled by default — no configuration needed.

## Changelog

### 1.15.1
- Clean head now only drops `<link rel="stylesheet">` tags for this site's CSS files that no longer exist. It no longer
  rewrites any other address, so SEO tags (meta, schema, icons) are left exactly as the SEO plugin prints them.

### 1.15.0
- Page repair (off until `POST /repair {"add":[ids]}`): a save is never refused. When the editor strips icons/scripts,
  escapes tags or unbalances the layout of hand-built page code, the last healthy copy is used and the words, links and
  images the person changed are carried into it. `GET /repair` lists pages; `{"test":{"id","layout"}}` is a dry run.
- Clean head (off until `POST /repair {"clean_head":true}`): corrects own assets on http or a trailing-dot host and drops
  links to stylesheets that no longer exist.

### 1.13.0
- Visit tracker shared by every form plugin (off until `POST /tracking {"on":true}`): table `cb_events`, page views on
  every page, `window.cbTrack()` / `window.cbSid()` for form steps, answers, errors, spam and versions, PHP
  `cb_track_event()` for submissions (entry id + GHL contact id). Every event carries the visit's landing page, referrer,
  UTMs, click ids and device. No IP, user agent, cookies, names, emails or phones; anything that looks like an email or
  phone is stripped; own-site requests only; daily and per-visit caps; 18-month retention.
- Reports: `GET /sessions` (one row per visit that saw a form, Eastern time) and `GET /pageviews` (views, visits,
  entrances, bounce rate per page).

### 1.12.5
- Shared change history per site (option `cb_change_log`): `GET/POST /changes`, `POST /changes/delete`, and
  PHP helpers `cb_get_changes()`, `cb_log_change()`, `cb_delete_change()` for form plugins' analytics pages.
  Entries: date, form ('' = whole site), type (form | landing | website), title, before, after, details, pages,
  source (claude | auto | manual | import). Duplicates (same day + title + form) are skipped.

### 1.12.4
- Lead sources: links from ChatGPT and other AI assistants (utm_source=chatgpt.com etc.) now count as
  "AI assistant" instead of "Other campaigns".
- When a form saves where the visitor came from (`referrer`, "(direct)" when there was none), leads without
  campaign tags are split into Organic search, AI assistant, Social, Referral and Direct. Older entries
  stay "Direct / organic".

### 1.12.3
- `/gf/captcha` (GET/POST): lists Gravity Forms that have a reCAPTCHA field. POST `{ "skip": [ids] }`
  makes those forms skip the reCAPTCHA (field hidden, not checked) and turns on Gravity Forms'
  honeypot instead. The forms themselves are not edited — `{ "skip": [] }` undoes it instantly.

### 1.12.2
- Plugin updates (`/plugins`, `/plugins/update`) first ask every GitHub-based update checker
  (Plugin Update Checker) on the site to look again, so a release that came out minutes ago
  installs straight away instead of after its 12-hour check.
- Safer self-update: one at a time (the daily check and a manual update can't race), a zip
  backup first, and if the plugin folder is missing afterwards — even when WordPress reported
  success — the previous version is restored and re-activated automatically.
- Lead breakdowns include `by_form_source` (where each form's leads came from), so the dashboard
  can explain form views that aren't tied to a page.

### 1.12.1
- `POST /plugin-settings` accepts a flat list of numbers for settings the plugin stores as lists
  (e.g. the dental plugin's `imp_landing_pages` / `alg_landing_pages` page IDs), so landing-page
  tracking can be switched on remotely. Text settings still take text only.

### 1.12.0
- Lead quality, worked out on the site across every form: each `/entries` row has `dupes`
  (how many times the same email or phone sent something in the period), `repeat` (an earlier
  lead from the same person exists) and `spam` (a short reason: link or test name, gibberish,
  throwaway email, fake or too-short phone, no contact details). `status=dup` / `status=spam`
  filter to them, and `/analytics/funnel` entries report `repeats` and `spam` counts.

### 1.11.3
- When the normal update reports "latest" because something on the site keeps Claude Bridge
  out of WordPress's update list, it installs the new version directly from the update server.
- "Update now" button on Tools → Claude Bridge whenever a newer version exists.
- `/ping` reports whether our update is in WordPress's list and which code filters that list.

### 1.11.2
- Reads the sites that use our own form code instead of a form plugin: CFT Storage
  (`cft_lead` posts + `cft_form_events`) and PackOnce (`po_lead` posts + `po_form_events`).
  Their views, starts, steps, sent leads, phone taps and leads show in `/analytics/funnel`
  and `/entries` like any form plugin.
- Updates itself even when the host can't reach wordpress.org (it used to report "latest"
  and stay put), plus its own daily update check as a fallback to WordPress's.

### 1.11.1
- Failed leads in `/entries` carry a short `reason`: the HTTP code and the message
  GoHighLevel sent back, in plain words for the common cases (invalid email or phone).
  Never the raw payload.

### 1.11.0
- `GET /analytics/funnel` takes `offset` (days back), so the dashboard can compare a period
  with the one before it.
- It also returns lead breakdowns, counted on the site: by source (Google Ads, Facebook /
  Instagram, Microsoft Ads, other campaigns, direct / organic, worked out from `gclid`,
  `fbclid`, `msclkid` and UTM tags), top UTM campaigns, form, weekday and hour. Counts only.
- New `GET /entries?days=&page=&per_page=&q=&status=&form=`: the actual leads from whichever
  form plugin the site runs, newest first, searchable by name/email/phone and filterable by
  delivery status and form. Includes source and campaign; never IP addresses or raw GHL
  payloads.

### 1.10.0
- New `GET /plugins` and `POST /plugins/update`: update Adel's own plugins (Contact Form +
  GoHighLevel, CFT Group Forms, AutoShippers Forms) to the version their own updater offers.
  Matched by plugin name AND author; never accepts a URL or package.
- Safety: skips a site that's already unhealthy; backs each plugin up as a zip in a locked
  folder; after each update checks the home page actually renders (not just HTTP 200) and
  automatically restores the previous version if it doesn't; stops if a site can't be
  recovered. A plugin folder can never be left missing.

### 1.9.1
- Analytics: a page tracked by URL in older events and by post ID in newer ones is now
  shown once, not twice (e.g. "/" and "Home").
- Analytics: sessions whose events carry no page — form views recorded before page
  tracking existed — are counted under "(not attributed)" instead of being dropped, so
  site totals no longer under-report.

### 1.9.0
- New read-only `GET /analytics/funnel?days=30` for the conversion dashboard: per
  landing page views, form fills, call taps (with unique callers) and conversion,
  plus step drop-off and GoHighLevel delivery health.
- Aggregated in SQL on the site and returned as counts only — no names, emails,
  phone numbers, IP addresses or user agents leave the site.
- Reads whichever form plugin is installed: Contact Form + GHL (`cfg_events`),
  Autoshippers Forms (`as_events`) and CFT Group Forms (`cftg_funnel`), including
  their schemas from before call tracking existed.
- Taps on pages with no form views are reported separately so they never inflate
  the conversion rate.

### 1.8.0
- Updater: cache the release manifest for 12 hours instead of 30 minutes, cutting
  update-server requests per site by roughly 24x. Failed checks still retry after
  30 minutes, so an outage never blocks updates for 12 hours.
- Package download links are now signed for 7 days and quantised to midnight UTC, so a
  cached manifest can never hand WordPress a dead link. The key and signature check are
  unchanged and just as strict.
- "Check again" on the Updates screen still forces a fresh check, bypassing the cache.
- Update server: site heartbeats are written at most once per site per day, or when the
  site's plugin version changes, instead of on every request.
- Update server: the storage SDK is loaded only when a heartbeat is actually written,
  removing that cost from every update check.

## Author

Adel Emad — [adelatya.com](https://adelatya.com) — <adelsherif8@gmail.com>

## License

GPLv2 or later
