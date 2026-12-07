# README layout

Use this layout for a public README. Apply the
[release review criteria](release-review.md) to each line.

## Order

1. **Banner.** `docs/readme/banner.png`, 1280×560 at 2x, round corners. Project
   name, one short claim, and one or two real product images. Centered.
2. **Tagline.** One bold sentence (what it does), one plain sentence (for whom
   or the main limit). Centered.
3. **No badges.** Do not put a badge row under the title. Put the license and
   runtime in the install section.
4. **One visual.** Show the main idea as a diagram or a real screenshot with
   sample data. Do not use a terminal recording: a reader cannot see the result
   in it. Float a phone view right (`<img align="right" width="250">`) and close
   the float with `<br clear="right">`.
5. **Why.** Four to six bullets. A bold short claim, then one sentence.
6. **Screens.** A table of two to four captures. Each cell has a `<picture>`
   with a dark and a light image, a bold name and a `<sub>` caption of three to
   five words.
7. **Quick start.** The dependencies, then one code block that gives a useful
   result, then the step that opens it.
8. **Try it without setup.** A demo or sample-data command, when the project has one.
9. **Compared with other tools.** When well-known alternatives exist, one table.
   See [Comparison](#comparison).
10. **Configure.** One code block with each setting and a short comment.
11. **Details.** Long reference text in collapsed `<details>` blocks.
12. **Security** in a collapsed `<details>` block, unless security is the
    product. Then **Develop** and **License**, each short.

Drop a section that has no content for the project. Do not add sections that
are not in this list.

## Comparison

Add it when a reader will ask "why not X?". Skip it when no real alternative
exists.

- Rows: this project first, then two to four alternatives that readers know.
  Link each one to its own repository or documentation.
- Columns: three to five facts that decide the choice (for example
  credential, read-only, setup, cost). Values are short: Yes, No, a number or
  two or three words.
- Take each value from the alternative's own README or documentation, and
  check it on the day you write it. Do not guess. If a fact is unclear, leave
  the column out.
- Include a column where an alternative is better. A fair table is believed.
- Under the table, one or two sentences: when to use this project, and when to
  use an alternative.
- Record the sources and the check date in the private review, not in the
  README.

## Light and dark images

GitHub selects the image for the reader's theme:

```html
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/screen-dark.png">
  <img src="docs/readme/screen-light.png" alt="Main screen with sample data">
</picture>
```

Make each capture in both themes. When the app has no dark theme, put the same light capture
in a light and a dark window frame. Do not invent a dark UI.

Do not use terminal captures as figures. Text captures must be readable without
a click: use at most two columns for them in the screens table.

## Media script

Keep the media reproducible. Add one script (for example
`scripts/readme-media.ts` or `scripts/readme_media.py`) that makes every file in
`docs/readme/` from sample data:

- **Web UI.** Run the app on sample data. Drive a local Chromium with Stagehand
  or Playwright at the real viewport. Set each theme, capture, then frame
  (phone bezel or browser window) with ImageMagick.
- **CLI.** Draw what the command does or finds as an HTML diagram (light and
  dark), with values from a real run on sample data. Do not show a terminal
  window.
- **Visual result** (report, chart, render). Capture the real result.
- **Animation.** Capture frames at 20 fps, then encode with
  `ffmpeg -c:v libwebp_anim -quality 82 -loop 0`. Keep it under 3 MB and
  under 20 seconds.

Use only public sample data. Inspect each image for private names, paths,
accounts and hostnames before you commit it. Approve them in one command:
`repo-guard approve-binary docs/readme/* --note 'Sample data only'`.

For captures, `uv run --with playwright python scripts/readme_media.py` with
`/usr/bin/chromium` needs no project dependency. Node Playwright needs
`NODE_PATH` set to its global install.

## Preview

Before release, render the README as GitHub does, in both themes:

```sh
repo-guard readme-preview --repo CHECKOUT [--repo CHECKOUT ...] --output report.html
```

The preview uses the GitHub Markdown API and the GitHub stylesheet. It shows
missing images, images with no alt text, `<picture>` blocks with no dark source
and media over 3 MB in the page header. Read each
page in light and dark mode before you push. Check the Phone width too: a floated
image makes the text next to it narrow on a phone.
