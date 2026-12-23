## What this changes

<!-- One or two sentences. Link the issue it fixes, for example "Fixes #12". -->

## How I tested it

- [ ] `python -m unittest discover -s tests -t .` passes
- [ ] `node --test tests/js/window.test.mjs` passes
- [ ] `npm run test:e2e` passes (or explain which browsers you could not run)
- [ ] If I changed the window rule, I changed both `patchgap/window.py` and `site/assets/window.js` and added cases to `tests/window_cases.json`

## Checklist

- [ ] Every new fact on the page comes from a feed and links to its record
- [ ] Feed text is inserted as text, never as HTML, and links are `https` only
- [ ] No new outside scripts, fonts, trackers or cookies
- [ ] Documentation updated (`docs/`, `README.md`, `CHANGELOG.md`) where needed
