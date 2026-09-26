---
name: TraceSeal
description: Offline forensic document sealing, drawn as an Admiralty nautical chart.
colors:
  chart-magenta: "#A3106C"
  magenta-deep: "#860A58"
  magenta-wash: "#F8E4F0"
  magenta-edge: "#E8BCD6"
  starboard-green: "#0A774A"
  green-wash: "#DDF1E6"
  port-red: "#BE2539"
  red-wash: "#FBE4E7"
  caution-amber: "#8F5500"
  amber-wash: "#FBEFD5"
  chart-paper: "#FBFCFA"
  paper-rail: "#F0F4F4"
  sheet-white: "#FFFFFF"
  shoal: "#DCEBF4"
  shoal-deep: "#BCD7E9"
  land-buff: "#F0E2AC"
  ink: "#101820"
  ink-2: "#34414F"
  ink-3: "#5A6775"
  rule: "#CBD5DD"
  rule-2: "#93A1AD"
  navy: "#0C2340"
typography:
  display:
    fontFamily: "Barlow Condensed, Barlow, system-ui, sans-serif"
    fontSize: "clamp(28px, 3.4vw, 44px)"
    fontWeight: 700
    lineHeight: 1
    letterSpacing: "0.14em"
  headline:
    fontFamily: "Barlow Condensed, Barlow, system-ui, sans-serif"
    fontSize: "34px"
    fontWeight: 600
    lineHeight: 1.1
    letterSpacing: "0.01em"
  title:
    fontFamily: "Barlow Condensed, Barlow, system-ui, sans-serif"
    fontSize: "24px"
    fontWeight: 600
    lineHeight: 1.1
    letterSpacing: "0.01em"
  title-sm:
    fontFamily: "Barlow Condensed, Barlow, system-ui, sans-serif"
    fontSize: "18px"
    fontWeight: 600
    lineHeight: 1.1
  notation:
    fontFamily: "Barlow Condensed, Barlow, system-ui, sans-serif"
    fontSize: "15px"
    fontWeight: 700
    lineHeight: 1
    letterSpacing: "0.24em"
  body:
    fontFamily: "Barlow, system-ui, sans-serif"
    fontSize: "16px"
    fontWeight: 400
    lineHeight: 1.5
    fontFeature: "tnum"
  lede:
    fontFamily: "Barlow, system-ui, sans-serif"
    fontSize: "18px"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "Barlow, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 600
    lineHeight: 1
    letterSpacing: "0.06em"
  sounding:
    fontFamily: "Barlow Condensed, Barlow, system-ui, sans-serif"
    fontSize: "22px"
    fontWeight: 600
    lineHeight: 1
  data:
    fontFamily: "JetBrains Mono, ui-monospace, monospace"
    fontSize: "0.86em"
    fontWeight: 400
    letterSpacing: "-0.01em"
rounded:
  drawn: "3px"
  pill: "12px"
  round: "50%"
spacing:
  xs: "6px"
  sm: "10px"
  md: "14px"
  lg: "18px"
  xl: "24px"
  plate: "34px"
  leg: "88px"
components:
  button:
    backgroundColor: "{colors.chart-paper}"
    textColor: "{colors.ink}"
    typography: "{typography.body}"
    rounded: "{rounded.drawn}"
    padding: "0 16px"
    height: "40px"
  button-hover:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.chart-paper}"
  button-primary:
    backgroundColor: "{colors.chart-magenta}"
    textColor: "{colors.sheet-white}"
    rounded: "{rounded.drawn}"
    padding: "0 16px"
    height: "40px"
  button-primary-hover:
    backgroundColor: "{colors.magenta-deep}"
  button-ghost:
    backgroundColor: "transparent"
    textColor: "{colors.ink-2}"
    rounded: "{rounded.drawn}"
    padding: "0 16px"
    height: "40px"
  button-ghost-hover:
    backgroundColor: "{colors.paper-rail}"
    textColor: "{colors.ink}"
  button-danger:
    backgroundColor: "{colors.chart-paper}"
    textColor: "{colors.port-red}"
    rounded: "{rounded.drawn}"
    padding: "0 16px"
    height: "40px"
  button-danger-hover:
    backgroundColor: "{colors.port-red}"
    textColor: "{colors.sheet-white}"
  input:
    backgroundColor: "{colors.sheet-white}"
    textColor: "{colors.ink}"
    rounded: "{rounded.drawn}"
    padding: "0 12px"
    height: "42px"
  pill-verified:
    backgroundColor: "{colors.green-wash}"
    textColor: "{colors.starboard-green}"
    typography: "{typography.label}"
    rounded: "{rounded.pill}"
    padding: "0 9px"
    height: "24px"
  pill-failure:
    backgroundColor: "{colors.red-wash}"
    textColor: "{colors.port-red}"
    typography: "{typography.label}"
    rounded: "{rounded.pill}"
    padding: "0 9px"
    height: "24px"
  pill-signal:
    backgroundColor: "{colors.magenta-wash}"
    textColor: "{colors.chart-magenta}"
    typography: "{typography.label}"
    rounded: "{rounded.pill}"
    padding: "0 9px"
    height: "24px"
  pill-warn:
    backgroundColor: "{colors.amber-wash}"
    textColor: "{colors.caution-amber}"
    typography: "{typography.label}"
    rounded: "{rounded.pill}"
    padding: "0 9px"
    height: "24px"
  pill-idle:
    backgroundColor: "{colors.paper-rail}"
    textColor: "{colors.ink-3}"
    typography: "{typography.label}"
    rounded: "{rounded.pill}"
    padding: "0 9px"
    height: "24px"
  panel:
    backgroundColor: "{colors.sheet-white}"
    rounded: "{rounded.drawn}"
    padding: "18px"
  caution:
    backgroundColor: "{colors.sheet-white}"
    textColor: "{colors.ink-2}"
    rounded: "{rounded.drawn}"
    padding: "18px 20px"
  cartouche:
    backgroundColor: "{colors.chart-paper}"
    textColor: "{colors.ink}"
    typography: "{typography.display}"
    padding: "14px 18px"
  verdict-attributed:
    backgroundColor: "{colors.chart-magenta}"
    textColor: "{colors.sheet-white}"
    padding: "12px 16px"
  verdict-unattributed:
    backgroundColor: "transparent"
    textColor: "{colors.ink-2}"
    padding: "12px 16px"
  nav-rail-active:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.sheet-white}"
    rounded: "{rounded.drawn}"
    height: "44px"
---

# Design System: TraceSeal

Scope: this system covers `app/static/index.html` (landing), `app/static/officer.html` (Officer station) and `app/static/authority.html` (Forensic Authority), all built on `app/static/ts/chart.css` and `app/static/ts/chart.js`. `app/static/lab.html` and `app/static/documentation.html` are out of scope. They still use the older style and are not part of this system. Do not take tokens or patterns from them, and do not treat their divergence as drift in this system.

## Overview

**Creative North Star: "The Admiralty Chart"**

TraceSeal is drawn as a working nautical chart under projector light. It is not a dark cyber console. The ground is chart paper; depth is shown with shoal tints; land is buff; everything is drawn in ink. Chart magenta is the one colour that signals anything: the plotted route, ledger lights, cautions, the primary action and an attributed verdict. Starboard green and port red carry their navigational meaning (verified, failure) and nothing else.

The chart's own grammar carries the product's ideas. Ledger nodes are chart lights (a position dot and a flashing magenta flare). Processes are plotted tracks with waypoints. Honest disclosures sit in a magenta CAUTION box, and measured numbers are set in italic like soundings. The 6σ trace threshold is a dashed magenta safety contour. The water below it is shaded, and that shaded water reads "no accusation possible". Plates and the verdict are framed with a graduated neatline. Title blocks are cartouches.

Density is moderate and working-grade. Hierarchy comes from condensed tracked titles, ink rules and tint fields rather than from colour or heavy shadow. The app is air-gapped, so every face is vendored locally: Barlow, Barlow Condensed, and JetBrains Mono for hashes and IDs only.

**Key Characteristics:**
- Light chart paper ground, ink linework, shoal-blue and land-buff tint fields.
- A single signal colour (chart magenta); green and red are semantic only.
- Drawn, near-square corners (3px); 1.5px ink rules as the main structural line.
- Chart devices used as UI: neatline, cartouche, lights, plotted passage, safety contour, CAUTION box.
- Italic soundings for live figures; monospace only for hashes and identifiers.
- Every face and every drawing is local; no remote asset of any kind.

## Colors

This is a chart palette: pale water, buff land, blue-black ink and one magenta. Colour means something here. It is not decoration.

### Primary
- **Chart Magenta** (chart-magenta): Tracks and routes, ledger-light flares, the compass rose, the safety contour, the CAUTION box stroke and heading, primary buttons and doors, focus rings, text selection, links, the active waypoint and an ATTRIBUTED verdict tag.
- **Deep Magenta** (magenta-deep): Hover state for magenta-filled actions only.
- **Magenta Wash** (magenta-wash): Selected list rows and cases, the focus halo on inputs, the halo on a running waypoint, the drop-zone hover and the signal pill.
- **Magenta Edge** (magenta-edge): The 1px border on a selected list row or case.

### Secondary (semantic navigation lights)
- **Starboard Green** (starboard-green) with **Green Wash** (green-wash): Verified chain, a valid seal, a completed approval, validity bars and a successful send. It never appears as brand colour.
- **Port Red** (port-red) with **Red Wash** (red-wash): Failure, a leaked-copy marker, a faulted light, destructive buttons and invalid fields.
- **Caution Amber** (caution-amber) with **Amber Wash** (amber-wash): Warning pills only (for example, expiring).

### Neutral
- **Chart Paper** (chart-paper): Page ground and deep water on plates. It is also the base of the cartouche and the default button.
- **Paper Rail** (paper-rail): Authority nav rail, table heads, ghost hover and idle pills.
- **Sheet White** (sheet-white): Panels, inputs, the CAUTION box and document pages. It sits one step brighter than the paper.
- **Shoal** (shoal) and **Shoal Deep** (shoal-deep): Depth tints on chart art. They also fill the "no accusation" water in the soundings plot, the reader's page well and the scan well.
- **Land Buff** (land-buff): Coastline and rocks in chart art only.
- **Ink** (ink), **Ink 2** (ink-2), **Ink 3** (ink-3): Text in three strengths. Ink is also the structural rule colour (1.5px) and the fill for the active rail item and hover buttons.
- **Rule** (rule) and **Rule 2** (rule-2): Hairlines and dividers. Rule 2 is for input strokes, unplotted dashed tracks, depth contours and extinguished lights.
- **Navy** (navy): Officer avatar discs only.

### Named Rules
**The Chart Magenta Rule.** Magenta is the only signal colour. If it is not a route, a light, a caution, a threshold, the primary action or an attribution, it is not magenta. There is no second accent.

**The Navigation Lights Rule.** Green means verified or safe and red means failure or danger, as on a vessel. Neither is ever used for emphasis, branding or decoration.

**The Never-Accuse Rule.** UNATTRIBUTED is drawn in ink-2 with an outlined tag. It is never red, because an inconclusive trace is a correct outcome and not a failure.

## Typography

**Display Font:** Barlow Condensed (with Barlow, system-ui)
**Body Font:** Barlow (with system-ui)
**Label/Mono Font:** JetBrains Mono, for hashes, case IDs, session IDs and filenames only

**Character:** Condensed, tracked capitals read like chart titles and the lettering in a title block. Plain Barlow keeps working text calm and legible on a projector. Italic Barlow is the sounding: it marks a measured or live value.

### Hierarchy
- **Display** (700, clamp(28px, 3.4vw, 44px), 1, 0.14em, uppercase): Cartouche title only (product name on plates). The landing inset raises it to 46px.
- **Headline** (600, 34px, 1.1): View titles (h1). The sign-in form and document head use 38–40px.
- **Title** (600, 24px / 18px, 1.1): Section (h2) and card (h3) headings. Timeline legs use 20px.
- **Notation** (700, 14–15px, 0.24em, uppercase, Barlow Condensed): Chart-note headings and the CAUTION heading. Node names and light labels use the same voice at 12–22px with 0.1–0.14em tracking.
- **Body** (400, 16px, 1.5, tabular numerals): All running text, capped at 70ch. The lede is 18px in ink-2 at 62ch.
- **Label** (600, 12–13px, 0.04–0.08em, uppercase, Barlow): Form field labels, table column heads and status pills. These labels sit directly on the control or column they name.
- **Sounding** (600 italic, 20–26px, Barlow Condensed): Live readouts and figures (ledger rows, cluster stats, trace figures). In chart drawings, depths and trace scores are set in Barlow italic.
- **Data** (400, 0.86em, -0.01em, JetBrains Mono): Hashes, IDs and filenames.

### Named Rules
**The Sounding Rule.** A number read from the running system is set in italic. A number that identifies something (a hash, a case ID or a session ID) is set in mono. Prose is never mono.

**The Cartouche Voice Rule.** Wide-tracked condensed capitals belong to chart furniture: cartouches, notation headings, node names and the brand. They are not used as a small label floated above a headline.

## Layout

The page is a plate with furniture around it. The landing hero is a full-height neatline plate (16px outer margin) with chart art behind. Over it sit a left inset (cartouche plus body, max 520px) and a live readout strip at the top right. Below the hero, content sections ("legs") are capped at 1180px with 88px of top padding.

The signed-in apps use a 60px top bar with a 1.5px ink bottom rule, then a two-column body. The Officer station has a 360px catalog and a work area (max 1000px). The Authority app has a 232px paper-rail nav and a work area (max 1320px). Investigations split into a 320px case list and a timeline. Sign-in is a split: a chart plate on the left (1.15fr) and the form on the right (min 360px).

Spacing runs on a 6 / 10 / 14 / 18 / 24 / 34px rhythm. Panel heads use 14px × 18px, panel bodies 18px, and plates 34px. Breakpoints collapse two columns to one at 980px (landing), 900px (officer), 860px (sign-in and top bar) and 820px (authority, where the rail becomes a horizontal strip). At 1100px investigations and nodes stack, and at 560px the landing tightens further.

## Elevation & Depth

The system is mostly flat. Depth comes from ink rules, sheet-white panels on chart paper and shoal tint wells, the way a chart shows depth with tint and not with lighting. Two soft ambient shadows exist. Resting panels carry a faint one. Surfaces that genuinely sit above the chart carry a lifted one: toasts, rendered document pages and the welcome card.

### Shadow Vocabulary
- **Resting sheet** (`box-shadow: 0 1px 2px rgba(16,24,32,.06), 0 6px 18px -8px rgba(16,24,32,.18)`): Panels.
- **Lifted sheet** (`box-shadow: 0 2px 4px rgba(16,24,32,.08), 0 18px 40px -16px rgba(16,24,32,.28)`): Toasts, document pages in the reader and the welcome card over chart art.
- **Signal halo** (`box-shadow: 0 0 0 3px–6px magenta-wash`): Input focus and the current waypoint. It is a state ring, not elevation.

### Named Rules
**The Tint-Not-Light Rule.** Depth is shoal tint and ink rules first. Shadows stay soft and ambient. They are never hard, offset or coloured.

## Shapes

Corners are drawn, not pillowed. The shared radius is 3px, used on buttons, inputs, panels, the CAUTION box and nav items. Full rounding is used only for things that are round on a chart: waypoints, light dots, avatars, stamps and the dot inside a pill. Pills use 12px. The cartouche, neatline plates, the notes table, the inset and the verdict are square.

Lines do the structural work. A 1.5px ink rule frames plates, the top bar, the catalog and rail edges, and timeline headers. Hairlines are 1px rule. Dashed lines mean "not yet plotted" or "a threshold". A solid magenta line means "plotted". The **neatline** is an outer 1.5px ink border with an alternating 40px ink/blank graduation band (6px wide), plus an inner 1px rule inset 6px. Document icons have a folded corner, and the caution bullet is a rotated diamond outline.

## Components

### Buttons
Buttons are ink-outlined and plain, like chart stationery.
- **Shape:** drawn corners (3px), 1.5px border, 40px high; the sm size is 32px and lg is 52px.
- **Default:** paper ground, ink border and ink text in Barlow 600 at 15px. On hover it inverts to an ink fill with paper text.
- **Primary:** magenta fill and border with white text. On hover it goes to Deep Magenta.
- **Ghost:** no border, ink-2 text. On hover it takes a paper-rail fill.
- **Danger:** red outline and text. On hover it fills red.
- **Active / Busy / Disabled:** active moves 1px down. Busy shows a spinner ring and blocks input. Disabled is 50% opacity. Transitions run at 150ms on the chart ease.

### Doors (landing)
The landing's entry links are full-width route cards: an icon, a condensed uppercase title with a small line below, and a chevron. They have a 1.5px ink border on a white sheet and slide 3px right on hover. The primary door is magenta.

### Chips (status pills)
- **Style:** 24px high, 12px radius, 1px border in the current text colour, a 6px dot before the text, and uppercase 12px label type.
- **Variants:** verified (green), failure (red), signal/attributed (magenta), warn (amber) and idle (ink-3 on paper rail).

### Cards / Containers
- **Panel:** sheet white, 1px rule border, 3px corners and the resting shadow. The head is 14px × 18px over a rule; the body is 18px.
- **Chart notes:** a square 1.5px ink box with a notation heading and a two-column definition list on hairlines.
- **Title block (officer identity):** a square ink box on white with a definition list and a green validity bar.

### Inputs / Fields
- **Style:** 42px high, sheet white, 1.5px rule-2 stroke and 3px corners. On hover the stroke goes to ink-3. The label above the input uses the uppercase Label style.
- **Focus:** magenta stroke plus a 3px magenta-wash halo.
- **Error:** red stroke plus a 3px red-wash halo, with an inline red message and an alert icon.
- **Segmented control:** an ink-bordered two-way switch. The pressed half fills ink.

### Navigation
- **Top bar:** 60px high on paper with a 1.5px ink underline. On the left is the drawn seal mark with a condensed brand (0.16em tracking), then a hairline divider and the app name in tracked caps. On the right are the lights cluster and the user (navy avatar disc).
- **Authority rail:** paper-rail ground and 44px items in Barlow 600 at 15px. Hover shifts the tint. The active item fills ink with white text and shows a count badge. Below 820px the rail becomes a horizontal strip.
- **Tabs:** text tabs over a hairline. The selected tab has ink text and a 2px magenta underline.

### Chart Lights (signature)
Each ledger node is a chart light: an ink position dot with a magenta flare above it. The light states are:
- **On:** the flare flashes on a 3s cycle, staggered 0.9s per node and labelled "Fl 2s / 3s / 4s".
- **Off:** the flare becomes a dashed rule-2 outline, "extinguished".
- **Fault:** the flare turns red.

### Passage (signature)
A process is drawn as a plotted track. Waypoints are 28px circles (44px in the investigation timeline) joined by legs, and the states are:
- **Pending:** a rule-2 ring on a dashed rule-2 leg.
- **Running:** a magenta ring with a pulsing magenta-wash beacon.
- **Done:** a magenta-filled waypoint, and a solid magenta leg behind it.
- **Failed:** a red-filled waypoint.

### CAUTION Box (signature)
Honest disclosures sit in a CAUTION box: sheet white, a 1.5px magenta stroke and 3px corners. The heading is the magenta notation "CAUTION" (0.24em tracking). Each item is ink-2 text at 15px with a rotated magenta diamond bullet.

### Soundings Plot and Safety Contour (signature)
Trace results are a strip of soundings. Each candidate is a row with an ink dot and an italic score on a dotted rule-2 line. The threshold is a 2px dashed (7/4) magenta line labelled "6σ SAFETY CONTOUR" in condensed caps. The water to its left is shoal-tinted and marked "no accusation possible", and the null band is shoal-deep. An attributed best candidate gets a solid magenta line, a filled dot and a ring.

### Verdict Title Block (signature)
The verdict is a neatline-framed title block. It holds a large condensed uppercase tag (700, 30px, 0.12em, 2px border), the named officer at 24px condensed, and a row of italic figures over a hairline. The tag has three forms:
- **Attributed:** magenta fill.
- **Unattributed:** ink-2 outline.
- **Proof failure:** red outline.

### Toasts
Toasts are ink (or red) sheets with 3px corners and the lifted shadow, placed at the bottom right. They slide in 8px on the chart ease.

## Do's and Don'ts

### Do:
- **Do** keep chart magenta (chart-magenta) as the only signal colour: routes, lights, cautions, thresholds, primary action and attribution.
- **Do** frame plates and the verdict with the graduated neatline, and title them with a cartouche.
- **Do** show any process as a passage of waypoints, and any threshold as a dashed magenta safety contour over shoal-tinted "no accusation" water.
- **Do** put every limitation in a CAUTION box, stated plainly.
- **Do** set live figures in italic (soundings), and hashes and IDs in JetBrains Mono at 0.86em.
- **Do** use 1.5px ink rules for structure, 1px rule hairlines for division, and 3px corners.
- **Do** draw every icon in the one 24px stroke family (1.6px stroke, round joins) from `chart.js`, and the mark as the drawn seal.
- **Do** honour reduced motion. Flashing lights, beacons and plotted tracks drop to a single, instant frame.

### Don't:
- **Don't** introduce a second accent or use magenta decoratively. A dark neon dashboard palette is the rejected world.
- **Don't** use green or red for anything other than verified and failure. Don't render UNATTRIBUTED in red.
- **Don't** use JetBrains Mono for prose, headings or live readings.
- **Don't** load any font, image or script from a remote URL. Every asset is vendored under `/static`.
- **Don't** add hard, offset or coloured shadows, or radii larger than 3px on rectangles.
- **Don't** set a tracked uppercase kicker or eyebrow above a headline. Tracked caps belong to cartouches, notation headings, field labels and pills.
- **Don't** substitute text glyphs or emoji for the drawn icons or the drawn seal mark.
