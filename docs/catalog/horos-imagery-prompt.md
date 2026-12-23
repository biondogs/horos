# Brief for an image agent: Horos plugin artwork

Paste everything below the line into Gemini, and attach: the four official banners below (download them first) and
the two Horos screenshots in this repo, `docs/media/inventory.png` and `docs/media/machine-details.png`.

---

You are the illustrator for **Horos**, a community plugin for Hermes Agent (Nous Research's open agent). Your job is to
make its listing artwork for the Hermes plugin catalog and its README, in the exact visual style of the Hermes official
plugin banners, without claiming to be official.

## What Horos is (so the picture says the right thing)

Horos is a hardware inventory for AI agents. It keeps a register of every machine (board, type, health, credentials),
watches their health, installs a small agent daemon on each one, and gives Hermes agents a measured, policed way to work
on those machines instead of free-hand ssh: it sets the boundaries agents work inside.

The name: a **horos** (plural *horoi*) was an ancient Greek boundary stone, an upright marker carved **ΟΡΟΣ** ("boundary")
that fixed the edge of a plot of land. Hermes himself was the Greek god of boundaries; the stone pillars that marked
roads and borders were called *herms* after him. So the picture is Hermes and his boundary stone, setting out where the
machines are and where agents may go. Keep everything Greek: no Roman instruments, dress or lettering.

## Attached references

Style (match these closely), the official Hermes plugin banners, 1200x600:
- `homeassistant.jpg`: https://raw.githubusercontent.com/NousResearch/hermes-official-plugins/a2cd37a61a887b9f82125be046bb7e096e349610/assets/homeassistant.jpg
- `hermes-security.jpg`: https://raw.githubusercontent.com/NousResearch/hermes-official-plugins/f814c83d070944b376f16b20379867d64cef3d4b/assets/hermes-security.jpg
- `teams-pipeline.jpg`: https://raw.githubusercontent.com/NousResearch/hermes-official-plugins/a2cd37a61a887b9f82125be046bb7e096e349610/assets/teams-pipeline.jpg
- `advanced-delegation.jpg`: https://raw.githubusercontent.com/NousResearch/hermes-official-plugins/a2cd37a61a887b9f82125be046bb7e096e349610/assets/advanced-delegation.jpg

Subject matter (Horos's real interface; use it only as the source for the small schematic icons, never paste UI):
- `inventory.png`: the machine table with board, type, contact, health.
- `machine-details.png`: one machine's details, health and actions.

## The style, precisely

- Near-black background printed on worn paper: fine grain, faint fold creases, scuffed edges.
- One central classical subject as a high-contrast monochrome **stipple engraving / halftone**, bone white to charcoal.
- Behind it, one large **flat vermilion-red sun disc** with a distressed print texture, partly covered by the subject.
- Around it, **electric cobalt-blue thin-line technical drawing** on a faint blueprint grid: crosshair registration
  marks, small square nodes on connector lines, and 2-4 schematic icons that explain what the plugin does.
- Thin horizontal **glitch / datamosh smears** of signal yellow and cobalt blue cutting across the statue.
- Type: a small letter-spaced white all-caps label above a huge ultra-bold condensed grotesque title in signal yellow,
  all caps, slightly ink-worn; a small wordmark at the bottom right.
- Exactly five inks: black, bone/grey stone, vermilion red, cobalt blue (about #1F4BFF), signal yellow (about #FFD400).

## Hard rules

1. **No Nous branding.** Do not write "OFFICIAL PLUGIN" and do not draw the "Nous Research." mark. The label is
   **HERMES PLUGIN** and the wordmark is **biondogs**. (The catalog forbids community plugins from looking official.)
2. Spell the title exactly **HOROS**. The only other lettering allowed is ΟΡΟΣ carved on the boundary stone. If the type
   comes out wrong, produce the image without any text and say so.
3. Greek only: no Roman groma, toga or Latin inscriptions. No real host names, IP addresses, people or logos. Machine
   labels, if any, are generic: RACK-A, LAB, GPU-02.
4. No photo-realism, 3D render, gradients, glow, or colours beyond the five inks.

## Deliverable 1: catalog banner, 1200x600 (2:1)

Centre-left: a classical Greek marble statue of **Hermes** wearing his winged petasos hat, one hand resting on top of a
waist-high **horos boundary stone**, a rough upright stele carved **ΟΡΟΣ**, his gaze across the ground it bounds. Red sun
disc behind his head and shoulders. To the right, cobalt line drawing: a **parcel map** of numbered rectangular lots,
each lot holding a tiny server icon, with a bold dashed **boundary line** that starts at the stone and encloses the lots;
above it a **server-rack elevation** with small status lights; lower right a small **terminal window** with three short
code lines; a thin **heartbeat pulse line** along the bottom of the map. Yellow and blue glitch smears across the statue's
torso and the stone. Bottom third: **HERMES PLUGIN** (small) and **HOROS** (huge, yellow), bottom left; **biondogs** bottom
right.

## Deliverable 2: alternative banner, 1200x600

Same frame and style, different hero: a weathered stone **herm** (a square pillar topped by a bearded head of Hermes, the
Greek boundary marker) standing at a road's edge beside a horos stone carved ΟΡΟΣ and a broken Doric column; the parcel
map becomes a rack-room floor plan with the dashed boundary line around it. Same type.

## Deliverable 3: square icon, 1024x1024

No text. A flat near-black field with fine print grain; a single cobalt-blue line drawing of an upright boundary stone
(a simple stele) standing at the corner of a 3x3 grid of small rectangular parcels, the centre parcel filled signal
yellow; a small vermilion disc behind the top of the stone. Thin lines only; no letters on the stone at this size. It must
still read at 32x32.

## How to work and what to return

- Make 2 variants of Deliverable 1, then 1 each of Deliverables 2 and 3.
- Any Roman detail, or any lettering other than HOROS, HERMES PLUGIN, biondogs and ΟΡΟΣ, is a failure: redraw.
- Before returning, check each image against the hard rules and the five-ink palette, and that the composition matches
  the references (hero centre-left or centre, type in the bottom third, schematics to the right).
- Return the images at the stated sizes, each with one line saying which deliverable it is and anything you could not
  match.
