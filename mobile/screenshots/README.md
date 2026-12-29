# Play Store screenshots

Run **Play screenshots** in GitHub Actions on the branch to preview, or push
changes to Android main sources, this directory or the workflow. Download
**SecureRelay-Play-screenshots**. The six 1080 × 1920 PNGs in `originals/`
show the Android emulator. The matching files in `branded/` frame the same
captures with headlines. Review all six before updating the store listing.

The job builds a disposable debug project under the runner's temporary
directory. The preview has a distinct application ID, no internet permission
and no Firebase configuration. It uses the app's Compose layout, synthetic
state, a fixed countdown and the latest main Android workflow build number
for the version label. It never uploads an APK, signs a release or contacts
Play. The shipping activity keeps FLAG_SECURE.

- Edit `Scenes.kt.inc` for example requests, `capture.sh` for capture order,
  and `brand.mjs` for the corresponding titles and framing.
- `prepare.mjs` checks the source anchors before injecting the example state
  into the temporary copy. If the UI changes, review the anchors and inspect
  each new screenshot for wrapping and clipping.
- To reframe existing files, place the original PNGs in `store/originals/`
  at the repository root and run `node mobile/screenshots/brand.mjs` with
  ImageMagick 6 and DejaVu Sans installed.
