# App Store screenshots

Run **App Store screenshots** from Actions or push a change to mobile/ios,
mobile/appstore or the screenshot workflow. Unzip **SecureRelay-App-Store**
to find iPhone and iPad folders with six original PNGs and six branded PNGs
each. Check the captures before submitting them to App Store Connect.
The workflow has no publishing or signing credentials.

To reproduce from the repository root with Xcode, an iOS 18.5 simulator
runtime, Node.js and ImageMagick 6 with DejaVu Sans installed:

    bash mobile/appstore/capture.sh
    node mobile/appstore/brand.mjs

The capture script creates fresh iPhone 16 Pro and 13-inch iPad Pro simulators.
It replaces live polling and link handling in a temporary copy of Home with
synthetic examples, then removes the simulators and temporary project on exit.
The application target and its release build do not include the fixtures.
If the Home lifecycle changes, review the replacement anchors in capture.sh.

The format step checks native dimensions and rejects blank or identical PNGs.
It writes RGB originals and framed variants to store/ under the project root.
Only the generated PNGs belong in screenshot artifacts. Keep store/ out of git.
