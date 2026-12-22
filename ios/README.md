# Korbin for iPhone (prototype)

A small iPhone app with an [App Clip](https://developer.apple.com/documentation/appclip): scan a sealed code with the
normal Camera, tap the card, and see who made the code before it opens. Not in the App Store yet.

* It runs the same verifier as the website (`site/qrseal.min.js`), not a second implementation. The app's tests run the shared vectors.
* The App Clip card only says that a link belongs to a site using Korbin. The proof is the check after the tap.
* If iOS does not pass on the part of the link after `#`, the app asks for a new scan. It never calls such a code unsealed.

Build: `brew install xcodegen && cd ios && xcodegen` and open `KorbinSeal.xcodeproj` (iOS 17 or later).
