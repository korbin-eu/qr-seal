import XCTest

/// iOS itself hands the link to the App Clip here, the way it does for a universal link: no test switch in the app.
/// This does not cover the Camera and the App Clip card; that needs a real iPhone.
final class HandoverTests: XCTestCase {
    private let seal = "#~qs2.pq1.c-5ebc39bdde54658c07a7.0.uryld1.S29yYmluIHdlYnNpdGU.DQsGwF2oF_CXTfs5X7-n2Q"

    private func open(_ link: String, expect text: String, name title: String) {
        let clip = XCUIApplication()
        clip.open(URL(string: link)!)
        let found = clip.staticTexts[text].waitForExistence(timeout: 30)
        let shot = XCTAttachment(screenshot: clip.screenshot())
        shot.name = title
        shot.lifetime = .keepAlways
        add(shot)
        XCTAssertTrue(found, "expected \(text), saw: \(clip.staticTexts.allElementsBoundByIndex.map(\.label))")
    }

    func testGenuineCodeKeepsItsSeal() { open("https://korbin.eu/" + seal, expect: "Verified. This code really comes from Korbin.", name: "1-genuine") }
    func testAlteredCode() { open("https://korbin.eu/pay" + seal, expect: "Do not open this code", name: "2-altered") }
    func testLinkWithoutSeal() { open("https://korbin.eu/", expect: "Scan it once more", name: "3-no-seal") }
}
