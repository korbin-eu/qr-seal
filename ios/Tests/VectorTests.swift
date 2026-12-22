import XCTest
@testable import KorbinSeal

/// The iPhone app must give the same answers as the Python and JavaScript verifiers.
@MainActor
final class VectorTests: XCTestCase {
    private func load(_ name: String) throws -> (String, [String: Any]) {
        let data = try Data(contentsOf: XCTUnwrap(Bundle(for: Self.self).url(forResource: name, withExtension: "json")))
        return (String(decoding: data, as: UTF8.self), try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any]))
    }

    /// Inputs come from JSONDecoder: JSONSerialization silently drops a leading byte-order mark.
    private struct Inputs: Decodable { struct Expect: Decodable { let url: String? }; struct Case: Decodable { let input: String; let expect: Expect }; let cases: [Case] }

    func testSealVectors() async throws {
        let (text, doc) = try load("qrseal-v1")
        let cases = try XCTUnwrap(doc["cases"] as? [[String: Any]])
        let inputs = try JSONDecoder().decode(Inputs.self, from: Data(text.utf8)).cases
        var passed = 0
        for (c, input) in zip(cases, inputs) {
            let name = c["name"] as! String
            var want = c["expect"] as! [String: Any]
            if let url = input.expect.url { want["url"] = url }
            guard let v = await Verifier.shared.checkOffline(input.input, vectorsJSON: text) else { XCTFail("no answer: \(name)"); continue }
            let got: [String: Any] = ["status": v.status.rawValue, "seal": v.seal, "signer": v.signer, "label": v.label, "brand": v.brand, "url": v.url, "warnings": v.warnings.count]
            let wrong = want.filter { key, value in (got[key] as? NSObject) != (value as? NSObject) }
            if wrong.isEmpty { passed += 1 } else { XCTFail("\(name): got \(got), want \(want)") }
        }
        print("KORBIN vectors: \(passed)/\(cases.count) passed")
        XCTAssertGreaterThanOrEqual(cases.count, 60)
    }

    func testRegistryVectors() async throws {
        let (text, doc) = try load("registry-v1")
        let cases = try XCTUnwrap(doc["cases"] as? [[String: Any]])
        let out = try await Verifier.shared.evaluate("""
        const d = JSON.parse(doc); let bad = [];
        for (const c of d.cases) {
          let got; try { got = Object.keys(QRSeal.verifyRegistry(c.doc, { now: d.now, keys: d.keys })).sort(); } catch { got = null; }
          if (JSON.stringify(got) !== JSON.stringify(c.brands)) bad.push(c.name);
        }
        return bad.join(', ');
        """, ["doc": text])
        XCTAssertEqual(out, "")
        print("KORBIN registry: \(cases.count) cases, failed: [\(out ?? "no answer")]")
    }

    /// Links reach the app as URL objects. That must not change a genuine code, or it would show as altered.
    func testGenuineLinksSurviveURL() async throws {
        let (text, doc) = try load("qrseal-v1")
        var n = 0
        for c in try XCTUnwrap(doc["cases"] as? [[String: Any]]) where (c["expect"] as! [String: Any])["status"] as? String == "VERIFIED" {
            let url = try XCTUnwrap(URL(string: c["input"] as! String), c["name"] as! String)
            let v = await Verifier.shared.checkOffline(url.absoluteString, vectorsJSON: text)
            XCTAssertEqual(v?.status, .verified, c["name"] as! String)
            n += 1
        }
        print("KORBIN links through URL: \(n) genuine codes")
        XCTAssertGreaterThan(n, 5)
    }

    func testMissingSealIsNeverCalledUnsealed() {
        let m = Model()
        m.open(link: "https://korbin.eu/")
        XCTAssertEqual(m.phase, .sealMissing("https://korbin.eu/"))
    }
}
