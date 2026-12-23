import SwiftUI
import VisionKit
import WebKit

@MainActor
final class Model: ObservableObject {
    enum Phase: Equatable { case home, checking, done(Verdict, scanned: String), sealMissing(String), failed(String) }
    @Published var phase: Phase = .home
    @Published var scanning = false
    private var run = 0
    private var current = ""

    /// A link iOS handed over after a scan with the normal camera.
    func open(link: String) {
        if phase == .checking && link == current { return } // the same link, delivered both ways
        current = link
        // If iOS drops the part after "#", the seal is gone. Never call that code "unsealed": ask for a new scan.
        if !link.contains("#") { phase = .sealMissing(link); run += 1; return }
        check(link)
    }
    func check(_ text: String) {
        run += 1
        let mine = run
        phase = .checking
        Task {
            let verdict = await Verifier.shared.check(text)
            guard mine == run else { return } // a newer scan has replaced this one
            phase = verdict.map { .done($0, scanned: text) } ?? .failed(text)
            if let verdict { AccessibilityNotification.Announcement(verdict.spoken).post() }
        }
    }
}

enum Palette {
    static let background = Color("Background")
    static let panel = Color(red: 0.071, green: 0.090, blue: 0.129)
    static let ink = Color(red: 0.929, green: 0.945, blue: 0.965)
    static let muted = Color(red: 0.62, green: 0.66, blue: 0.72)
    static let gold = Color(red: 1, green: 0.827, blue: 0.306)
    static let ok = Color(red: 0.239, green: 0.839, blue: 0.549)
    static let warn = Color(red: 1, green: 0.710, blue: 0.278)
    static let bad = Color(red: 1, green: 0.42, blue: 0.42)
}

struct RootView: View {
    @StateObject private var model = Model()

    var body: some View {
        ZStack {
            Palette.background.ignoresSafeArea()
            VerifierHost().frame(width: 1, height: 1).opacity(0.01).accessibilityHidden(true)
            VStack(spacing: 0) {
                HStack(spacing: 10) {
                    Image("Mark").resizable().frame(width: 30, height: 30).clipShape(RoundedRectangle(cornerRadius: 7))
                    Text("Korbin").font(.headline)
                    Spacer()
                }
                .accessibilityElement(children: .combine)
                .padding(.horizontal, 24).padding(.top, 12)
                content.frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .foregroundStyle(Palette.ink)
        }
        // iOS delivers a link either as a browsing activity or as an opened URL, so listen for both.
        .onOpenURL { model.open(link: $0.absoluteString) }
        .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
            if let url = activity.webpageURL { model.open(link: url.absoluteString) }
        }
        .sheet(isPresented: $model.scanning) {
            ScannerSheet { text in model.scanning = false; model.check(text) }
        }
    }

    @ViewBuilder private var content: some View {
        switch model.phase {
        case .home:
            Message(icon: "qrcode.viewfinder", color: Palette.gold, title: "Who made this code?",
                    text: "Scan a QR code to see who is behind it before you open it.") { scanButton("Scan a code") }
        case .checking:
            VStack(spacing: 18) { ProgressView().controlSize(.large).tint(Palette.gold); Text("Checking who made this code…").foregroundStyle(Palette.muted) }
        case .sealMissing:
            Message(icon: "arrow.clockwise.circle.fill", color: Palette.warn, title: "Scan it once more",
                    text: "The link arrived without its seal, so it can’t be checked yet. Scan the code again here.") { scanButton("Scan the code") }
        case .failed(let text):
            Message(icon: "wifi.exclamationmark", color: Palette.warn, title: "Could not check this code",
                    text: "Check your connection and try again.") { MainButton("Try again") { model.check(text) } }
        case .done(let verdict, let scanned):
            // Retry with the text as scanned: verdict.url no longer carries the seal.
            VerdictView(verdict: verdict, retry: { model.check(scanned) }) { scanButton("Scan another code", main: false) }
        }
    }

    @ViewBuilder private func scanButton(_ title: String, main: Bool = true) -> some View {
        if main { MainButton(title) { model.scanning = true } } else { QuietButton(title) { model.scanning = true } }
    }
}

struct VerdictView<Footer: View>: View {
    let verdict: Verdict
    let retry: () -> Void
    @ViewBuilder let footer: Footer
    @Environment(\.openURL) private var openURL

    private var look: (icon: String, color: Color, title: String, text: String) {
        switch verdict.status {
        case .verified: ("checkmark.seal.fill", Palette.ok, verdict.brand, "Verified. This code really comes from \(verdict.brand).")
        case .signed: ("signature", Palette.warn, verdict.signer, "Signed by this website. Korbin has not verified the company behind it.")
        case .unsealed: ("questionmark.circle.fill", Palette.warn, "No seal on this code", "Nobody vouches for it. Check the address yourself before you open it.")
        case .invalid: ("xmark.octagon.fill", Palette.bad, "Do not open this code", "It was changed after it was made.")
        case .expired: ("clock.badge.xmark.fill", Palette.warn, "This code has expired", "Ask \(verdict.signer) for a new one.")
        case .noKey: ("exclamationmark.triangle.fill", Palette.bad, "Maker not confirmed", "The key for this seal is missing or was withdrawn.")
        case .unavailable: ("wifi.exclamationmark", Palette.warn, "Could not check this code", "Check your connection and try again.")
        case .notAURL: ("doc.text.fill", Palette.muted, "Not a web address", "Korbin only checks codes that open a website.")
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(spacing: 16) {
                    Image(systemName: look.icon).font(.system(size: 76)).foregroundStyle(look.color).accessibilityHidden(true).padding(.top, 44)
                    Text(look.title).font(.largeTitle.bold()).multilineTextAlignment(.center).accessibilityIdentifier("verdict-title")
                    Text(look.text).font(.body).foregroundStyle(Palette.muted).multilineTextAlignment(.center)
                    VStack(alignment: .leading, spacing: 14) {
                        if verdict.safeToOpen && !verdict.label.isEmpty { Row(name: "What it says it is", value: verdict.label) }
                        if !verdict.signer.isEmpty { Row(name: verdict.status == .invalid ? "Claims to be from" : "Signed by", value: verdict.signer) }
                        Row(name: "Address", value: verdict.url)
                        if verdict.postQuantum && verdict.safeToOpen { Row(name: "Seal", value: "Post-quantum signature") }
                        ForEach(verdict.warnings, id: \.self) { Row(name: "Note", value: $0) }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading).padding(18)
                    .background(Palette.panel, in: RoundedRectangle(cornerRadius: 16)).padding(.top, 12)
                }.padding(.horizontal, 24)
            }
            VStack(spacing: 10) {
                switch verdict.status {
                case .verified: MainButton("Open \(verdict.host)", color: Palette.ok, action: open)
                case .signed: MainButton("Open \(verdict.host)", action: open)
                case .unsealed: QuietButton("Open \(verdict.host) anyway", action: open)
                case .unavailable: MainButton("Try again", action: retry)
                default: EmptyView() // never offer to open an altered, expired or unconfirmed code
                }
                footer
            }.padding(.horizontal, 24).padding(.vertical, 12)
        }
    }
    private func open() { if let url = URL(string: verdict.url), ["https", "http"].contains(url.scheme) { openURL(url) } }
}

struct Row: View {
    let name, value: String
    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(name).font(.footnote).foregroundStyle(Palette.muted)
            Text(verbatim: value).font(.callout)
        }.accessibilityElement(children: .combine)
    }
}

struct Message<Action: View>: View {
    let icon: String, color: Color, title: String, text: String
    @ViewBuilder let action: Action
    var body: some View {
        VStack(spacing: 16) {
            Spacer()
            Image(systemName: icon).font(.system(size: 76)).foregroundStyle(color).accessibilityHidden(true)
            Text(title).font(.largeTitle.bold()).multilineTextAlignment(.center)
            Text(text).foregroundStyle(Palette.muted).multilineTextAlignment(.center)
            Spacer()
            action.padding(.bottom, 12)
        }.padding(.horizontal, 24)
    }
}

struct MainButton: View {
    let title: String, color: Color, action: () -> Void
    init(_ title: String, color: Color = Palette.gold, action: @escaping () -> Void) { self.title = title; self.color = color; self.action = action }
    var body: some View {
        Button(action: action) {
            Text(title).font(.headline).lineLimit(2).frame(maxWidth: .infinity, minHeight: 54).foregroundStyle(.black)
                .background(color, in: RoundedRectangle(cornerRadius: 14))
        }
    }
}
struct QuietButton: View {
    let title: String, action: () -> Void
    init(_ title: String, action: @escaping () -> Void) { self.title = title; self.action = action }
    var body: some View {
        Button(action: action) { Text(title).font(.headline).lineLimit(2).frame(maxWidth: .infinity, minHeight: 48).foregroundStyle(Palette.ink) }
    }
}

/// Keeps the hidden verifier in the view hierarchy so iOS does not suspend it.
struct VerifierHost: UIViewRepresentable {
    func makeUIView(context: Context) -> WKWebView { Verifier.shared.webView }
    func updateUIView(_ view: WKWebView, context: Context) {}
}

struct ScannerSheet: View {
    let found: (String) -> Void
    var body: some View {
        if DataScannerViewController.isSupported && DataScannerViewController.isAvailable {
            Scanner(found: found).ignoresSafeArea()
        } else {
            VStack(spacing: 12) {
                Image(systemName: "camera.fill").font(.largeTitle).accessibilityHidden(true)
                Text("The camera is not available").font(.headline)
                Text("Allow camera access for Korbin in Settings, then try again.").multilineTextAlignment(.center).foregroundStyle(.secondary)
            }.padding(24)
        }
    }
}
struct Scanner: UIViewControllerRepresentable {
    let found: (String) -> Void
    func makeCoordinator() -> Coordinator { Coordinator(found) }
    func makeUIViewController(context: Context) -> DataScannerViewController {
        let c = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])], isHighlightingEnabled: true)
        c.delegate = context.coordinator
        try? c.startScanning()
        return c
    }
    func updateUIViewController(_ c: DataScannerViewController, context: Context) {}
    static func dismantleUIViewController(_ c: DataScannerViewController, coordinator: Coordinator) { c.stopScanning() }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        private let found: (String) -> Void
        private var finished = false
        init(_ found: @escaping (String) -> Void) { self.found = found }
        private func take(_ item: RecognizedItem) {
            guard !finished, case .barcode(let code) = item, let text = code.payloadStringValue else { return }
            finished = true
            found(text)
        }
        func dataScanner(_ s: DataScannerViewController, didTapOn item: RecognizedItem) { take(item) }
        /// With several codes in view the person taps the one they mean.
        func dataScanner(_ s: DataScannerViewController, didAdd added: [RecognizedItem], allItems: [RecognizedItem]) { if allItems.count == 1 { take(allItems[0]) } }
    }
}
