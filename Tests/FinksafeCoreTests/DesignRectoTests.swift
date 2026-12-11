import Foundation
import XCTest

/// The Recto project under `design/recto`: tokens come from `design/brand/` (ADR 0007), pages use only tokens,
/// and every state frame points at an existing page.
final class DesignRectoTests: XCTestCase {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    var recto: URL { root.appendingPathComponent("design/recto") }

    private func read(_ url: URL) throws -> String { try String(contentsOf: url, encoding: .utf8) }

    /// Value of `--name` in the light (first) and dark (second) block of theme.css.
    private func token(_ name: String, in css: String) -> [String] {
        let pattern = try! NSRegularExpression(pattern: "--\(name):\\s*([^;]+);")
        return pattern.matches(in: css, range: NSRange(css.startIndex..., in: css)).map {
            String(css[Range($0.range(at: 1), in: css)!]).trimmingCharacters(in: .whitespaces)
        }
    }

    func testThemeCarriesBrandAccentAndStatusColors() throws {
        let css = try read(recto.appendingPathComponent("theme.css"))
        let brand = try read(root.appendingPathComponent("design/brand/README.md"))
        XCTAssertEqual(token("fs-accent", in: css), ["#A73058", "#EF5F7F"])
        XCTAssertTrue(brand.contains("| Akzent der Oberfläche | `#A73058` | `#EF5F7F` |"))
        XCTAssertEqual(token("fs-status-ok", in: css), ["#34C759", "#30D158"])
        XCTAssertEqual(token("fs-status-error", in: css), ["#FF3B30", "#FF453A"])
        XCTAssertEqual(token("fs-status-warning", in: css), ["#FF9500", "#FF9F0A"])
        XCTAssertEqual(token("fs-brand-raspberry", in: css), ["#CF4A6E"])
        XCTAssertTrue(css.contains("prefers-color-scheme: dark"))

        let design = try read(recto.appendingPathComponent("DESIGN.md"))
        for needle in ["#A73058", "#EF5F7F", "design/brand/", "ADR 0007", "Grün", "Rot", "Orange"] {
            XCTAssertTrue(design.contains(needle), "DESIGN.md nennt \(needle) nicht")
        }
    }

    /// AGENTS.md: new colours only in `design/brand/`; theme.css may only carry values listed there.
    func testThemeColorsComeFromBrand() throws {
        let css = try read(recto.appendingPathComponent("theme.css"))
        let brand = try read(root.appendingPathComponent("design/brand/README.md"))
        let literal = try NSRegularExpression(pattern: "#[0-9A-Fa-f]{3,8}\\b|rgba?\\([^)]*\\)")
        let values = Set(literal.matches(in: css, range: NSRange(css.startIndex..., in: css)).map {
            String(css[Range($0.range, in: css)!])
        })
        XCTAssertFalse(values.isEmpty)
        for value in values {
            XCTAssertTrue(brand.contains("`\(value)`"), "\(value) steht nicht in design/brand/README.md")
        }
    }

    func testPagesUseOnlyTokens() throws {
        let literal = try NSRegularExpression(pattern: "#[0-9A-Fa-f]{3,8}\\b|rgba?\\(|hsla?\\(")
        var files = [recto.appendingPathComponent("components.css")]
        let pages = recto.appendingPathComponent("pages")
        let all = FileManager.default.enumerator(at: pages, includingPropertiesForKeys: nil)!
        for case let url as URL in all where url.pathExtension == "html" { files.append(url) }
        XCTAssertGreaterThanOrEqual(files.count, 12)
        for url in files {
            let text = try read(url)
            let hits = literal.matches(in: text, range: NSRange(text.startIndex..., in: text))
            XCTAssertTrue(hits.isEmpty, "\(url.lastPathComponent) hat Farbwerte statt Tokens")
        }
    }

    func testFramesPointAtTheirPage() throws {
        let pages = recto.appendingPathComponent("pages")
        let expected: [String: Set<String>] = [
            "notaus-iphone": ["bestaetigen", "aktiv", "aufheben", "aufheben-face-id", "mac-nicht-erreichbar", "ohne-kopplung"],
            "notaus-mac": ["bestaetigen", "aktiv", "aufheben-touch-id", "menue"],
        ]
        for (page, frames) in expected {
            let pageURL = pages.appendingPathComponent("\(page).html")
            XCTAssertTrue(try read(pageURL).contains("theme.css"))
            let dir = pages.appendingPathComponent("\(page).frames")
            let found = Set(try FileManager.default.contentsOfDirectory(atPath: dir.path)
                .filter { $0.hasSuffix(".html") }.map { String($0.dropLast(5)) })
            XCTAssertEqual(found, frames, page)
            for frame in found {
                let html = try read(dir.appendingPathComponent("\(frame).html"))
                XCTAssertTrue(html.contains("<html lang=\"de\" data-recto-frame=\"pages/\(page).html\">"), "\(page)/\(frame)")
            }
        }
    }
}
