import Foundation

/// Removes credentials from everything a plugin request hands back to an agent (docs/adr/0001, 0002).
/// Over-redaction is preferred to a leak: a date under `password_updated_at` is blanked too.
///
/// Layers, applied to every response of every plugin:
/// 1. Known secrets of the entry and session (exact, percent-, base64- and base64url-encoded).
/// 2. Credential keys in structured bodies (`password`, `root_password`, `auth`, `token` … see `isCredentialKey`):
///    every string below them.
/// 3. Credential shapes in any string: URL userinfo passwords (`postgresql://doadmin:…@host` keeps user and host),
///    private key blocks, JWTs, well-known token formats, `password=…` / `Authorization: Bearer …` assignments.
public enum Scrubber {
    public static let marker = "[redacted]"

    // MARK: keys

    static let exactKeys: Set<String> = [
        "password", "passwd", "pwd", "pass", "passphrase", "passcode", "pin", "secret", "auth", "authorization",
        "token", "cookie", "setcookie", "apikey", "credential", "credentials", "privatekey", "sessionid", "sessionkey",
        "otp", "totp", "otpauth",
    ]
    /// Suffixes of normalized keys that hold credentials (`root_password`, `client_secret`, `access_token`, `basic_auth`).
    static let credentialSuffixes = [
        "password", "passwd", "passphrase", "secret", "token", "apikey", "privatekey", "secretkey", "signingkey",
        "encryptionkey", "credentials", "credential", "auth", "cookie", "sessionid",
    ]
    static let credentialParts = ["password", "passwd", "secret", "privatekey", "credential"]
    /// Keys that end like a credential but are not one.
    static let harmlessKeys: Set<String> = [
        "pagetoken", "nextpagetoken", "prevpagetoken", "previouspagetoken", "continuationtoken", "synctoken",
        "csrftokenname", "tokentype", "tokenname", "authtype", "authmethod", "authprovider",
    ]

    static func normalize(_ key: String) -> String {
        String(key.lowercased().unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) && $0.isASCII }.map(Character.init))
    }

    /// Whether every string below `key` must be hidden from agents. `extra`: normalized keys a plugin adds.
    public static func isCredentialKey(_ key: String, extra: Set<String> = []) -> Bool {
        let name = normalize(key)
        guard !name.isEmpty, !harmlessKeys.contains(name) else { return false }
        if exactKeys.contains(name) || extra.contains(name) { return true }
        if credentialSuffixes.contains(where: { name.hasSuffix($0) }) { return true }
        return credentialParts.contains { name.contains($0) }
    }

    // MARK: structured bodies

    /// Scrubs a JSON body. `known`: secrets of the entry and session; `extraKeys`: plugin `redact_keys`.
    public static func scrub(json: JSON, known: [String], extraKeys: [String] = []) -> (value: JSON, count: Int) {
        let needles = Needles(known)
        let extra = Set(extraKeys.map(normalize))
        var count = 0
        func blank(_ value: JSON) -> JSON {
            switch value {
            case .string(let text) where !text.isEmpty:
                count += 1
                return .string(marker)
            case .array(let items): return .array(items.map(blank))
            case .object(let fields): return .object(fields.mapValues(blank))
            default: return value
            }
        }
        func walk(_ value: JSON) -> JSON {
            switch value {
            case .string(let text):
                let (clean, found) = scrubText(text, needles)
                count += found
                return .string(clean)
            case .array(let items): return .array(items.map(walk))
            case .object(let fields):
                var result: [String: JSON] = [:]
                for (key, field) in fields {
                    let (cleanKey, found) = scrubText(key, needles)
                    count += found
                    result[cleanKey] = isCredentialKey(key, extra: extra) ? blank(field) : walk(field)
                }
                return .object(result)
            default: return value
            }
        }
        return (walk(json), count)
    }

    // MARK: text

    /// Scrubs plain text (HTML, XML, YAML, logs, env files).
    public static func scrub(text: String, known: [String]) -> (text: String, count: Int) {
        scrubText(text, Needles(known))
    }

    /// Known secrets in all encodings that appear in practice; longest first so substrings never leave a tail.
    struct Needles {
        let values: [String]
        let raw: [String]
        init(_ known: [String]) {
            raw = known.filter { $0.count >= 4 }
            var all = Set<String>()
            for secret in raw {
                all.insert(secret)
                if let encoded = secret.addingPercentEncoding(withAllowedCharacters: .alphanumerics) { all.insert(encoded) }
                let base64 = Data(secret.utf8).base64EncodedString()
                all.insert(base64)
                all.insert(base64.replacingOccurrences(of: "=", with: ""))
                all.insert(Base64URL.encode(Data(secret.utf8)))
            }
            values = all.filter { $0.count >= 4 }.sorted { $0.count > $1.count }
        }
    }

    private static func regex(_ pattern: String) -> NSRegularExpression {
        try! NSRegularExpression(pattern: pattern, options: [])
    }

    /// `scheme://user:password@host` → keeps scheme, user and host. Passwords with `/` are cut too; `@` must be encoded.
    static let userinfoPassword = regex(#"(?i)\b([a-z][a-z0-9+.\-]*://[^\s/@:"'<>]*:)([^\s"'<>@]+)(@)"#)
    /// Whole-match credential shapes.
    static let shapes: [NSRegularExpression] = [
        regex(#"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"#),
        regex(#"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"#),   // JWT
        regex(#"\bdo[porsa]_v1_[a-f0-9]{64}\b"#),                                           // DigitalOcean
        regex(#"\bAVNS_[A-Za-z0-9_\-]{8,}"#),                                                // DO managed database passwords
        regex(#"\bgh[pousr]_[A-Za-z0-9]{36,}\b"#), regex(#"\bgithub_pat_[A-Za-z0-9_]{40,}\b"#),
        regex(#"\bglpat-[A-Za-z0-9_\-]{20,}\b"#),                                            // GitLab
        regex(#"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"#),                                        // Slack
        regex(#"\b[sr]k_(live|test)_[A-Za-z0-9]{16,}\b"#),                                   // Stripe
        regex(#"\bsk-[A-Za-z0-9_\-]{20,}\b"#),                                               // OpenAI, Anthropic
        regex(#"\bAIza[0-9A-Za-z_\-]{35}\b"#),                                               // Google API key
        regex(#"\bfsk_[A-Za-z0-9_\-]{20,}"#),                                                // Finksafe agent keys
    ]
    /// `password=…`, `"secret": "…"`, `Authorization: Bearer …` in text: keeps the name, cuts the value.
    static let assignments = regex(
        #"(?i)((?:["']?)\b(?:[a-z0-9_\-]*(?:password|passwd|passphrase|secret|token|api[_\-]?key|private[_\-]?key|access[_\-]?key|auth)|pwd|pass|authorization|proxy-authorization|cookie|set-cookie)\b["']?\s*[:=]\s*(?:(?:bearer|basic|token|jwt|digest)\s+)?["']?)([^\s"'&,;<>]{3,})"#
    )
    /// Long base64/base64url runs: decoded and checked for known secrets (e.g. `user:token` in docker `auth`).
    static let encodedRun = regex(#"[A-Za-z0-9+/_\-]{16,}={0,2}"#)

    static func scrubText(_ input: String, _ needles: Needles) -> (String, Int) {
        var text = input
        var count = 0
        for needle in needles.values {
            let pieces = text.components(separatedBy: needle)
            if pieces.count > 1 {
                count += pieces.count - 1
                text = pieces.joined(separator: marker)
            }
        }
        text = replace(userinfoPassword, in: text, count: &count) { match, string in
            string(1) + marker + string(3)
        }
        for shape in shapes {
            text = replace(shape, in: text, count: &count) { _, _ in marker }
        }
        text = replace(assignments, in: text, count: &count) { _, string in
            let value = string(2)
            return value == marker || value.hasPrefix("[redacted") ? string(1) + value : string(1) + marker
        }
        if !needles.raw.isEmpty {
            text = replace(encodedRun, in: text, count: &count) { match, string in
                let run = string(0)
                for candidate in [Data(base64Encoded: run.padded), Base64URL.decode(run)].compactMap({ $0 }) {
                    let decoded = String(decoding: candidate, as: UTF8.self)
                    if needles.raw.contains(where: { $0.count >= 6 && decoded.contains($0) }) { return marker }
                }
                return run
            }
        }
        return (text, count)
    }

    /// Replaces every match; `make` gets the match and a group accessor. Counts real replacements only.
    private static func replace(_ regex: NSRegularExpression, in text: String, count: inout Int,
                                _ make: (NSTextCheckingResult, (Int) -> String) -> String) -> String {
        let matches = regex.matches(in: text, range: NSRange(text.startIndex..., in: text))
        guard !matches.isEmpty else { return text }
        var result = text
        for match in matches.reversed() {
            guard let whole = Range(match.range, in: text) else { continue }
            let group: (Int) -> String = { index in
                guard index < match.numberOfRanges, let range = Range(match.range(at: index), in: text) else { return "" }
                return String(text[range])
            }
            let replacement = make(match, group)
            if replacement != String(text[whole]), let target = Range(match.range, in: result) {
                result.replaceSubrange(target, with: replacement)
                count += 1
            }
        }
        return result
    }
}

private extension String {
    var padded: String { self + String(repeating: "=", count: (4 - count % 4) % 4) }
}
