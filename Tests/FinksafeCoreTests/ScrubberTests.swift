@testable import FinksafeCore
import XCTest

/// Agents never see credentials, also not those an API hands out (docs/adr/0001, 0002).
final class ScrubberTests: XCTestCase {
    private func scrub(_ json: String, known: [String] = []) -> (text: String, value: JSON, count: Int) {
        let result = Scrubber.scrub(json: JSON(data: Data(json.utf8))!, known: known)
        return (String(decoding: result.value.data(), as: UTF8.self), result.value, result.count)
    }

    /// The incident of 2026-12-11: GET /v2/databases/<id> returned the doadmin password three times.
    func testDigitalOceanDatabaseKeepsConnectionDetailsButNoPassword() {
        let body = """
        {"database":{"id":"9cc10173","name":"haccp-db","engine":"pg","version":"16","status":"online",
          "connection":{"protocol":"postgresql","uri":"postgresql://doadmin:AVNS_wq0Fake1xYz@haccp-db-do-user-1-0.db.ondigitalocean.com:25060/defaultdb?sslmode=require",
            "database":"defaultdb","host":"haccp-db-do-user-1-0.db.ondigitalocean.com","port":25060,"user":"doadmin","password":"AVNS_wq0Fake1xYz","ssl":true},
          "private_connection":{"uri":"postgresql://doadmin:AVNS_wq0Fake1xYz@private-haccp-db.db.ondigitalocean.com:25060/defaultdb?sslmode=require",
            "host":"private-haccp-db.db.ondigitalocean.com","port":25060,"user":"doadmin","password":"AVNS_wq0Fake1xYz","ssl":true},
          "users":[{"name":"doadmin","role":"primary","password":"AVNS_wq0Fake1xYz"},{"name":"app","role":"normal","password":"AVNS_other0Pass"}],
          "db_names":["defaultdb"],"region":"fra1","tags":["production"]}}
        """
        let result = scrub(body)
        XCTAssertFalse(result.text.contains("AVNS_"), result.text)
        XCTAssertFalse(result.text.contains("wq0Fake1xYz"))
        let connection = result.value.value(at: "database.connection")
        XCTAssertEqual(connection?["uri"], .string("postgresql://doadmin:[redacted]@haccp-db-do-user-1-0.db.ondigitalocean.com:25060/defaultdb?sslmode=require"))
        XCTAssertEqual(connection?["host"], .string("haccp-db-do-user-1-0.db.ondigitalocean.com"))
        XCTAssertEqual(connection?["port"], .number(25060))
        XCTAssertEqual(connection?["user"], .string("doadmin"))
        XCTAssertEqual(connection?["password"], .string("[redacted]"))
        XCTAssertEqual(result.value.value(at: "database.users.1.name"), .string("app"))
        XCTAssertEqual(result.value.value(at: "database.status"), .string("online"))
        XCTAssertGreaterThanOrEqual(result.count, 6)
    }

    /// The incident of 2026-12-11 (morning): GET /v2/registry/docker-credentials.
    func testDockerCredentialsAuthIsBlanked() {
        let auth = Data("dop_v1_\(String(repeating: "ab", count: 32)):dop_v1_\(String(repeating: "ab", count: 32))".utf8).base64EncodedString()
        let result = scrub(#"{"auths":{"registry.digitalocean.com":{"auth":"\#(auth)"}}}"#)
        XCTAssertEqual(result.value.value(at: "auths.registry.digitalocean.com"), nil, "dotted path would split the host")
        XCTAssertEqual(result.value["auths"]?["registry.digitalocean.com"]?["auth"], .string("[redacted]"))
        XCTAssertFalse(result.text.contains(auth))
    }

    func testHetznerRootPasswordAndCommonTokenResponses() {
        let hetzner = scrub(#"{"action":{"id":13,"command":"reset_password","status":"running"},"root_password":"YItygq1v3GV4mPnQ"}"#)
        XCTAssertFalse(hetzner.text.contains("YItygq1v3GV4mPnQ"))
        XCTAssertEqual(hetzner.value.value(at: "action.command"), .string("reset_password"))

        let oauth = scrub(#"{"access_token":"at-123456789","refresh_token":"rt-123456789","id_token":"x","token_type":"Bearer","expires_in":3600,"client_secret":"cs-1234567"}"#)
        for leaked in ["at-123456789", "rt-123456789", "cs-1234567"] { XCTAssertFalse(oauth.text.contains(leaked), leaked) }
        XCTAssertEqual(oauth.value["token_type"], .string("Bearer"))
        XCTAssertEqual(oauth.value["expires_in"], .number(3600))

        let nested = scrub(#"{"credentials":{"user":"svc","key":"plain-value-123"},"api_key":"k-12345678","basic_auth":"user:pw123456"}"#)
        for leaked in ["svc", "plain-value-123", "k-12345678", "pw123456"] { XCTAssertFalse(nested.text.contains(leaked), leaked) }
    }

    func testShapesInsideHarmlessKeys() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\\n-----END OPENSSH PRIVATE KEY-----"
        let body = """
        {"message":"use \(jwt) now","data":"\(pem)","note":"token dop_v1_\(String(repeating: "c", count: 64)) and ghp_\(String(repeating: "A", count: 36))",
         "env":"DATABASE_URL=postgres://u:s3cretPw@db/x\\nAPI_KEY=abcd12345\\nNAME=visible","link":"https://example.com/x?token=tk-998877&page=2"}
        """
        let result = scrub(body)
        for leaked in [jwt, "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU", "dop_v1_ccc", "ghp_AAA", "s3cretPw", "abcd12345", "tk-998877"] {
            XCTAssertFalse(result.text.contains(leaked), leaked)
        }
        let env = result.value["env"]?.text ?? ""
        XCTAssertTrue(env.contains("NAME=visible"), env)
        XCTAssertTrue(env.contains("postgres://u:[redacted]@db/x"), env)
        XCTAssertTrue((result.value["link"]?.text ?? "").hasSuffix("token=[redacted]&page=2"))
    }

    func testKnownSecretsInEveryEncoding() {
        let secret = "Entry-Secret-Value-42"
        let body = """
        {"echo":"\(secret)","b64":"\(Data(secret.utf8).base64EncodedString())","basic":"\(Data("bot:\(secret)".utf8).base64EncodedString())",
         "pct":"x=\(secret.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!)","\(secret)":1}
        """
        let result = scrub(body, known: [secret])
        XCTAssertFalse(result.text.contains(secret), result.text)
        XCTAssertFalse(result.text.contains(Data(secret.utf8).base64EncodedString()))
        XCTAssertFalse(result.text.contains(Data("bot:\(secret)".utf8).base64EncodedString()))
    }

    /// Over-redaction is fine, but plain metadata agents need stays readable.
    func testHarmlessFieldsStay() {
        let body = """
        {"next_page_token":"p2","token_type":"bearer","public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGx martin@mac","password_set":true,
         "author":"Martin","url":"https://example.com/docs","tokens":[{"id":1,"name":"ci","scopes":["read"]}],"two_factor_auth":false}
        """
        let result = scrub(body)
        XCTAssertEqual(result.value["next_page_token"], .string("p2"))
        XCTAssertEqual(result.value["token_type"], .string("bearer"))
        XCTAssertEqual(result.value["public_key"], .string("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGx martin@mac"))
        XCTAssertEqual(result.value["password_set"], .bool(true))
        XCTAssertEqual(result.value["author"], .string("Martin"))
        XCTAssertEqual(result.value["url"], .string("https://example.com/docs"))
        XCTAssertEqual(result.value.value(at: "tokens.0.name"), .string("ci"))
        XCTAssertEqual(result.value["two_factor_auth"], .bool(false))
        XCTAssertEqual(result.count, 0)
    }

    func testTextBodies() {
        let html = #"<pre>Authorization: Bearer abc.def.ghi1234</pre><meta name="csrf-token" content="x"> password: hunter2xyz"#
        let result = Scrubber.scrub(text: html, known: [])
        XCTAssertFalse(result.text.contains("abc.def.ghi1234"), result.text)
        XCTAssertFalse(result.text.contains("hunter2xyz"), result.text)
        XCTAssertGreaterThanOrEqual(result.count, 2)
    }

    func testPluginRedactKeys() {
        let result = Scrubber.scrub(json: JSON(data: Data(#"{"kiosk_pin_code":"8812","name":"x"}"#.utf8))!, known: [], extraKeys: ["kiosk_pin_code"])
        XCTAssertEqual(result.value["kiosk_pin_code"], .string("[redacted]"))
        XCTAssertEqual(result.value["name"], .string("x"))
    }
}
