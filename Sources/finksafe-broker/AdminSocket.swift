// finksafe-cli's way in on Linux (ADR 0005): a Unix socket (0660, group finksafe-admin) and per connection a peer
// check over SO_PEERCRED – root or a member of the admin group (group list read fresh for every connection).
// Newline-delimited JSON: each line one control request (the ops of the app's control channel, plus the
// `remote_admin` actions without password), one reply per line. Ops that hand out secrets are refused.
#if os(Linux)
import FinksafeCore
import Foundation
import Glibc

enum AdminSocket {
    static let maxLineBytes = 1 << 20
    static let idleSeconds = 300
    /// Secret values stay in the broker (the Mac app shows them only after Touch ID); no test-profile ops either.
    static let refusedOps: Set<String> = ["copy_secret", "totp_code", "delete_vault"]
    /// One request at a time, like the app's single control channel.
    private static let serial = NSLock()

    /// Layout of `struct ucred` (glibc hides it behind _GNU_SOURCE).
    private struct PeerCredentials {
        var pid: Int32 = 0
        var uid: UInt32 = 0
        var gid: UInt32 = 0
    }

    static func start(path: String, group: String) {
        guard let gid = groupID(group) else { fail("refusing to start: group \(group) missing (scripts/install-linux.sh creates it)", code: 78) }
        var info = stat()
        if lstat(path, &info) == 0 {
            guard info.st_mode & S_IFMT == S_IFSOCK else { fail("refusing to start: \(path) exists and is no socket", code: 78) }
            unlink(path)
        }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else { fail("admin socket path too long: \(path)", code: 64) }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let fd = socket(AF_UNIX, Int32(SOCK_STREAM.rawValue) | Int32(SOCK_CLOEXEC.rawValue), 0)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        // Created 0600 (umask 077), then handed to the admin group.
        guard fd >= 0, bound == 0, chown(path, uid_t.max, gid) == 0, chmod(path, 0o660) == 0, listen(fd, 16) == 0 else {
            fail("cannot open admin socket \(path): \(String(cString: strerror(errno)))", code: 75)
        }
        Thread {
            while true {
                let client = accept(fd, nil, nil)
                guard client >= 0 else {
                    if errno != EINTR { usleep(100_000) }
                    continue
                }
                _ = fcntl(client, F_SETFD, FD_CLOEXEC)
                Thread { serve(client, adminGID: gid, group: group) }.start()
            }
        }.start()
    }

    private static func serve(_ fd: Int32, adminGID: gid_t, group: String) {
        defer { close(fd) }
        var timeout = timeval(tv_sec: idleSeconds, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var peer = PeerCredentials()
        var length = socklen_t(MemoryLayout<PeerCredentials>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &length) == 0, Int(length) == MemoryLayout<PeerCredentials>.size else { return }
        guard let user = admin(uid: peer.uid, adminGID: adminGID) else {
            logLine("finksafe-broker", "admin socket: refused uid \(peer.uid) (neither root nor in group \(group))")
            _ = writeLine(fd, failure("forbidden"))
            return
        }
        let actor: JSON = .object(["kind": .string("cli"), "name": .string(user)])
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 65536)
        while true {
            while let newline = buffer.firstIndex(of: 0x0A) {
                let line = Data(buffer[buffer.startIndex..<newline])
                buffer = Data(buffer[(newline + 1)...])
                guard writeLine(fd, process(line, actor: actor)) else { return }
            }
            guard buffer.count <= maxLineBytes else { return }
            let count = recv(fd, &chunk, chunk.count, 0)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return }
            buffer.append(contentsOf: chunk[0..<count])
        }
    }

    private static func process(_ line: Data, actor: JSON) -> JSON {
        guard let request = JSON(data: line), case .object = request, case .string(let op)? = request["op"] else { return failure("bad_request") }
        guard !refusedOps.contains(op) else { return failure("not_allowed") }
        return serial.withLock {
            guard op == "remote_admin" else { return control(request, actor: actor) }
            guard case .string(let action)? = request["action"], remoteAdminActions.contains(action) else { return statusReply("invalid_request") }
            let started = Date()
            return blocking {
                await remoteAdminAction(action, request, actor: actor) { entry, detail, result in
                    audit.append(actor: actor, action: "remote_admin", entry: entry.map { ($0.id, $0.name) }, detail: detail,
                                 result: result, durationMs: milliseconds(since: started))
                }
            }
        }
    }

    /// Login name when `uid` is root or in the admin group, else nil.
    private static func admin(uid: uid_t, adminGID: gid_t) -> String? {
        var storage = [CChar](repeating: 0, count: 16384)
        // pw_name points into `storage`: it must stay alive (and in place) until getgrouplist is done.
        return storage.withUnsafeMutableBufferPointer { buffer -> String? in
            var entry = passwd()
            var found: UnsafeMutablePointer<passwd>?
            guard getpwuid_r(uid, &entry, buffer.baseAddress!, buffer.count, &found) == 0, found != nil,
                  let namePointer = entry.pw_name else {
                return uid == 0 ? "root" : nil
            }
            let name = String(cString: namePointer)
            if uid == 0 { return name }
            var count: Int32 = 64
            var groups = [gid_t](repeating: 0, count: Int(count))
            while getgrouplist(namePointer, entry.pw_gid, &groups, &count) == -1 {
                groups = [gid_t](repeating: 0, count: Int(count) + 1)
                count = Int32(groups.count)
            }
            return groups.prefix(Int(count)).contains(adminGID) ? name : nil
        }
    }

    private static func groupID(_ name: String) -> gid_t? {
        var entry = group()
        var found: UnsafeMutablePointer<group>?
        var storage = [CChar](repeating: 0, count: 16384)
        guard getgrnam_r(name, &entry, &storage, storage.count, &found) == 0, found != nil else { return nil }
        return entry.gr_gid
    }

    private static func writeLine(_ fd: Int32, _ reply: JSON) -> Bool {
        var data = reply.data()
        data.append(0x0A)
        return data.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let sent = send(fd, buffer.baseAddress! + offset, buffer.count - offset, Int32(MSG_NOSIGNAL))
                if sent < 0, errno == EINTR { continue }
                guard sent > 0 else { return false }
                offset += sent
            }
            return true
        }
    }
}
#endif
