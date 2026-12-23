//
//  SMB2ClientTests.swift
//  AMSMB2
//
//  Distributed under MIT license.
//

import Foundation
import SMB2
import SMB2.Raw
import XCTest
@testable import AMSMB2

final class SMB2ClientTests: XCTestCase {
    func testAppendingPathFromShareRoot() {
        let movies = "/".appendingPath("Movies", isDirectory: true)
        XCTAssertEqual(movies, "/Movies/")
        let action = movies.appendingPath("Action", isDirectory: true)
        XCTAssertEqual(action, "/Movies/Action/")
        XCTAssertEqual(action.appendingPath("A.mp4"), "/Movies/Action/A.mp4")
    }

    func testAppendingPathKeepsRelativePathsRelative() {
        XCTAssertEqual("Movies".appendingPath("A.mp4"), "Movies/A.mp4")
        XCTAssertEqual("Movies/".appendingPath("/A.mp4"), "Movies/A.mp4")
        XCTAssertEqual("Movies\\".appendingPath("A.mp4"), "Movies/A.mp4")
    }

    func testConcurrentClientLifetimes() {
        DispatchQueue.concurrentPerform(iterations: 1_000) { _ in
            do {
                let client = try SMB2Client()
                XCTAssertEqual(smb2_context_active(client.context), 0)
            } catch {
                XCTFail("Client creation failed: \(error)")
            }
        }
    }

    func testActiveClientDoesNotRequireServerRegistration() throws {
        let client = try SMB2Client()
        XCTAssertFalse(client.isActive)
        let pipe = Pipe()
        try client.withThreadSafeContext { context in
            let original = context.pointee.fd
            defer { context.pointee.fd = original }
            context.pointee.fd = pipe.fileHandleForReading.fileDescriptor
            XCTAssertTrue(client.isActive)
        }
    }

    func testReuseHonorsEncryptionAndShare() throws {
        let client = try SMB2Client()
        let pipe = Pipe()
        try client.withThreadSafeContext { context in
            context.pointee.share = UnsafePointer(try XCTUnwrap(strdup("Media")))
            XCTAssertFalse(client.canReuse(share: "Media", encrypted: false))
            let original = context.pointee.fd
            defer { context.pointee.fd = original }
            context.pointee.fd = pipe.fileHandleForReading.fileDescriptor
            XCTAssertTrue(client.canReuse(share: "Media", encrypted: false))
            XCTAssertFalse(client.canReuse(share: "Media", encrypted: true))
            client.seal = true
            XCTAssertTrue(client.canReuse(share: "Media", encrypted: true))
            XCTAssertTrue(client.canReuse(share: "Media", encrypted: false))
            XCTAssertFalse(client.canReuse(share: "Other", encrypted: true))
        }
    }

    func testTransportHangupIsNotAPermissionError() throws {
        let client = try SMB2Client()
        let pipe = Pipe()
        try pipe.fileHandleForWriting.close()
        client.timeout = 2
        // Context teardown owns the duplicate. Pipe still owns its original.
        XCTAssertThrowsError(try client.async_await { context, _ in
            context.pointee.fd = dup(pipe.fileHandleForReading.fileDescriptor)
            return 0
        }) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .ECONNRESET)
            XCTAssertFalse(error.localizedDescription.isEmpty)
        }
        XCTAssertNil(client.context)
    }

    private func reply(_ command: smb2_command, id: UInt64 = 0, status: UInt32 = 0, body: [UInt8]) -> Data {
        var header = smb2_header()
        header.protocol_id = (0xfe, 0x53, 0x4d, 0x42)
        header.struct_size = UInt16(SMB2_HEADER_SIZE).littleEndian
        header.command = UInt16(command.rawValue).littleEndian
        header.message_id = id.littleEndian
        header.credit_request_response = UInt16(1).littleEndian
        header.status = status.littleEndian
        header.flags = UInt32(SMB2_FLAGS_SERVER_TO_REDIR).littleEndian
        var length = UInt32(MemoryLayout.size(ofValue: header) + body.count).bigEndian
        var reply = withUnsafeBytes(of: &length) { Data($0) }
        withUnsafeBytes(of: &header) { reply.append(contentsOf: $0) }
        reply.append(contentsOf: body)
        return reply
    }

    // Supply the reply and EOF together. Keep the peer's read side open
    // so libsmb2 can send its requests before servicing the reply.
    private func withFinalReply(_ reply: Data, check: (SMB2Client) throws -> Void) throws {
        let client = try SMB2Client()
        let context = try XCTUnwrap(client.context)
        var sockets: [Int32] = [-1, -1]
        #if os(Linux) || os(Android)
        let stream = Int32(SOCK_STREAM.rawValue)
        #else
        let stream = SOCK_STREAM
        #endif
        guard socketpair(AF_UNIX, stream, 0, &sockets) == 0 else {
            return XCTFail("socketpair failed")
        }
        context.pointee.fd = sockets[0]
        context.pointee.dialect = UInt16(SMB2_VERSION_0210.rawValue)
        context.pointee.credits = 1
        context.pointee.max_read_size = 4096
        client.timeout = 2
        let peer = FileHandle(fileDescriptor: sockets[1], closeOnDealloc: true)
        defer { try? peer.close() }

        try peer.write(contentsOf: reply)
        XCTAssertEqual(shutdown(sockets[1], Int32(SHUT_WR)), 0)

        try check(client)
        XCTAssertNil(client.context)
    }

    func testFinalReadSurvivesHangup() throws {
        // READ response, data offset 80, four bytes of payload.
        var body: [UInt8] = [17, 0, 80, 0, 4, 0, 0, 0] + Array(repeating: 0, count: 8)
        body += [1, 2, 3, 4]
        try withFinalReply(reply(SMB2_READ, body: body)) { client in
            let file = try SMB2FileHandle(fileDescriptor: UUID().uuid, on: client)
            XCTAssertEqual(try file.read(length: 4), Data([1, 2, 3, 4]))
            XCTAssertThrowsError(try file.read(length: 4))
        }
    }

    func testFinalErrorPreservesPOSIXAndNTStatus() throws {
        let denied = reply(SMB2_ECHO, status: SMB2_STATUS_ACCESS_DENIED, body: [9, 0, 0, 0, 0, 0, 0, 0, 0])
        try withFinalReply(denied) { client in
            XCTAssertThrowsError(try client.echo()) { error in
                XCTAssertEqual((error as? POSIXError)?.code, .EACCES)
            }
        }
        try withFinalReply(denied) { client in
            XCTAssertThrowsError(try client.async_await_pdu { context, cb in
                smb2_cmd_echo_async(context, SMB2Client.generic_handler, cb)
            }) { error in
                XCTAssertEqual((error as? POSIXError)?.code, .EACCES)
                XCTAssertTrue(error.localizedDescription.contains("0xC0000022"))
            }
        }
    }

    func testFinalOpenDoesNotReturnFreedHandle() throws {
        let opened = reply(SMB2_CREATE, body: [89] + Array(repeating: 0, count: 87))
        try withFinalReply(opened) { client in
            XCTAssertThrowsError(try SMB2FileHandle(forReadingAtPath: "test", on: client)) { error in
                XCTAssertEqual((error as? POSIXError)?.code, .ECONNRESET)
            }
        }
        try withFinalReply(opened) { client in
            XCTAssertThrowsError(try SMB2FileHandle(path: "test", .readOnly, on: client)) { error in
                XCTAssertEqual((error as? POSIXError)?.code, .ECONNRESET)
            }
        }
        // opendir completes after the last page and the server-side CLOSE.
        let empty = reply(
            SMB2_QUERY_DIRECTORY, id: 1, status: SMB2_STATUS_NO_MORE_FILES, body: [9, 0, 0, 0, 0, 0, 0, 0]
        )
        let closed = reply(SMB2_CLOSE, id: 2, body: [60] + Array(repeating: 0, count: 59))
        try withFinalReply(opened + empty + closed) { client in
            XCTAssertThrowsError(try SMB2Directory("test", on: client)) { error in
                XCTAssertEqual((error as? POSIXError)?.code, .ECONNRESET)
            }
        }
    }

    func testFinalEchoDoesNotReportLiveConnection() throws {
        try withFinalReply(reply(SMB2_ECHO, body: [4, 0, 0, 0])) { client in
            XCTAssertThrowsError(try client.echo()) { error in
                XCTAssertEqual((error as? POSIXError)?.code, .ECONNRESET)
            }
        }
    }

    func testHandleAccessAfterConnectionFailureThrows() throws {
        let client = try SMB2Client()
        let id = UUID().uuid
        let file = try SMB2FileHandle(fileDescriptor: id, on: client)
        XCTAssertEqual(try file.seek(offset: 42, from: .start), 42)

        // Waiting without a socket takes the same teardown path as a failed poll.
        XCTAssertThrowsError(try client.async_await { _, _ in 0 })
        XCTAssertNil(client.context)
        XCTAssertThrowsError(try file.seek(offset: 0, from: .start))
        XCTAssertThrowsError(try file.optimizedReadSize)
        XCTAssertThrowsError(try file.optimizedWriteSize)
        XCTAssertThrowsError(try SMB2FileHandle(fileDescriptor: id, on: client))
    }

    func testCopyResumeKeyUsesDecodedBytes() throws {
        let client = try SMB2Client()
        let output = try XCTUnwrap(smb2_alloc_init(client.context, 24))
        output.initializeMemory(as: UInt8.self, repeating: 0x5a, count: 24)
        let key = try smb2_srv_copychunk_resume_key(client, output)
        XCTAssertEqual(withUnsafeBytes(of: key.resume_key) { Array($0) }, [UInt8](repeating: 0x5a, count: 24))
    }

    func testCopyResumeKeyFailurePreservesServerError() throws {
        let client = try SMB2Client()
        let pipe = Pipe()
        XCTAssertThrowsError(try client.async_await(dataHandler: smb2_srv_copychunk_resume_key.init) { context, cb in
            let original = context.pointee.fd
            defer { context.pointee.fd = original }
            context.pointee.fd = pipe.fileHandleForReading.fileDescriptor
            SMB2Client.generic_handler(context, -EACCES, nil, cb)
            return 0
        }) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .EACCES)
        }
    }

    func testCopyChunksAcrossFourGiB() {
        let boundary: UInt64 = 1 << 32
        let chunkSize = 1 << 20
        for size in [boundary - 1, boundary, boundary + 17, 10 << 30] {
            let first = smb2_srv_copychunk(offset: 0, fileSize: size, chunkSize: chunkSize)
            XCTAssertEqual(first.length, UInt32(chunkSize))
        }
        let last = smb2_srv_copychunk(offset: boundary, fileSize: boundary + 17, chunkSize: chunkSize)
        XCTAssertEqual(last.source_offset, boundary)
        XCTAssertEqual(last.target_offset, boundary)
        XCTAssertEqual(last.length, 17)
    }

    func testRawPipeReplyUsesOutputCount() throws {
        struct Payload: DecodableResponse {
            let data: Data
        }

        let client = try SMB2Client()
        var reply = smb2_ioctl_reply()
        reply.ctl_code = IOCtl.Command.pipeTransceive.rawValue
        reply.output_count = 32
        reply.output = try XCTUnwrap(smb2_alloc_init(client.context, 32))
        let payload = try withUnsafeMutablePointer(to: &reply) { try Payload(client, $0) }
        XCTAssertEqual(payload.data.count, 32)
    }

    func testTimestampZeroWindowsFileTime() {
        var time = smb2_timeval()
        smb2_win_to_timeval(0, &time)
        let seconds = UInt64(bitPattern: Int64(time.tv_sec))
        var stat = smb2_stat_64()
        stat.smb2_mtime = seconds
        stat.smb2_ctime = seconds
        stat.smb2_atime = seconds
        stat.smb2_btime = seconds

        var values: [URLResourceKey: any Sendable] = [:]
        stat.populateResourceValue(&values)

        let windowsEpoch = Date(timeIntervalSince1970: -11_644_473_600)
        XCTAssertEqual(values.contentModificationDate, windowsEpoch)
        XCTAssertEqual(values.attributeModificationDate, windowsEpoch)
        XCTAssertEqual(values.contentAccessDate, windowsEpoch)
        XCTAssertEqual(values.creationDate, windowsEpoch)
    }

    func testTimestampsAcrossUnixEpoch() {
        var stat = smb2_stat_64()
        stat.smb2_mtime = UInt64(bitPattern: -1)
        stat.smb2_mtime_nsec = 750_000_000
        stat.smb2_ctime = 0
        stat.smb2_atime = 1_700_000_000
        stat.smb2_atime_nsec = 125_000_000
        stat.smb2_btime = UInt64(bitPattern: -86_400)

        var values: [URLResourceKey: any Sendable] = [:]
        stat.populateResourceValue(&values)

        XCTAssertEqual(values.contentModificationDate, Date(timeIntervalSince1970: -0.25))
        XCTAssertEqual(values.attributeModificationDate, Date(timeIntervalSince1970: 0))
        XCTAssertEqual(values.contentAccessDate, Date(timeIntervalSince1970: 1_700_000_000.125))
        XCTAssertEqual(values.creationDate, Date(timeIntervalSince1970: -86_400))
    }

    func testTimestampWritesAcrossUnixEpoch() throws {
        let cases: [(TimeInterval, Int64, Int)] = [
            (-11_644_473_600, -11_644_473_600, 0),
            (-86_400, -86_400, 0),
            (-0.25, -1, 750_000),
            (0, 0, 0),
            (1_700_000_000.125, 1_700_000_000, 125_000),
        ]
        for (interval, seconds, microseconds) in cases {
            var value = try smb2_timeval(Date(timeIntervalSince1970: interval))
            XCTAssertEqual(Int64(value.tv_sec), seconds)
            XCTAssertEqual(value.tv_usec, microseconds)
            var decoded = smb2_timeval()
            smb2_win_to_timeval(smb2_timeval_to_win(&value), &decoded)
            XCTAssertEqual(decoded.tv_sec, value.tv_sec)
            XCTAssertEqual(decoded.tv_usec, value.tv_usec)
        }
    }

    func testTimestampWriteMissingOrInvalidDate() throws {
        let missing = try smb2_timeval(nil)
        XCTAssertEqual(missing.tv_sec, 0)
        XCTAssertEqual(missing.tv_usec, 0)
        XCTAssertThrowsError(try smb2_timeval(Date(timeIntervalSince1970: -11_644_473_601)))
        XCTAssertThrowsError(try smb2_timeval(Date(timeIntervalSince1970: .nan)))
    }

    func testEmptyShareList() throws {
        let client = try SMB2Client()
        let data = try XCTUnwrap(smb2_alloc_init(client.context, MemoryLayout<smb2_share_enum_reply>.size))
        data.assumingMemoryBound(to: smb2_share_enum_reply.self).pointee.level = 1
        XCTAssertTrue(try [SMB2Share](client, data).isEmpty)
    }

    func testLevelOneSharesUseEntriesReadAndAllowMissingRemarks() throws {
        let client = try SMB2Client()
        let data = try XCTUnwrap(smb2_alloc_init(client.context, MemoryLayout<smb2_share_enum_reply>.size))
        let reply = data.assumingMemoryBound(to: smb2_share_enum_reply.self)
        reply.pointee.level = 1
        reply.pointee.entries_read = 1
        reply.pointee.total_entries = 2
        var entry = smb2_share_info_1()
        entry.netname = strdup("Media")
        defer { free(entry.netname) }
        entry.type = SMB2_SHARE_TYPE_HIDDEN
        let shares = try withUnsafeMutablePointer(to: &entry) { pointer in
            reply.pointee.share_info.info_1 = pointer
            return try [SMB2Share](client, data)
        }
        XCTAssertTrue(shares.map(enumerateHidden: false).isEmpty)
        let all = shares.map(enumerateHidden: true)
        XCTAssertEqual(all.map(\.name), ["Media"])
        XCTAssertEqual(all.first?.comment, "")
    }
}
