// The Secure Enclave is reachable from a command-line program only through
// CryptoKit, which has no C interface. This is that interface.
import CryptoKit
import Foundation

@_cdecl("tm_enclave_create")
public func create(
    _ handle: UnsafeMutablePointer<UInt8>, _ capacity: Int,
    _ publicKey: UnsafeMutablePointer<UInt8>
) -> Int {
    // ML-DSA in the Enclave needs macOS 26; older hosts keep file keys.
    guard #available(macOS 26.0, *), SecureEnclave.isAvailable,
        let key = try? SecureEnclave.MLDSA87.PrivateKey()
    else { return 0 }
    let wrapped = key.dataRepresentation
    let point = key.publicKey.rawRepresentation
    guard wrapped.count <= capacity, point.count == 2592 else { return 0 }
    wrapped.copyBytes(to: handle, count: wrapped.count)
    point.copyBytes(to: publicKey, count: point.count)
    return wrapped.count
}

@_cdecl("tm_enclave_sign")
public func sign(
    _ handle: UnsafePointer<UInt8>, _ handleLength: Int,
    _ message: UnsafePointer<UInt8>, _ messageLength: Int,
    _ signature: UnsafeMutablePointer<UInt8>
) -> Bool {
    guard #available(macOS 26.0, *) else { return false }
    let wrapped = Data(bytes: handle, count: handleLength)
    guard
        let key = try? SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: wrapped),
        let signed = try? key.signature(for: Data(bytes: message, count: messageLength)),
        signed.count == 4627
    else { return false }
    signed.copyBytes(to: signature, count: signed.count)
    return true
}
