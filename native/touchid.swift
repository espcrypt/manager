import CryptoKit
import Foundation
import LocalAuthentication
import Security

struct Sealed: Codable {
    let key: Data
    let ephemeral: Data
    let box: Data
}

func fail(_ message: String, _ code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data(message.utf8))
    exit(code)
}

func symmetric(_ secret: SharedSecret) -> SymmetricKey {
    secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(), sharedInfo: Data("espcrypt-quick-unlock".utf8), outputByteCount: 32)
}

let arguments = CommandLine.arguments
guard arguments.count >= 2 else { fail("usage") }

do {
    switch arguments[1] {
    case "available":
        exit(SecureEnclave.isAvailable && LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) ? 0 : 1)
    case "seal":
        guard arguments.count == 3 else { fail("usage") }
        let secret = FileHandle.standardInput.readDataToEndOfFile()
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &error) else { fail("access control") }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let box = try AES.GCM.seal(secret, using: symmetric(try ephemeral.sharedSecretFromKeyAgreement(with: key.publicKey)))
        let sealed = Sealed(key: key.dataRepresentation, ephemeral: ephemeral.publicKey.x963Representation, box: box.combined!)
        let path = URL(fileURLWithPath: arguments[2])
        try JSONEncoder().encode(sealed).write(to: path, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
    case "open", "probe":
        guard arguments.count == 4 else { fail("usage") }
        let sealed = try JSONDecoder().decode(Sealed.self, from: Data(contentsOf: URL(fileURLWithPath: arguments[2])))
        let context = LAContext()
        context.localizedReason = arguments[3]
        context.interactionNotAllowed = arguments[1] == "probe"
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: sealed.key, authenticationContext: context)
        let ephemeral = try P256.KeyAgreement.PublicKey(x963Representation: sealed.ephemeral)
        let shared = try key.sharedSecretFromKeyAgreement(with: ephemeral)
        let secret = try AES.GCM.open(try AES.GCM.SealedBox(combined: sealed.box), using: symmetric(shared))
        FileHandle.standardOutput.write(secret)
    default:
        fail("usage")
    }
} catch {
    fail(error.localizedDescription, 2)
}
