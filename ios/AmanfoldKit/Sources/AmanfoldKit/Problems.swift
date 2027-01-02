import Foundation

/// What went wrong, in terms the interface has a sentence for.
public enum Problem: Equatable {
    case wrongPassword, secretKey, recoveryWords, offline, exists, badServer, serverKey
    case rollback, signedOut, verification, code, rateLimited, locked
    case readOnly, safetyNumber, unverified, notFound, notInvited
    case backupPassword, importUnknown, importEncrypted, importTooLarge, importDamaged, importEmpty
    case server(String), other(String)

    /// The sentence to show.
    public var text: String {
        switch self {
        case .wrongPassword: return L("err_wrong_password")
        case .secretKey: return L("err_secret_key")
        case .recoveryWords: return L("err_recovery_words")
        case .offline: return L("err_offline")
        case .exists: return L("err_exists")
        case .badServer: return L("err_bad_server")
        case .serverKey: return L("err_server_key")
        case .rollback: return L("err_rollback")
        case .signedOut: return L("err_signed_out")
        case .verification: return L("err_verification")
        case .code: return L("err_code")
        case .rateLimited: return L("err_rate_limited")
        case .locked: return L("err_locked")
        case .readOnly: return L("err_read_only")
        case .safetyNumber: return L("err_safety_number")
        case .unverified: return L("err_unverified")
        case .notFound: return L("err_not_found")
        case .notInvited: return L("err_not_invited")
        case .backupPassword: return L("err_backup_password")
        case .importUnknown: return L("err_import_unknown")
        case .importEncrypted: return L("err_import_encrypted")
        case .importTooLarge: return L("err_import_too_large")
        case .importDamaged: return L("err_import_damaged")
        case .importEmpty: return L("err_import_empty")
        case .server(let m): return L("err_server", m)
        case .other(let m): return L("err_generic", m)
        }
    }
}

/// Maps any failure to a [Problem]. `hadCode`: the call carried an emailed
/// code, so a refusal most likely means the code was wrong.
public func problem(of e: Error, hadCode: Bool = false) -> Problem {
    switch e {
    case is LockedError: return .locked
    case is ServerKeyError: return .serverKey
    case is SecretKeyError: return .secretKey
    case is BadServerError: return .badServer
    case is ReadOnlyError: return .readOnly
    case is FingerprintChangedError: return .safetyNumber
    case is UnverifiedMembersError: return .unverified
    case is BackupPasswordError: return .backupPassword
    case let a as AmanfoldError:
        switch a {
        case .Decrypt: return .wrongPassword
        case .InvalidCode(let reason): return reason.lowercased().contains("secret") ? .secretKey : .recoveryWords
        case .Rollback, .BadSignature: return .rollback
        case .NotFound: return .notFound
        case .Import(let reason):
            switch reason {
            case "encrypted": return .importEncrypted
            case "too_large": return .importTooLarge
            case "damaged": return .importDamaged
            case "empty": return .importEmpty
            case "needs_password": return .backupPassword
            default: return .importUnknown
            }
        default: return .other(String(describing: a))
        }
    case let a as ApiError:
        if a.status == 0 { return .offline }
        if a.kind == "exists" { return .exists }
        if a.kind == "forbidden" && a.message == "not_invited" { return .notInvited }
        if a.kind == "rate_limited" { return .rateLimited }
        if a.kind == "verification_failed" { return hadCode ? .code : .verification }
        if a.status == 401 { return .signedOut }
        if a.status == 404 { return .notFound }
        return .server(a.description)
    default:
        return .other(String(describing: e))
    }
}

/// The password of an encrypted backup is missing or wrong.
public struct BackupPasswordError: Error {
    public init() {}
}

/// What `AmanfoldSession.importFile` did.
public struct ImportDone: Equatable {
    public let added: Int
    public let duplicates: Int
    public let failed: Int
}

/// The page address AutoFill matches for an iOS service identifier. Domains
/// come from Safari or from an app's verified associated domains; iOS checks
/// those, so a domain is taken as `https`.
public func pageURL(serviceIdentifier: String, isURL: Bool) -> String? {
    let s = serviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !s.isEmpty else { return nil }
    let url = isURL ? s : "https://\(s)"
    guard let scheme = URLComponents(string: url)?.scheme?.lowercased(), scheme == "https" || scheme == "http" else { return nil }
    return pageSite(pageUrl: url) == nil ? nil : url
}
