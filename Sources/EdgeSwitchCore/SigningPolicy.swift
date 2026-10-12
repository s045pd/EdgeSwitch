import Foundation
import Security
public enum SigningPolicy {
    public static func requirement(identifier: String, team: String) throws -> String {
        guard [HelperConstants.appIdentifier,HelperConstants.helperIdentifier].contains(identifier), team.utf8.count == 10,
              team.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) }) else { throw EdgeSwitchError.permission("无法验证应用身份/签名团队；系统写入被禁用") }
        let text = "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(team)\""
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, requirement != nil else { throw EdgeSwitchError.permission("调用方签名要求无效") }
        return text
    }
    public static func currentTeam(expectedIdentifier: String) throws -> String {
        var code: SecCode?; guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { throw EdgeSwitchError.permission("读取代码签名失败") }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { throw EdgeSwitchError.permission("读取静态代码签名失败") }
        var raw: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue:kSecCSSigningInformation), &raw) == errSecSuccess,
              let information = raw as? [String:Any], information[kSecCodeInfoIdentifier as String] as? String == expectedIdentifier,
              let team = information[kSecCodeInfoTeamIdentifier as String] as? String else { throw EdgeSwitchError.permission("缺少可验证 Apple 团队签名，仅保留只读和检测") }
        let text = try requirement(identifier:expectedIdentifier,team:team); var r: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString,[],&r) == errSecSuccess,
              SecCodeCheckValidity(code,SecCSFlags(rawValue:kSecCSStrictValidate),r) == errSecSuccess else { throw EdgeSwitchError.permission("当前代码不满足 Apple 信任锚、应用标识与团队签名要求") }
        return team
    }
}
