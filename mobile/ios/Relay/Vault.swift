// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import Security
import CryptoKit

enum Vault {
    private static func query(_ id:String) -> [String:Any] {
        [kSecClass as String:kSecClassGenericPassword,
         kSecAttrService as String:"com.jadaptive.relay.keys",
         kSecAttrAccount as String:id]
    }
    static func create(_ p:Pin) throws -> Client {
        let signing = P256.Signing.PrivateKey()
        let box = P256.KeyAgreement.PrivateKey()
        var q = query(p.id)
        q[kSecValueData as String] = signing.rawRepresentation+box.rawRepresentation
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        try require(SecItemAdd(q as CFDictionary,nil) == errSecSuccess)
        return Client(pin:p,signing:signing,encryption:box)
    }
    static func load(_ p:Pin) throws -> Client {
        var q = query(p.id)
        q[kSecReturnData as String] = true
        var result:CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary,&result)==errSecSuccess,
              let data = result as? Data, data.count==64 else { throw RelayError.invalid }
        return try Client(pin:p,signing:P256.Signing.PrivateKey(rawRepresentation:data.prefix(32)),
                          encryption:P256.KeyAgreement.PrivateKey(rawRepresentation:data.suffix(32)))
    }
    static func remove(_ p:Pin) {
        SecItemDelete(query(p.id) as CFDictionary)
        UserDefaults.standard.removeObject(forKey:p.id)
    }
    static func available(_ task:Prompt,submit:Bool=false) -> Bool {
        let store = UserDefaults.standard
        var ids = (store.dictionary(forKey:task.pin.id) as? [String:Int64] ?? [:]).filter{$0.value>clockMS}
        guard ids[task.id] == nil,task.exp>clockMS else { return false }
        if !submit {return true}
        ids[task.id] = task.exp
        store.set(ids,forKey:task.pin.id)
        return true
    }
}

final class NoRedirect:NSObject,URLSessionTaskDelegate {
    func urlSession(_ session: URLSession,task:URLSessionTask,willPerformHTTPRedirection response:HTTPURLResponse,
                    newRequest request:URLRequest,completionHandler:@escaping (URLRequest?)->Void) {
        completionHandler(nil)
    }
}
enum Transport {
    static let session = URLSession(configuration:.ephemeral,delegate:NoRedirect(),delegateQueue:nil)
    static func post(_ pin:Pin,_ packet:String) async throws -> String? {
        guard let url = URL(string:pin.origin+"/api/v2/secure-relay"),url.scheme == "https" else { throw RelayError.invalid }
        var req = URLRequest(url:url,timeoutInterval:8)
        req.httpMethod = "POST"
        req.setValue("application/json",forHTTPHeaderField:"Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject:["packet":packet])
        let (bytes,res) = try await session.bytes(for:req)
        guard let http = res as? HTTPURLResponse else { throw RelayError.offline }
        if http.statusCode == 403 {throw RelayError.denied}
        guard http.statusCode == 200 else {throw RelayError.offline}
        var data = Data()
        for try await b in bytes {
            guard data.count<20000 else { throw RelayError.invalid }
            data.append(b)
        }
        return try data.object()["packet"] as? String
    }
}
