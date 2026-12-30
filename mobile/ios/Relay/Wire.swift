// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import CryptoKit

typealias Object = [String:Any]
enum RelayError: Error { case invalid, denied, offline }
func require(_ valid: Bool) throws { if !valid { throw RelayError.invalid } }
var clockMS: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }
extension Data {
    var url64: String {
        base64EncodedString().replacingOccurrences(of:"+",with:"-")
            .replacingOccurrences(of:"/",with:"_").replacingOccurrences(of:"=",with:"")
    }
    init(url64 s: String) throws {
        let base = s.replacingOccurrences(of:"-",with:"+").replacingOccurrences(of:"_",with:"/")
        guard let data = Data(base64Encoded:base + String(repeating:"=",count:(4-base.count%4)%4)),
              data.url64 == s else { throw RelayError.invalid }
        self = data
    }
    func object() throws -> Object {
        guard let obj = try JSONSerialization.jsonObject(with:self) as? Object else { throw RelayError.invalid }
        return obj
    }
}
extension String {
    var bytes: Data { Data(utf8) }
    var digest: String { Data(SHA256.hash(data:bytes)).url64 }
    func pieces(_ separator: Character, _ count: Int) throws -> [String] {
        let values = split(separator:separator,omittingEmptySubsequences:false).map(String.init)
        try require(values.count == count)
        return values
    }
}
extension Dictionary where Key == String, Value == Any {
    func text(_ key:String) throws -> String {
        guard let s = self[key] as? String else { throw RelayError.invalid }
        return s
    }
    func expiry() throws -> Int64 {
        guard let t = self["exp"] as? Int64 else { throw RelayError.invalid }
        return t
    }
    func json() throws -> Data { try JSONSerialization.data(withJSONObject:self,options:[.withoutEscapingSlashes]) }
}
func nonce() -> String { SymmetricKey(size:.bits256).withUnsafeBytes { Data($0).url64 } }

func verified(_ raw:String, _ op:String, now:Int64 = clockMS) throws -> Object {
    try require(raw.utf8.count <= 15000)
    let parts = try raw.pieces(".",3)
    let h = try Data(url64:parts[0]).object()
    try require(h.count == 2 && h["alg"] as? String == "ES256" && h["typ"] as? String == "sr2+jws")
    let p = try Data(url64:parts[1]).object()
    let sign = try p.text("sign"), box = try p.text("box")
    let pub = try P256.Signing.PublicKey(derRepresentation:Data(url64:sign))
    let enc = try P256.KeyAgreement.PublicKey(derRepresentation:Data(url64:box))
    try require(sign != box && pub.derRepresentation.url64 == sign && enc.derRepresentation.url64 == box)
    let sig = try P256.Signing.ECDSASignature(rawRepresentation:Data(url64:parts[2]))
    try require(pub.isValidSignature(sig,for:(parts[0]+"."+parts[1]).bytes))
    let origin = try p.text("origin")
    guard let u = URLComponents(string:origin), u.scheme == "https", u.host?.isEmpty == false,
          u.user == nil, u.password == nil, u.path.isEmpty, u.fragment == nil, u.query == nil,
          u.url?.absoluteString == origin else { throw RelayError.invalid }
    let exp = try p.expiry()
    try require(p["v"] as? Int == 2 && p["role"] as? String == "source" && p["op"] as? String == op &&
                exp > now && exp <= now+300000)
    try require(Data(url64:p.text("id")).count == 32)
    return p
}

struct Pin: Codable, Identifiable, Equatable {
    let channel,origin,sign,box,grant:String
    var name:String
    var id:String { (origin+"|"+channel).digest }
    func check(_ p:Object) throws {
        try require(p["origin"] as? String == origin && p["channel"] as? String == channel &&
                    p["sign"] as? String == sign && p["box"] as? String == box)
    }
}
struct Offer {
    let pin:Pin
    let ticket,digest:String
    let secret:Data
    let exp:Int64
    init(_ qr:String,now:Int64 = clockMS) throws {
        let parts = try qr.pieces(":",4)
        let p = try verified(parts[1],"offer",now:now)
        ticket = parts[2]
        secret = try Data(url64:parts[3])
        exp = try p.expiry()
        digest = parts[1].digest
        pin = try Pin(channel:p.text("id"),origin:p.text("origin"),sign:p.text("sign"),
                      box:p.text("box"),grant:p.text("grant"),name:"")
        try require(parts[0] == "sr2" && secret.count == 32 && ticket.digest == p["commit"] as? String &&
                    ["both","input","approval"].contains(pin.grant))
        try require(Data(url64:ticket).count == 32)
    }
    func proof(_ sign:String,_ box:String,_ id:String) -> String {
        let input = ["sr2",digest,"recipient",sign,box,id].joined(separator:"\n")
        return Data(HMAC<SHA256>.authenticationCode(for:input.bytes,using:SymmetricKey(data:secret))).url64
    }
}

struct Prompt: Identifiable {
    let rows:[Detail]
    let pin:Pin
    let id,kind,text:String
    let exp:Int64
    var wizard:Object? = nil
}

// RFC 7518 section 4.6.2, direct ECDH-ES, A256GCM, absent apu and apv.
func contentKey(_ shared:SharedSecret) -> SymmetricKey {
    var h = SHA256()
    h.update(data:Data([0,0,0,1]))
    shared.withUnsafeBytes { h.update(bufferPointer:$0) }
    h.update(data:Data([0,0,0,7])+"A256GCM".bytes+Data([0,0,0,0,0,0,0,0,0,0,1,0]))
    return SymmetricKey(data:h.finalize())
}

struct Client {
    let pin:Pin
    let signing:P256.Signing.PrivateKey
    let encryption:P256.KeyAgreement.PrivateKey
    var sign:String { signing.publicKey.derRepresentation.url64 }
    var box:String { encryption.publicKey.derRepresentation.url64 }

    func packet(_ op:String,_ fields:Object = [:]) throws -> String {
        let base:Object = ["v":2,"origin":pin.origin,"role":"recipient","op":op,"id":nonce(),
                           "exp":clockMS+60000,"channel":pin.channel,"sign":sign,"box":box]
        let header:Object = ["alg":"ES256","typ":"sr2+jws"]
        let raw = try header.json().url64+"."+base.merging(fields){_,new in new}.json().url64
        return try raw+"."+signing.signature(for:raw.bytes).rawRepresentation.url64
    }
    func claim(_ offer:Offer) throws -> String {
        try require(offer.exp>clockMS)
        let id = nonce()
        return try packet("claim",["id":id,"exp":offer.exp,"offerHash":offer.digest,
            "proof":offer.proof(sign,box,id),"ticket":offer.ticket])
    }
    func confirm(_ raw:String,claim:String,exp:Int64) throws {
        let p = try verified(raw,"confirm")
        try pin.check(p)
        try require(p.expiry() == exp && p["claimHash"] as? String == claim.digest)
    }
    func open(_ raw:String,now:Int64 = clockMS) throws -> Prompt {
        let p = try verified(raw,"request",now:now)
        try pin.check(p)
        let kind = try p.text("kind")
        try require(["approval","input"].contains(kind) && (pin.grant == "both" || pin.grant == kind))
        let fields = try p.text("data").pieces(".",5)
        let h = try Data(url64:fields[0]).object()
        guard fields[1].isEmpty, h["alg"] as? String == "ECDH-ES", h["enc"] as? String == "A256GCM",
              h.keys.allSatisfy({["alg","enc","epk"].contains($0)}),
              let epk = h["epk"] as? Object, epk["crv"] as? String == "P-256", epk["kty"] as? String == "EC"
        else { throw RelayError.invalid }
        let pub = try P256.KeyAgreement.PublicKey(x963Representation: Data([4])+Data(url64:epk.text("x"))+Data(url64:epk.text("y")))
        let key = try contentKey(encryption.sharedSecretFromKeyAgreement(with:pub))
        let sealed = try AES.GCM.SealedBox(nonce:AES.GCM.Nonce(data:Data(url64:fields[2])),
            ciphertext:Data(url64:fields[3]),tag:Data(url64:fields[4]))
        let body = try AES.GCM.open(sealed,using:key,authenticating:fields[0].bytes).object()
        let wizard=body["wizard"] as? Object
        try require(body["review"] == nil && (body["wizard"] == nil || wizard != nil))
        if let wizard {
            try require(wizard["schema"] as? String == "secure-relay/form/1")
            try require(kind=="approval" ? (wizard.count==2 && wizard["preset"] as? String=="command-review") :
                (kind=="input" && wizard["preset"]==nil && wizard["pages"] is [Object]))
        }
        return try Prompt(rows:details(body.text("prompt"),body),pin:pin,id:p.text("id"),kind:kind,text:body.text("prompt"),exp:p.expiry(),wizard:wizard)
    }
    func answer(_ prompt:Prompt,value:Any,now:Int64 = clockMS) throws -> String {
        try require(prompt.pin == pin && prompt.exp>now)
        if let wizard = prompt.wizard, !(value is NSNull) {
            if wizard["preset"] != nil {
                let options = ["allow","block","allow_global","block_global","allow_node","block_node","allow_ssh_account","block_ssh_account"]
                try require(options.contains(value as? String ?? ""))
            } else {
                let result=value as? Object
                try require(result?.count==2 && result?["action"] is String && result?["values"] is [String:String])
            }
        } else {
            try require(value is NSNull || (prompt.kind == "input" ? value is String : value is Bool))
        }
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let raw = ephemeral.publicKey.x963Representation
        let epk:Object = ["kty":"EC","crv":"P-256","x":raw[1..<33].url64,"y":raw[33...].url64]
        let header:Object = ["alg":"ECDH-ES","enc":"A256GCM","epk":epk]
        let aad = try header.json().url64
        let receiver = try P256.KeyAgreement.PublicKey(derRepresentation:Data(url64:pin.box))
        let key = try contentKey(ephemeral.sharedSecretFromKeyAgreement(with:receiver))
        let body:Object = ["value":value]
        let result = try AES.GCM.seal(body.json(),using:key,authenticating:aad.bytes)
        let data = [aad,"",result.nonce.withUnsafeBytes{Data($0).url64},result.ciphertext.url64,result.tag.url64].joined(separator:".")
        return try packet("respond",["exp":prompt.exp,"data":data,"request":prompt.id])
    }
}

struct Detail {
    let type:String
    let text:String
    let label:String?
    init(_ type:String,_ text:String,_ label:String?=nil) {
        self.type=type; self.text=text; self.label=label
    }
}

func details(_ prompt:String, _ body:Object=[:]) -> [Detail] {
    let types=["text","strong","fingerprint","command","warning-alert","error-alert","info-alert"]
    if let raw=body["display"] as? [Object], (1...24).contains(raw.count) {
        let rows=raw.compactMap { row -> Detail? in
            guard let type=row["type"] as? String,types.contains(type),
                  let text=row["text"] as? String,!text.isEmpty else { return nil }
            let label=row["label"] as? String
            if let label {
                guard label.utf16.count<=80,!label.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty,
                      label.rangeOfCharacter(from:.controlCharacters)==nil else {return nil}
            } else if row["label"] != nil { return nil }
            return Detail(type,text,label)
        }
        let fallback=rows.map { ($0.label.map { $0+": " } ?? "")+$0.text }.joined(separator:"\n")
        if rows.count==raw.count && fallback.utf8.elementsEqual(prompt.utf8) { return rows }
    }
    if prompt.components(separatedBy:"\nLine ending: ").count>2 { return [Detail("text",prompt)] }
    func match(_ pattern:String) -> [String]? {
        let text=prompt as NSString
        guard let re=try? NSRegularExpression(pattern:pattern),
              let m=re.firstMatch(in:prompt,range:NSRange(location:0,length:text.length)) else {return nil}
        return (0..<m.numberOfRanges).map { i in
            let r=m.range(at:i)
            return r.location==NSNotFound ? "" : text.substring(with:r)
        }
    }
    if let m=match(#"\A(?:([^\n]+)\n)?(SECURITY WARNING: [^\n]+)\n\nDestination: ([^\n]+)\nCommand: ([\s\S]+?)\nLine ending: (LF|CR|CRLF|NONE)\nSSH host key: ([^\n]+)(?:\n([\s\S]+))?\z"#) {
        var rows=[Detail]()
        if !m[1].isEmpty { rows.append(Detail("strong",m[1])) }
        rows += [Detail("warning-alert",m[2]), Detail("strong",m[3],"Destination"),
                 Detail("command",m[4],"Command"), Detail("text",m[5],"Line ending"),
                 Detail("fingerprint",m[6],"SSH host key")]
        let prefix="\nClient description: "
        if m[7].hasPrefix(prefix) {rows.append(Detail("text",String(m[7].dropFirst(prefix.count)),"Client description"))}
        else if !m[7].isEmpty {rows.append(Detail("text",m[7]))}
        return rows
    }
    if let m=match(#"\A([^\n]+)\nDestination: ([^\n]+)\nSSH host key: ([^\n]+)\n([\s\S]+)\z"#) {
        return [Detail("strong",m[1]),Detail("strong",m[2],"Destination"),
                Detail("fingerprint",m[3],"SSH host key"),Detail("warning-alert",m[4])]
    }
    return [Detail("text",prompt)]
}
