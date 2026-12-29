// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import CryptoKit
let f = try Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[1])).object()
let now = f["now"] as! Int64
let o = try Offer(f.text("qr"),now:now)
let client = try Client(pin:o.pin,
    signing:P256.Signing.PrivateKey(derRepresentation:Data(url64:f.text("sign"))),
    encryption:P256.KeyAgreement.PrivateKey(derRepresentation:Data(url64:f.text("box"))))
let id = try f.text("id")
try require(o.proof(client.sign,client.box,id) == f.text("proof"))
let raw = try f.text("request")
let task = try client.open(raw,now:now)
try require(task.rows.first?.type=="info-alert")
let legacy="Secure command input required\nSECURITY WARNING: Test\n\nDestination: test@host:22\nCommand: echo first\necho next\nLine ending: LF\nSSH host key: SHA256:demo\n\nClient description: Command: <b>fake</b>"
let ambiguous=legacy+"\nLine ending: CRLF\nSSH host key: SHA256:another"
try require(details(ambiguous).first?.text==ambiguous)
let rows=details(legacy)
try require(rows.map{$0.type}==["strong","warning-alert","strong","command","text","fingerprint","text"])
try require(rows[3].text=="echo first\necho next" && rows.last?.text=="Command: <b>fake</b>")
try require(details("Original",["display":[["type":"strong","text":"Replacement"]]]).first?.text=="Original")
try require(task.text == "Enter the test code" && task.id == id)
try require((try? client.open(raw,now:now+60001)) == nil)
try require((try? client.open(raw+"x",now:now)) == nil)
func reviewTask(_ stage:String) -> Prompt {
    Prompt(rows:task.rows,pin:task.pin,id:task.id,kind:"approval",text:task.text,exp:task.exp,review:stage)
}
_ = try client.answer(reviewTask("ci-review"),value:"allow_save",now:now)
_ = try client.answer(reviewTask("ci-allow"),value:"ssh_account",now:now)
_ = try client.answer(reviewTask("ci-block"),value:NSNull(),now:now)
try require((try? client.answer(reviewTask("ci-review"),value:"global",now:now)) == nil)
try require((try? client.answer(reviewTask("ci-block"),value:true,now:now)) == nil)
let response = try client.answer(task,value:"fixture answer",now:now)
try response.write(toFile:CommandLine.arguments[2],atomically:true,encoding:.utf8)
